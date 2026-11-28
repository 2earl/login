import { env, exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { resetDatabase } from './helpers';

/** KYC's people lookup (DESIGN §4.8a), called on the real named entrypoint. */

async function user(
  id: string,
  email: string,
  opts: { name?: string; verified?: number; status?: string; primary?: string | null } = {},
) {
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO users (id, status, display_name, primary_email, created_at, updated_at)
       VALUES (?, ?, ?, ?, 0, 0)`,
    ).bind(
      id,
      opts.status ?? 'active',
      opts.name ?? null,
      opts.primary === undefined ? email : opts.primary,
    ),
    env.DB.prepare(
      `INSERT INTO identities (id, user_id, provider, subject, email, email_verified, created_at, last_login_at)
       VALUES (?, ?, 'google', ?, ?, ?, 0, 0)`,
    ).bind(`i-${id}`, id, `sub-${id}`, email, opts.verified ?? 1),
  ]);
}

const dir = () => exports.KycDirectory;

describe('KycDirectory.search', () => {
  beforeEach(resetDatabase);

  it('finds active accounts by address or name, with address and name', async () => {
    await user('u1', 'ada@example.com', { name: 'Ada Lovelace' });
    await user('u2', 'grace@example.com', { name: 'Grace Hopper' });
    expect(await dir().search('ada@')).toEqual([
      { userId: 'u1', email: 'ada@example.com', name: 'Ada Lovelace', active: true },
    ]);
    expect((await dir().search('hopper')).map((p) => p.userId)).toEqual(['u2']);
    expect((await dir().search('example.com')).map((p) => p.userId)).toEqual(['u1', 'u2']);
  });

  it('finds an account by a verified sign-in address that is not its primary one', async () => {
    await user('u3', 'second@example.org', { primary: null });
    expect((await dir().search('second@')).map((p) => p.email)).toEqual(['second@example.org']);
  });

  it('leaves out suspended accounts, unverified addresses and short queries', async () => {
    await user('u4', 'gone@example.com', { status: 'suspended' });
    await user('u5', 'unverified@example.org', { verified: 0, primary: null });
    expect(await dir().search('gone@')).toEqual([]);
    expect(await dir().search('unverified')).toEqual([]);
    expect(await dir().search('ex')).toEqual([]);
    expect(await dir().search('   ')).toEqual([]);
  });

  it('treats wildcards literally and returns at most ten', async () => {
    for (let i = 0; i < 12; i++) await user(`m${String(i)}`, `many${String(i)}@example.com`);
    expect(await dir().search('%%%')).toEqual([]);
    expect(await dir().search('m_ny')).toEqual([]);
    expect((await dir().search('many')).length).toBe(10);
  });
});

describe('KycDirectory.findByEmail', () => {
  beforeEach(resetDatabase);

  it('resolves one active verified address, ignoring case and spaces', async () => {
    await user('u1', 'Ada@Example.com', { name: 'Ada' });
    expect(await dir().findByEmail('  ada@example.COM ')).toEqual({
      userId: 'u1',
      email: 'Ada@Example.com',
      name: 'Ada',
      active: true,
    });
  });

  it('answers none for unknown, unverified, suspended or ambiguous addresses', async () => {
    await user('u2', 'unverified@example.com', { verified: 0 });
    await user('u3', 'suspended@example.com', { status: 'suspended' });
    await user('u4', 'twice@example.com');
    await user('u5', 'twice@example.com');
    for (const e of [
      'nobody@example.com',
      'unverified@example.com',
      'suspended@example.com',
      'twice@example.com',
      'x',
    ])
      expect(await dir().findByEmail(e)).toBeNull();
  });
});

describe('KycDirectory.profiles', () => {
  beforeEach(resetDatabase);

  it('returns address, name and state for known IDs and drops the rest', async () => {
    await user('u1', 'ada@example.com', { name: 'Ada' });
    await user('u2', 'old@example.com', { status: 'suspended' });
    const got = await dir().profiles(['u1', 'u2', 'nobody', 'bad id!', 'u1']);
    expect(got.sort((a, b) => a.userId.localeCompare(b.userId))).toEqual([
      { userId: 'u1', email: 'ada@example.com', name: 'Ada', active: true },
      { userId: 'u2', email: 'old@example.com', name: null, active: false },
    ]);
    expect(await dir().profiles([])).toEqual([]);
  });
});

describe('KycDirectory.searchOrganizations', () => {
  beforeEach(resetDatabase);

  async function org(
    id: string,
    name: string,
    members: [string, 'owner' | 'admin' | 'member'][],
    opts: { status?: string; kind?: 'customer' | 'internal' } = {},
  ) {
    const kind = opts.kind ?? 'customer';
    await env.DB.prepare(
      `INSERT INTO organizations (id, name, status, kind, internal_service, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 100, 100)`,
    )
      .bind(id, name, opts.status ?? 'active', kind, kind === 'internal' ? 'kyc' : null)
      .run();
    for (const [userId, role] of members)
      await env.DB.prepare(
        'INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?, ?, ?, 0)',
      )
        .bind(id, userId, role)
        .run();
  }

  it('finds customer organizations by name, ID or an owner address, with owners and size', async () => {
    await user('o1', 'owner@bank.example', { name: 'Olga' });
    await user('a1', 'admin@bank.example');
    await user('o2', 'boss@leasing.example');
    await org('org_bankAAAAAAAA', 'Örnek Bank', [
      ['o1', 'owner'],
      ['a1', 'admin'],
    ]);
    await org('org_leaseBBBBBBB', 'Leasing Co', [['o2', 'owner']]);
    expect(await dir().searchOrganizations('bank')).toEqual([
      {
        orgId: 'org_bankAAAAAAAA',
        name: 'Örnek Bank',
        createdAt: 100,
        members: 2,
        owners: ['owner@bank.example'],
      },
    ]);
    expect((await dir().searchOrganizations('org_leaseBBBBBBB')).map((o) => o.name)).toEqual([
      'Leasing Co',
    ]);
    expect((await dir().searchOrganizations('boss@')).map((o) => o.orgId)).toEqual([
      'org_leaseBBBBBBB',
    ]);
    // An admin's address does not find the organization; only owners' do.
    expect(await dir().searchOrganizations('admin@bank')).toEqual([]);
  });

  it('leaves out suspended organizations, app teams, short queries and wildcards', async () => {
    await org('org_goneCCCCCCCC', 'Gone Bank', [], { status: 'suspended' });
    await org('org_teamDDDDDDDD', 'KYC team', [], { kind: 'internal' });
    expect(await dir().searchOrganizations('Gone')).toEqual([]);
    expect(await dir().searchOrganizations('KYC team')).toEqual([]);
    expect(await dir().searchOrganizations('G')).toEqual([]);
    expect(await dir().searchOrganizations('%%')).toEqual([]);
  });

  it('returns at most ten, by name', async () => {
    for (let i = 0; i < 12; i++)
      await org(`org_many${String(i).padStart(8, '0')}`, `Many ${String(i).padStart(2, '0')}`, []);
    const found = await dir().searchOrganizations('many');
    expect(found.length).toBe(10);
    expect(found[0]?.name).toBe('Many 00');
  });
});
