import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { effective } from '../src/authz/engine';
import { ensureCatalog, resolveService, upsertService } from '../src/service-registry';
import { recordServicePerson, servicePeople, servicePeopleCounts } from '../src/service-people';
import { onTeam, staffScopes, teamOnlyBlocked } from '../src/team-only';
import { FakeGoogle, NOW, makeApp, resetDatabase, signIn } from './helpers';

/** DESIGN §4.58: a service only its team may use. */

let owner: string;
const OUTSIDER = 'user-outsider';
const MEMBER = 'user-member';

async function person(id: string) {
  await env.DB.prepare(
    `INSERT INTO users (id, status, display_name, created_at, updated_at) VALUES (?, 'active', ?, ?, ?)`,
  )
    .bind(id, id, NOW, NOW)
    .run();
}

async function team(service: string, members: [string, string][], status = 'active') {
  await env.DB.prepare(
    `INSERT INTO organizations (id, name, kind, internal_service, status, created_at, updated_at)
     VALUES (?1, ?2, 'internal', ?3, ?4, ?5, ?5)`,
  )
    .bind(`org_team_${service}`, `${service} team`, service, status, NOW)
    .run();
  for (const [user, role] of members) {
    await env.DB.prepare(
      'INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)',
    )
      .bind(`org_team_${service}`, user, role, NOW)
      .run();
  }
}

beforeEach(async () => {
  await resetDatabase();
  const google = new FakeGoogle();
  await signIn(makeApp(google), google);
  owner = (await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>())?.id ?? '';
  await person(OUTSIDER);
  await person(MEMBER);
  await ensureCatalog(env.DB);
});

describe('a service only its team may use', () => {
  it('is what 2earl Books is, with a reader and a librarian role', async () => {
    const books = await resolveService(env, 'books');
    expect(books?.teamOnly).toBe(true);
    expect(Object.keys(books?.scopes ?? {})).toEqual([
      'books:account',
      'books:library.read',
      'books:library.write',
    ]);
    expect(books?.authz?.teamDefaults).toEqual({
      owner: 'books:librarian',
      admin: 'books:librarian',
      member: 'books:reader',
      auditor: 'books:reader',
    });
    expect((await resolveService(env, 'mcp'))?.teamOnly).toBeUndefined();
    expect(
      await env.DB.prepare(
        "SELECT note FROM trusted_clients WHERE client_id = 'https://books.2earl.com/oauth/client.json'",
      ).first(),
    ).not.toBeNull();
  });

  it('counts its team’s members and the 2earl owner, and nobody else', async () => {
    await team('books', [[MEMBER, 'member']]);
    expect(await onTeam(env, owner, 'books')).toBe(true);
    expect(await onTeam(env, MEMBER, 'books')).toBe(true);
    expect(await onTeam(env, OUTSIDER, 'books')).toBe(false);
    // Another app's team is not this one's.
    expect(await onTeam(env, MEMBER, 'kyc')).toBe(false);
  });

  it('gives a team member the reader’s permissions, an admin the librarian’s, others none', async () => {
    await person('user-admin');
    await team('books', [
      [MEMBER, 'member'],
      ['user-admin', 'admin'],
    ]);
    const of = async (id: string) =>
      [
        ...(
          await effective(env, {
            subject: { type: 'user', id },
            service: 'books',
            context: { now: NOW },
          })
        ).permissions,
      ].sort();
    expect(await of(MEMBER)).toEqual(['books:library.read']);
    expect(await of('user-admin')).toEqual(['books:library.manage', 'books:library.read']);
    expect(await of(owner)).toEqual(['books:library.manage', 'books:library.read']);
    expect(await of(OUTSIDER)).toEqual([]);
  });

  it('blocks every scope of its own address for someone off the team', async () => {
    await team('books', [[MEMBER, 'member']]);
    const books = await resolveService(env, 'books');
    if (!books) throw new Error('no books');
    expect((await teamOnlyBlocked(env, OUTSIDER, books, ['books:account'])).blocked).toEqual([
      'books:account',
    ]);
    expect((await teamOnlyBlocked(env, MEMBER, books, ['books:account'])).blocked).toEqual([]);
    expect((await teamOnlyBlocked(env, owner, books, ['books:account'])).blocked).toEqual([]);
  });

  it('blocks its permissions on the gateway too, and leaves the other services’ alone', async () => {
    await team('books', [[MEMBER, 'member']]);
    const gateway = await resolveService(env, 'mcp');
    if (!gateway) throw new Error('no gateway');
    const asked = ['mcp:tools.read', 'mcp:promptshare.read', 'mcp:books.read', 'mcp:books.write'];
    const outsider = await teamOnlyBlocked(env, OUTSIDER, gateway, asked);
    expect(outsider.blocked).toEqual(['mcp:books.read', 'mcp:books.write']);
    expect(outsider.service?.id).toBe('books');
    expect((await teamOnlyBlocked(env, MEMBER, gateway, asked)).blocked).toEqual([]);
  });

  it('ends with the team: a suspended team admits nobody but the owner', async () => {
    await team('books', [[MEMBER, 'owner']], 'suspended');
    expect(await onTeam(env, MEMBER, 'books')).toBe(false);
    expect(await onTeam(env, owner, 'books')).toBe(true);
  });

  it('is a switch staff set on a service, kept when a change doesn’t mention it', async () => {
    const base = {
      id: 'billing',
      name: 'Billing',
      resource: 'https://billing.2earl.com',
      scopes: { 'billing:read': 'Read invoices' },
      deletionBinding: '',
      deletionWebhookUrl: 'https://billing.2earl.com/hooks/account',
    };
    expect((await upsertService(env.DB, NOW, { ...base, teamOnly: true }, owner)).ok).toBe(true);
    expect((await resolveService(env, 'billing'))?.teamOnly).toBe(true);
    expect((await upsertService(env.DB, NOW, { ...base, name: 'Billing 2' }, owner)).ok).toBe(true);
    expect((await resolveService(env, 'billing'))?.teamOnly).toBe(true);
    expect((await upsertService(env.DB, NOW, { ...base, teamOnly: false }, owner)).ok).toBe(true);
    expect((await resolveService(env, 'billing'))?.teamOnly).toBeUndefined();
    const billing = await resolveService(env, 'billing');
    if (!billing) throw new Error('no billing');
    expect((await teamOnlyBlocked(env, OUTSIDER, billing, ['billing:read'])).blocked).toEqual([]);
  });
});

describe('a service whose staff side only its team may use', () => {
  it('knows its staff side by its scopes: the ones that carry only staff permissions', async () => {
    const emanet = await resolveService(env, 'emanet');
    const kyc = await resolveService(env, 'kyc');
    if (!emanet || !kyc) throw new Error('no emanet or kyc');
    expect(emanet.staffTeamOnly).toBe(true);
    expect(kyc.staffTeamOnly).toBe(true);
    // Emanet Merkez signs in with a scope of its own; the customers' and agents' are not it.
    expect(staffScopes(emanet)).toEqual(['emanet:control']);
    // KYC's back office shares the console's sign-in: no scope to refuse, the engine decides.
    expect(staffScopes(kyc)).toEqual([]);
  });

  it('refuses Merkez’s sign-in to someone off Emanet’s team, and nothing else of Emanet', async () => {
    await team('emanet', [[MEMBER, 'admin']]);
    const emanet = await resolveService(env, 'emanet');
    if (!emanet) throw new Error('no emanet');
    const outsider = await teamOnlyBlocked(env, OUTSIDER, emanet, ['emanet:control']);
    expect(outsider.blocked).toEqual(['emanet:control']);
    expect(outsider.service?.id).toBe('emanet');
    expect((await teamOnlyBlocked(env, MEMBER, emanet, ['emanet:control'])).blocked).toEqual([]);
    expect((await teamOnlyBlocked(env, owner, emanet, ['emanet:control'])).blocked).toEqual([]);
    // A customer's and a field agent's sign-in stay open to everyone.
    for (const scope of ['emanet:partner', 'emanet:field', 'emanet:cases.read']) {
      expect((await teamOnlyBlocked(env, OUTSIDER, emanet, [scope])).blocked).toEqual([]);
    }
  });

  it('refuses Meyl’s administration to someone off its team, and leaves Meyl itself open', async () => {
    await team('meyl', [[MEMBER, 'member']]);
    const meyl = await resolveService(env, 'meyl');
    if (!meyl) throw new Error('no meyl');
    expect(meyl.staffTeamOnly).toBe(true);
    expect(staffScopes(meyl)).toEqual(['meyl:staff']);
    expect((await teamOnlyBlocked(env, OUTSIDER, meyl, ['meyl:staff'])).blocked).toEqual([
      'meyl:staff',
    ]);
    expect((await teamOnlyBlocked(env, MEMBER, meyl, ['meyl:staff'])).blocked).toEqual([]);
    expect((await teamOnlyBlocked(env, owner, meyl, ['meyl:staff'])).blocked).toEqual([]);
    expect((await teamOnlyBlocked(env, OUTSIDER, meyl, ['meyl:account'])).blocked).toEqual([]);
  });

  it('is one of three choices staff make for a service, kept when a change doesn’t mention it', async () => {
    const base = {
      id: 'billing',
      name: 'Billing',
      resource: 'https://billing.2earl.com',
      scopes: { 'billing:read': 'Read invoices' },
    };
    expect((await upsertService(env.DB, NOW, { ...base, staffTeamOnly: true }, owner)).ok).toBe(
      true,
    );
    expect((await resolveService(env, 'billing'))?.staffTeamOnly).toBe(true);
    expect((await upsertService(env.DB, NOW, base, owner)).ok).toBe(true);
    expect((await resolveService(env, 'billing'))?.staffTeamOnly).toBe(true);
    await upsertService(env.DB, NOW, { ...base, staffTeamOnly: false, teamOnly: true }, owner);
    const billing = await resolveService(env, 'billing');
    expect(billing?.staffTeamOnly).toBeUndefined();
    expect(billing?.teamOnly).toBe(true);
  });
});

describe('a service’s people', () => {
  it('are added by login the first time, and noted again at most once a day', async () => {
    await recordServicePerson(env.DB, 'promptshare', OUTSIDER, NOW);
    await recordServicePerson(env.DB, 'promptshare', OUTSIDER, NOW + 3600);
    await recordServicePerson(env.DB, 'promptshare', MEMBER, NOW + 60);
    // Someone who is not an account is nobody's person.
    await recordServicePerson(env.DB, 'promptshare', 'no-such-user', NOW);
    let found = await servicePeople(env.DB, 'promptshare');
    expect(found.total).toBe(2);
    expect(found.people.map((p) => [p.userId, p.firstAt, p.lastAt])).toEqual([
      [MEMBER, NOW + 60, NOW + 60],
      [OUTSIDER, NOW, NOW],
    ]);
    await recordServicePerson(env.DB, 'promptshare', OUTSIDER, NOW + 2 * 86400);
    found = await servicePeople(env.DB, 'promptshare');
    expect(found.people[0]).toMatchObject({
      userId: OUTSIDER,
      firstAt: NOW,
      lastAt: NOW + 2 * 86400,
    });
    expect((await servicePeopleCounts(env.DB)).get('promptshare')).toBe(2);
    // They go with the account.
    await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(OUTSIDER).run();
    expect((await servicePeople(env.DB, 'promptshare')).total).toBe(1);
  });

  it('say who of them is on the service’s team', async () => {
    await team('books', [[MEMBER, 'member']]);
    await recordServicePerson(env.DB, 'books', MEMBER, NOW);
    await recordServicePerson(env.DB, 'books', owner, NOW);
    const found = await servicePeople(env.DB, 'books');
    expect(Object.fromEntries(found.people.map((p) => [p.userId, p.team]))).toEqual({
      [MEMBER]: true,
      [owner]: false,
    });
  });
});
