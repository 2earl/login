import { env, exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { effective } from '../src/authz/engine';
import { mayGrant } from '../src/authz/grant';
import { assignRole } from '../src/authz/store';
import {
  createTeam,
  customersOf,
  enrol,
  enrolmentsOf,
  setEnrolmentStatus,
  unenrol,
} from '../src/customers';
import { T0, member, owner, resetAuthz, staff, staffSide, user } from './authz-fixtures';

/** Customers and app teams (DESIGN §4.35). */

const perms = async (id: string, service: string, orgId: string | null) =>
  [...(await effective(env, { subject: { type: 'user', id }, service, orgId })).permissions].sort();

/** An organization that uses no app yet (the fixtures' `org` enrols in every app). */
async function bareOrg(id: string): Promise<string> {
  await env.DB.prepare(
    'INSERT INTO organizations (id, name, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
  )
    .bind(id, `Org ${id}`, 'active', T0, T0)
    .run();
  return id;
}

let n = 0;
const nextId = () => `org_team${String((n += 1))}`;

beforeEach(async () => {
  await env.DB.prepare('DELETE FROM org_services').run();
  await resetAuthz();
});

describe('customers', () => {
  it('hold an app’s permissions only while enrolled and active there', async () => {
    await user('ann');
    await bareOrg('org_bank');
    await member('org_bank', 'ann', 'owner');
    expect(await perms('ann', 'emanet', 'org_bank')).toEqual([]);
    expect(await perms('ann', 'kyc', 'org_bank')).toEqual([]);

    expect(await enrol(env.DB, T0, 'org_bank', 'emanet', 'ann')).toEqual({ ok: true });
    expect(await enrol(env.DB, T0, 'org_bank', 'emanet', 'ann')).toEqual({
      ok: false,
      reason: 'enrolled',
    });
    expect(await perms('ann', 'emanet', 'org_bank')).toContain('emanet:cases.write');
    // KYC isn't on.
    expect(await perms('ann', 'kyc', 'org_bank')).toEqual([]);

    expect(await setEnrolmentStatus(env.DB, T0 + 1, 'org_bank', 'emanet', 'suspended')).toBe(true);
    expect(await perms('ann', 'emanet', 'org_bank')).toEqual([]);
    expect(await setEnrolmentStatus(env.DB, T0 + 2, 'org_bank', 'emanet', 'active')).toBe(true);
    expect(await perms('ann', 'emanet', 'org_bank')).toContain('emanet:cases.read');

    expect(await enrolmentsOf(env.DB, 'org_bank')).toEqual([
      { service: 'emanet', status: 'active', enrolledAt: T0, updatedAt: T0 + 2 },
    ]);
    expect(await unenrol(env.DB, 'org_bank', 'emanet')).toBe(true);
    expect(await perms('ann', 'emanet', 'org_bank')).toEqual([]);
  });

  it('turns on any service of the catalog, refuses others, and lists an app’s customers for it', async () => {
    await user('x');
    await bareOrg('org_a');
    await bareOrg('org_b');
    // Every service is turned on per organization, also one without customers of its own.
    expect(await enrol(env.DB, T0, 'org_a', 'mcp', 'x')).toEqual({ ok: true });
    for (const unknown of ['nope', 'login']) {
      expect(await enrol(env.DB, T0, 'org_a', unknown, 'x')).toEqual({
        ok: false,
        reason: 'unknown_service',
      });
    }
    await enrol(env.DB, T0, 'org_a', 'kyc', 'x');
    await enrol(env.DB, T0, 'org_b', 'kyc', 'x');
    await env.DB.prepare("UPDATE organizations SET status = 'suspended' WHERE id = 'org_b'").run();
    expect((await customersOf(env.DB, 'kyc')).map((c) => [c.orgId, c.status, c.orgActive])).toEqual(
      [
        ['org_a', 'active', true],
        ['org_b', 'active', false],
      ],
    );
    const kyc = exports.Authorization({ props: { service: 'kyc' } });
    expect(await kyc.customers()).toEqual([
      { orgId: 'org_a', name: 'Org org_a', status: 'active' },
      { orgId: 'org_b', name: 'Org org_b', status: 'suspended' },
    ]);
    expect(await kyc.customer({ orgId: 'org_a' })).toEqual({
      status: 'active',
      name: 'Org org_a',
      since: T0,
    });
    // An organization that isn't KYC's customer reads as none, whatever Emanet thinks.
    await enrol(env.DB, T0, 'org_a', 'emanet', 'x');
    await env.DB.prepare(
      "DELETE FROM org_services WHERE service = 'kyc' AND org_id = 'org_a'",
    ).run();
    expect(await kyc.customer({ orgId: 'org_a' })).toBeNull();
  });
});

describe('app teams', () => {
  it('make their members the app’s staff, without making them 2earl staff', async () => {
    await owner('boss');
    await user('lead');
    await user('newbie');
    const made = await createTeam(env.DB, T0, 'emanet', 'boss', nextId);
    if (!made.ok) throw new Error('no team');
    const team = made.orgId;
    expect(await createTeam(env.DB, T0, 'emanet', 'boss', nextId)).toEqual({
      ok: false,
      reason: 'exists',
    });
    await member(team, 'lead', 'admin');
    await member(team, 'newbie', 'member');

    // The team's admin reviews in Merkez; a plain member holds nothing until given a role.
    expect(await perms('lead', 'emanet', null)).toEqual(['emanet:control.review']);
    expect(await perms('newbie', 'emanet', null)).toEqual([]);

    // A platform role given in the team counts across 2earl.
    const given = await assignRole(env, T0, {
      orgId: team,
      principal: { kind: 'user', id: 'newbie' },
      role: 'emanet:staff_finance',
      grantedBy: 'boss',
    });
    expect(given.ok).toBe(true);
    expect(await perms('newbie', 'emanet', null)).toEqual([
      'emanet:control.deliveries',
      'emanet:control.money',
      'emanet:control.review',
    ]);
    // Never inside the team as an organization, and never in KYC.
    expect(await perms('newbie', 'emanet', team)).toEqual([]);
    expect(await perms('newbie', 'kyc', null)).toEqual([]);

    // A customer's role, or another app's, isn't given in a team.
    for (const role of ['emanet:partner_admin', 'kyc:finance']) {
      expect(
        await assignRole(env, T0, {
          orgId: team,
          principal: { kind: 'user', id: 'lead' },
          role,
          grantedBy: 'boss',
        }),
      ).toEqual({ ok: false, reason: 'wrong_scope' });
    }
    // A team is never a customer.
    await expect(enrol(env.DB, T0, team, 'emanet', 'boss')).resolves.toEqual({
      ok: false,
      reason: 'not_customer',
    });
    await expect(
      env.DB.prepare(
        "INSERT INTO org_services (org_id, service, enrolled_at, updated_at) VALUES (?, 'kyc', 0, 0)",
      )
        .bind(team)
        .run(),
    ).rejects.toThrow();
    // Leaving the team ends it.
    await env.DB.prepare('DELETE FROM org_members WHERE org_id = ? AND user_id = ?')
      .bind(team, 'newbie')
      .run();
    expect(await perms('newbie', 'emanet', null)).toEqual([]);
  });

  it('gives only what the giver holds across 2earl, privileged roles by owners', async () => {
    await owner('boss');
    await user('lead');
    await user('newbie');
    const made = await createTeam(env.DB, T0, 'emanet', 'boss', nextId);
    if (!made.ok) throw new Error('no team');
    await member(made.orgId, 'lead', 'admin');
    await member(made.orgId, 'newbie', 'member');
    const asked = (actor: string, role: 'owner' | 'admin', grant: string) =>
      mayGrant(env, { userId: actor, role }, made.orgId, {
        role: grant,
        principal: { kind: 'user', id: 'newbie' },
      });
    expect(await asked('boss', 'owner', 'emanet:staff_finance')).toEqual({ ok: true });
    expect(await asked('lead', 'admin', 'emanet:staff_reviewer')).toEqual({ ok: true });
    expect(await asked('lead', 'admin', 'emanet:staff_finance')).toEqual({
      ok: false,
      reason: 'privileged',
    });
    expect(await asked('boss', 'owner', 'emanet:viewer')).toEqual({
      ok: false,
      reason: 'unknown_role',
    });
  });

  it('let the team’s service accounts act across 2earl for the app', async () => {
    await owner('boss');
    await staff('boss', 'admin');
    const made = await createTeam(env.DB, T0, 'kyc', 'boss', nextId);
    if (!made.ok) throw new Error('no team');
    await env.DB.prepare(
      `INSERT INTO service_accounts (id, org_id, name, client_id, resource, scopes, created_by, created_at)
       VALUES ('sa_ops', ?, 'Ops', 'sa_ops', 'https://kyc.2earl.com', 'kyc:sessions.read', 'boss', 0)`,
    )
      .bind(made.orgId)
      .run();
    await assignRole(env, T0, {
      orgId: made.orgId,
      principal: { kind: 'service_account', id: 'sa_ops' },
      role: 'kyc:support',
      grantedBy: 'boss',
    });
    const held = await effective(env, {
      subject: { type: 'service_account', id: 'sa_ops' },
      service: 'kyc',
    });
    expect([...held.permissions].sort()).toEqual(['kyc:operator.read', 'kyc:tenants.read']);
    // Not for another app.
    const other = await effective(env, {
      subject: { type: 'service_account', id: 'sa_ops' },
      service: 'emanet',
    });
    expect([...other.permissions]).toEqual([]);
  });
});

describe('Authorization.enrol, from an app’s back office', () => {
  it('turns the app on when the person deciding holds its enrol permission, and only then', async () => {
    // Whoever decides holds Emanet's staff role: here as 2earl staff, with the staff side open.
    await staffSide('emanet', false);
    const emanet = exports.Authorization({ props: { service: 'emanet' } });
    await user('boss');
    await user('nobody');
    await staff('boss', 'admin');
    await env.DB.prepare(
      "INSERT INTO organizations (id, name, status, created_at, updated_at) VALUES ('org_newbank', 'New Bank', 'active', 0, 0)",
    ).run();
    const refused = await emanet.enrol({ orgId: 'org_newbank', by: 'nobody' }).then(
      () => 'resolved',
      (e: unknown) => String(e),
    );
    expect(refused).toMatch(/doesn’t hold/);
    expect(await emanet.customer({ orgId: 'org_newbank' })).toBeNull();
    expect(await emanet.enrol({ orgId: 'org_newbank', by: 'boss' })).toEqual({
      status: 'active',
      enrolled: true,
    });
    expect((await emanet.customer({ orgId: 'org_newbank' }))?.status).toBe('active');
    // Already enrolled: no change, and a suspension isn't lifted.
    await env.DB.prepare(
      "UPDATE org_services SET status = 'suspended' WHERE org_id = 'org_newbank'",
    ).run();
    expect(await emanet.enrol({ orgId: 'org_newbank', by: 'boss' })).toEqual({
      status: 'suspended',
      enrolled: false,
    });
  });
});
