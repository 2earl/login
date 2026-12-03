import { env, exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createTeam, enrol, removedByStaff, unenrol } from '../src/customers';
import { NOW, count, resetDatabase } from './helpers';

/** DESIGN §4.40: organizations that apps make, and what apps may turn on by themselves. */

const p = exports.OrganizationProvisioning;
const as = (service: string) => exports.OrganizationProvisioning({ props: { service } });

async function user(id: string, address: string) {
  await env.DB.prepare(
    "INSERT INTO users (id, status, primary_email, created_at, updated_at) VALUES (?, 'active', ?, 0, 0)",
  )
    .bind(id, address)
    .run();
}

let n = 0;
const nextId = () => `org_team_${String((n += 1))}`;

beforeEach(async () => {
  await resetDatabase();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM org_service_removals'),
    env.DB.prepare('DELETE FROM org_provisions'),
  ]);
  await user('boss', 'boss@2earl.example');
  await user('operator', 'operator@2earl.example');
  await user('stranger', 'stranger@elsewhere.example');
  await user('contact', 'ops@bank.example');
  await user('other', 'other@bank.example');
});

describe('who may invite a company to an app', () => {
  it('accepts the app’s own staff who hold its enrol permission, not anyone else', async () => {
    // The KYC team's owner holds kyc:platform_admin, and with it kyc:tenants.manage, without
    // being 2earl staff: the invitation they sent in KYC's back office must work.
    const team = await createTeam(env.DB, NOW, 'kyc', 'operator', nextId);
    expect(team.ok).toBe(true);
    const request = {
      ownerId: 'contact',
      email: 'ops@bank.example',
      name: 'Örnek Bank A.Ş.',
      service: 'kyc',
    };
    expect(await p.create({ ...request, invitedBy: 'stranger' })).toEqual({
      ok: false,
      reason: 'not_staff',
    });
    const made = await p.create({ ...request, invitedBy: 'operator' });
    expect(made.ok).toBe(true);
    // KYC's team gives nothing in Emanet.
    expect(await p.create({ ...request, service: 'emanet', invitedBy: 'operator' })).toEqual({
      ok: false,
      reason: 'not_staff',
    });
  });
});

describe('an invitation makes one organization', () => {
  it('answers a repeated request with the organization it already made', async () => {
    await createTeam(env.DB, NOW, 'emanet', 'boss', nextId);
    const request = {
      ownerId: 'contact',
      email: 'ops@bank.example',
      name: 'Örnek Bank A.Ş.',
      invitedBy: 'boss',
      service: 'emanet',
      ref: 'onb_01HZX',
    };
    const first = await p.create(request);
    if (!first.ok) throw new Error(first.reason);
    // The app failed after login made the organization, and the person tries again.
    expect(await p.create(request)).toEqual({ ok: true, orgId: first.orgId });
    expect(await p.create({ ...request, name: 'Another name' })).toEqual({
      ok: true,
      orgId: first.orgId,
    });
    expect(await count('organizations', "kind = 'customer'")).toBe(1);
    // Someone else can't take the same invitation's organization, or learn its ID.
    expect(await p.create({ ...request, ownerId: 'other', email: 'other@bank.example' })).toEqual({
      ok: false,
      reason: 'ref_used',
    });
    // Another service's invitation with the same reference is another invitation.
    await createTeam(env.DB, NOW, 'kyc', 'operator', nextId);
    const kyc = await p.create({ ...request, service: 'kyc', invitedBy: 'operator' });
    expect(kyc.ok && kyc.orgId !== first.orgId).toBe(true);
    // Without a reference nothing is remembered, as before.
    const again = await p.create({
      ownerId: request.ownerId,
      email: request.email,
      name: request.name,
      invitedBy: request.invitedBy,
      service: request.service,
    });
    expect(again.ok && again.orgId !== first.orgId).toBe(true);
  });
});

describe('a binding acts for its own service', () => {
  it('refuses another service’s name from a binding that declares its service', async () => {
    expect(
      await as('emanet').createSelfService({ ownerId: 'contact', name: 'Örnek', service: 'kyc' }),
    ).toEqual({ ok: false, reason: 'wrong_service' });
    expect(
      await as('emanet').create({
        ownerId: 'contact',
        email: 'ops@bank.example',
        name: 'Örnek',
        invitedBy: 'boss',
        service: 'kyc',
      }),
    ).toEqual({ ok: false, reason: 'wrong_service' });
    const made = await as('kyc').createSelfService({
      ownerId: 'contact',
      name: 'Örnek',
      service: 'kyc',
    });
    if (!made.ok) throw new Error(made.reason);
    expect(
      await as('hr').enrolSelfService({ userId: 'contact', orgId: made.orgId, service: 'kyc' }),
    ).toEqual({ ok: false, reason: 'wrong_service' });
    expect(await count('organizations', "kind = 'customer'")).toBe(1);
  });
});

describe('a service 2earl staff removed', () => {
  it('stays off until staff turn it on again; the customer can’t', async () => {
    const made = await p.createSelfService({ ownerId: 'contact', name: 'Örnek', service: 'kyc' });
    if (!made.ok) throw new Error(made.reason);
    const { orgId } = made;
    const ask = () => p.enrolSelfService({ userId: 'contact', orgId, service: 'kyc' });
    expect(await ask()).toEqual({ ok: true, status: 'active', enrolled: false });

    expect(await unenrol(env.DB, orgId, 'kyc', { by: 'boss', now: NOW })).toBe(true);
    expect(await removedByStaff(env.DB, orgId, 'kyc')).toBe(true);
    // What KYC's console does when the owner signs in: before, this turned KYC back on.
    expect(await ask()).toEqual({ ok: false, reason: 'not_customer', removed: true });
    expect(await count('org_services', 'service = ?', 'kyc')).toBe(0);
    // Another self-service app was not removed, so it is still the customer's to turn on.
    expect(await p.enrolSelfService({ userId: 'contact', orgId, service: 'hr' })).toEqual({
      ok: true,
      status: 'active',
      enrolled: true,
    });

    // Staff turn it on again: the removal is lifted.
    expect(await enrol(env.DB, NOW, orgId, 'kyc', 'boss')).toEqual({ ok: true });
    expect(await removedByStaff(env.DB, orgId, 'kyc')).toBe(false);
    expect(await ask()).toEqual({ ok: true, status: 'active', enrolled: false });

    // A removal without a record (an app's own tidy-up) is not staff's decision.
    expect(await unenrol(env.DB, orgId, 'kyc')).toBe(true);
    expect(await ask()).toEqual({ ok: true, status: 'active', enrolled: true });
  });
});
