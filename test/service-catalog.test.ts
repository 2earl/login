import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { enrol, unenrol } from '../src/customers';
import { effective } from '../src/authz/engine';
import { createOrganization } from '../src/orgs';
import { createServiceAccount, orgServiceAccountResources } from '../src/service-accounts';
import {
  deleteService,
  ensureCatalog,
  getService,
  listServices,
  resolveAllResources,
  resolveService,
  serviceUse,
  setServiceEnabled,
  upsertService,
  validateAuthzManifest,
} from '../src/service-registry';
import { services } from '../src/services';
import { RES } from './resources';
import { FakeGoogle, NOW, makeApp, resetDatabase, signIn } from './helpers';

let userId: string;
let orgId: string;

beforeEach(async () => {
  await resetDatabase();
  const google = new FakeGoogle();
  await signIn(makeApp(google), google);
  userId = (await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>())?.id ?? '';
  orgId = (await createOrganization(env.DB, NOW, userId, 'Acme Bank')) ?? '';
});

/** DESIGN §4.38: the catalog is data, and every service is turned on per organization. */
describe('the service catalog', () => {
  it('holds the services the migrations seeded', async () => {
    const seeded = (await listServices(env.DB, true)).filter((s) => s.createdBy === null);
    expect(seeded.map((s) => [s.id, s.resource, s.deletionBinding, s.enabled])).toEqual([
      ['mcp', RES.MCP_RESOURCE, 'MCP_GATEWAY_EVENTS', true],
      ['promptshare', RES.PROMPTSHARE_RESOURCE, 'PROMPTSHARE_EVENTS', true],
      ['emanet', RES.EMANET_KURUMSAL_RESOURCE, 'EMANET_EVENTS', true],
      ['kyc', RES.KYC_RESOURCE, 'KYC_EVENTS', true],
      ['hr', RES.HR_RESOURCE, 'HR_EVENTS', true],
      ['books', 'https://books.2earl.com', 'BOOKS_EVENTS', true],
      ['meyl', 'https://meyl.app', 'MEYL_EVENTS', true],
    ]);
    const emanet = seeded.find((s) => s.id === 'emanet');
    expect(emanet?.endpoints.map((e) => e.resource)).toEqual([
      RES.EMANET_SAHA_RESOURCE,
      RES.EMANET_MERKEZ_RESOURCE,
    ]);
    expect(emanet?.firstPartyClients['emanet:partner']).toEqual([
      `${RES.EMANET_KURUMSAL_RESOURCE}/oauth/client.json`,
    ]);
    expect(emanet?.organizationEvents).toBe(true);
    // Which apps let customers sign up by themselves is in their manifests, not in code.
    expect(seeded.filter((s) => s.authz?.selfService).map((s) => s.id)).toEqual(['kyc', 'hr']);
  });

  it('keeps every seeded manifest whole when it is saved again from /admin/services', async () => {
    for (const s of await listServices(env.DB, true)) {
      if (!s.authz) continue;
      expect(validateAuthzManifest(s.id, s.authz), s.id).toEqual(s.authz);
    }
    const before = await getService(env.DB, 'emanet');
    if (!before) throw new Error('emanet is seeded');
    const saved = await upsertService(env.DB, NOW, { ...before, authz: before.authz }, userId);
    expect(saved.ok).toBe(true);
    const after = await getService(env.DB, 'emanet');
    expect({ ...after, updatedAt: 0 }).toEqual({ ...before, updatedAt: 0 });
  });

  it('offers an organization nothing until staff turn a service on for it', async () => {
    // Not even the MCP gateway, which has no customers of its own.
    expect(await orgServiceAccountResources(env, env.DB, orgId)).toEqual([]);
    const input = {
      orgId,
      name: 'Gateway client',
      resource: RES.MCP_RESOURCE,
      scopes: ['mcp:tools.read'],
      credential: { kind: 'secret' as const },
      createdBy: userId,
    };
    expect(await createServiceAccount(env, NOW, input)).toEqual({
      ok: false,
      reason: 'resource_not_granted',
    });

    expect(await enrol(env.DB, NOW, orgId, 'mcp', userId)).toEqual({ ok: true });
    expect((await orgServiceAccountResources(env, env.DB, orgId)).map((r) => r.resource)).toEqual([
      RES.MCP_RESOURCE,
      `${new URL(RES.MCP_RESOURCE).origin}/promptshare`,
      `${new URL(RES.MCP_RESOURCE).origin}/books`,
    ]);
    expect((await createServiceAccount(env, NOW, input)).ok).toBe(true);

    // Turned off again: nothing new can be made for it.
    expect(await unenrol(env.DB, orgId, 'mcp')).toBe(true);
    expect(await orgServiceAccountResources(env, env.DB, orgId)).toEqual([]);
  });

  it('gives an organization’s people nothing in a service that is not on for it', async () => {
    const query = { subject: { type: 'user' as const, id: userId }, orgId, context: { now: NOW } };
    expect((await effective(env, { ...query, service: 'emanet' })).permissions.size).toBe(0);
    await enrol(env.DB, NOW, orgId, 'emanet', userId);
    expect(
      (await effective(env, { ...query, service: 'emanet' })).permissions.has('emanet:cases.read'),
    ).toBe(true);
    // login's own permissions never depend on a service being on.
    expect((await effective(env, { ...query, service: 'login' })).permissions.size).toBeGreaterThan(
      0,
    );
  });

  it('switches a service off for everyone, and on again with what was set up', async () => {
    await enrol(env.DB, NOW, orgId, 'mcp', userId);
    expect(await setServiceEnabled(env.DB, NOW, 'mcp', false)).toBe(true);
    expect(await resolveService(env, 'mcp')).toBeUndefined();
    expect(await resolveAllResources(env)).not.toContain(RES.MCP_RESOURCE);
    expect(await orgServiceAccountResources(env, env.DB, orgId)).toEqual([]);
    expect(services().map((s) => s.id)).not.toContain('mcp');

    expect(await setServiceEnabled(env.DB, NOW, 'mcp', true)).toBe(true);
    expect((await resolveService(env, 'mcp'))?.name).toBe('2earl MCP gateway');
    expect((await orgServiceAccountResources(env, env.DB, orgId)).length).toBe(3);
  });

  it('notices a change another isolate made', async () => {
    await ensureCatalog(env.DB);
    // As another isolate would: straight to the table, with the version it bumps.
    await env.DB.prepare(
      "UPDATE registered_services SET name = 'Renamed', version = version + 1 WHERE id = 'hr'",
    ).run();
    expect((await resolveService(env, 'hr'))?.name).toBe('Renamed');
    await env.DB.prepare(
      "UPDATE registered_services SET name = '2earl HR', version = version + 1 WHERE id = 'hr'",
    ).run();
  });

  it('refuses a second service at an address, a service named login, and dropped endpoints', async () => {
    const base = {
      id: 'billing2',
      name: 'Billing',
      scopes: { 'billing2:read': 'Read invoices' },
    };
    expect(
      await upsertService(env.DB, NOW, { ...base, resource: RES.KYC_RESOURCE }, userId),
    ).toEqual({ ok: false, reason: 'resource_taken' });
    expect(
      await upsertService(
        env.DB,
        NOW,
        {
          ...base,
          resource: 'https://billing2.2earl.com',
          endpoints: [
            { name: 'Saha', resource: RES.EMANET_SAHA_RESOURCE, scopes: ['billing2:read'] },
          ],
        },
        userId,
      ),
    ).toEqual({ ok: false, reason: 'resource_taken' });
    expect(
      await upsertService(
        env.DB,
        NOW,
        {
          ...base,
          resource: 'https://billing2.2earl.com',
          endpoints: [
            { name: 'API', resource: 'https://api.billing2.2earl.com', scopes: ['other:x'] },
          ],
        },
        userId,
      ),
    ).toEqual({ ok: false, reason: 'invalid_endpoints' });
    expect(
      await upsertService(
        env.DB,
        NOW,
        { ...base, id: 'login', resource: 'https://x.2earl.com', scopes: { 'login:x': 'X' } },
        userId,
      ),
    ).toEqual({ ok: false, reason: 'reserved_id' });
  });

  it('deletes only a service nothing depends on', async () => {
    await enrol(env.DB, NOW, orgId, 'promptshare', userId);
    expect(await serviceUse(env.DB, 'promptshare')).toEqual({
      organizations: 1,
      serviceAccounts: 0,
      team: false,
      teamId: null,
      teamMembers: 0,
    });
    expect(await deleteService(env.DB, 'promptshare')).toEqual({ ok: false, reason: 'in_use' });
    expect(await getService(env.DB, 'promptshare')).not.toBeNull();

    const made = await upsertService(
      env.DB,
      NOW,
      {
        id: 'scratch',
        name: 'Scratch',
        resource: 'https://scratch.2earl.com',
        scopes: { 'scratch:read': 'Read' },
      },
      userId,
    );
    expect(made.ok).toBe(true);
    expect(await deleteService(env.DB, 'scratch')).toEqual({ ok: true });
    expect(await deleteService(env.DB, 'scratch')).toEqual({ ok: false, reason: 'unknown' });
  });
});
