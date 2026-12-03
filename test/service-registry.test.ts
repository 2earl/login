import { RES } from './resources';
import { env, exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { enrol } from '../src/customers';
import { effective } from '../src/authz/engine';
import { attachIamPolicy, createIamPolicy } from '../src/authz/iam';
import { assignRole, createCustomRole } from '../src/authz/store';
import { createRequest, grantSupport } from '../src/authz/requests';
import { explain } from '../src/authz/reviews';
import { pendingNotices } from '../src/deletion-notices';
import { createServiceAccount, orgServiceAccountResources } from '../src/service-accounts';
import {
  resolveAllResources,
  resolveAllScopes,
  resolveCustomerServices,
  resolveService,
  resolveServiceForResource,
  resolveTeamServices,
  upsertService,
} from '../src/service-registry';
import { createOrganization } from '../src/orgs';
import { FakeGoogle, NOW, makeApp, resetDatabase, signIn } from './helpers';

let google: FakeGoogle;
let app: ReturnType<typeof makeApp>;

beforeEach(async () => {
  await resetDatabase();
  google = new FakeGoogle();
  app = makeApp(google);
});

describe('dynamic service registry', () => {
  it('registers a new service in D1 without redeploying login and exposes it to OAuth, customers, and teams', async () => {
    const res = await upsertService(
      env.DB,
      NOW,
      {
        id: 'billing',
        name: '2earl Billing',
        resource: 'https://billing.2earl.com',
        scopes: {
          'billing:invoices.read': 'Read your organization’s invoices',
          'billing:plans.write': 'Manage billing plans',
        },
        dpop: true,
        organizationEvents: true,
        deletionWebhookUrl: 'https://billing.2earl.com/hooks/account-events',
        authz: {
          customers: true,
          permissions: {
            'billing:invoices.read': 'Read invoices',
            'billing:plans.write': 'Manage plans',
            'billing:operator.manage': 'Administer billing',
          },
          roles: {
            'billing:viewer': {
              name: 'Billing viewer',
              assignable: 'org',
              permissions: ['billing:invoices.read'],
            },
            'billing:staff': {
              name: 'Billing staff',
              assignable: 'platform',
              permissions: ['billing:operator.manage'],
            },
          },
          orgDefaults: { owner: 'billing:viewer' },
          teamDefaults: { owner: 'billing:staff' },
          scopeGrants: {
            'billing:invoices.read': ['billing:invoices.read'],
            'billing:plans.write': ['billing:plans.write'],
          },
        },
      },
      'usr_owner',
    );
    expect(res.ok).toBe(true);

    expect((await resolveService(env, 'billing'))?.name).toBe('2earl Billing');
    expect((await resolveServiceForResource(env, 'https://billing.2earl.com'))?.id).toBe('billing');
    expect(await resolveAllResources(env)).toContain('https://billing.2earl.com');
    expect((await resolveCustomerServices(env)).some((s) => s.id === 'billing')).toBe(true);
    expect((await resolveTeamServices(env)).some((s) => s.id === 'billing')).toBe(true);
  });

  it('allows Authorization.checkIam for non-authz services like mcp and promptshare', async () => {
    const mcpAuthz = exports.Authorization({ props: { service: 'mcp' } });
    const psAuthz = exports.Authorization({ props: { service: 'promptshare' } });

    const r1 = await mcpAuthz.checkIam({
      subject: { type: 'user', id: 'user-1' },
      action: 'mcp:notes.read',
      orgId: null,
    });
    expect(r1.decision).toBe('neutral');
    expect(r1.boundaryBlocked).toBe(false);

    const r2 = await psAuthz.checkIam({
      subject: { type: 'user', id: 'user-1' },
      action: 'promptshare:account',
      orgId: null,
    });
    expect(r2.decision).toBe('neutral');
  });
});

describe('organization service accounts & IAM effective()', () => {
  it('shows and allows only granted customer apps for organization service accounts', async () => {
    await signIn(app, google);
    const userRow = await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>();
    const userId = userRow?.id ?? '';
    const orgId = await createOrganization(env.DB, NOW, userId, 'Acme Corp');
    expect(orgId).toMatch(/^org_/);
    if (!orgId) return;

    // Before enrolment: kyc and emanet must NOT appear in orgServiceAccountResources
    const before = await orgServiceAccountResources(env, env.DB, orgId);
    expect(before.some((r) => r.resource === RES.KYC_RESOURCE)).toBe(false);
    expect(before.some((r) => r.resource === RES.EMANET_KURUMSAL_RESOURCE)).toBe(false);

    // Attempting to create a service account for un-enrolled KYC must fail
    const denied = await createServiceAccount(env, NOW, {
      orgId,
      name: 'Unenrolled KYC',
      resource: RES.KYC_RESOURCE,
      scopes: ['kyc:sessions.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    expect(denied).toEqual({ ok: false, reason: 'resource_not_granted' });

    // Enrol Acme Corp in KYC
    const enrolled = await enrol(env.DB, NOW, orgId, 'kyc', userId);
    expect(enrolled).toEqual({ ok: true });

    const after = await orgServiceAccountResources(env, env.DB, orgId);
    expect(after.some((r) => r.resource === RES.KYC_RESOURCE)).toBe(true);
    expect(after.some((r) => r.resource === RES.EMANET_KURUMSAL_RESOURCE)).toBe(false);

    const allowed = await createServiceAccount(env, NOW, {
      orgId,
      name: 'Enrolled KYC',
      resource: RES.KYC_RESOURCE,
      scopes: ['kyc:sessions.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    expect(allowed.ok).toBe(true);
  });

  it('applies IAM explicit deny and permission boundaries inside effective() for permissionsOf()', async () => {
    await signIn(app, google);
    const userRow = await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>();
    const userId = userRow?.id ?? '';
    const orgId = await createOrganization(env.DB, NOW, userId, 'Acme IAM');
    expect(orgId).toMatch(/^org_/);
    if (!orgId) return;
    await enrol(env.DB, NOW, orgId, 'kyc', userId);

    const before = await effective(env, {
      subject: { type: 'user', id: userId },
      service: 'kyc',
      orgId,
      context: { now: NOW },
    });
    expect(before.permissions.has('kyc:data.delete')).toBe(true);
    expect(before.permissions.has('kyc:sessions.read')).toBe(true);

    // Attach explicit deny for kyc:data.delete
    const denyPol = await createIamPolicy(env.DB, NOW, {
      orgId,
      name: 'Deny data delete',
      effect: 'deny',
      actions: ['kyc:data.delete'],
      resources: ['*'],
      createdBy: userId,
    });
    expect(denyPol.ok).toBe(true);
    if (!denyPol.ok) return;
    await attachIamPolicy(env.DB, NOW, {
      orgId,
      policyId: denyPol.policy.id,
      principalType: 'user',
      principalId: userId,
      createdBy: userId,
    });

    const afterDeny = await effective(env, {
      subject: { type: 'user', id: userId },
      service: 'kyc',
      orgId,
      context: { now: NOW },
    });
    expect(afterDeny.permissions.has('kyc:data.delete')).toBe(false);
    expect(afterDeny.permissions.has('kyc:sessions.read')).toBe(true);
  });

  it('supports custom roles, assignments, access requests, support grants, explain, scopes, and deletion notices for dynamic services', async () => {
    await signIn(app, google);
    const userRow = await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>();
    const userId = userRow?.id ?? '';
    const orgId = await createOrganization(env.DB, NOW, userId, 'Dynamic Authz Org');
    expect(orgId).toMatch(/^org_/);
    if (!orgId) return;

    const reg = await upsertService(
      env.DB,
      NOW,
      {
        id: 'vault',
        name: '2earl Vault',
        resource: 'https://vault.2earl.com',
        scopes: { 'vault:secrets.read': 'Read organization secrets' },
        authz: {
          customers: true,
          supportRole: 'vault:support',
          resourceTypes: ['vault'],
          permissions: {
            'vault:secrets.read': 'Read secrets',
            'vault:secrets.write': 'Write secrets',
          },
          roles: {
            'vault:reader': {
              name: 'Secret reader',
              assignable: 'org',
              permissions: ['vault:secrets.read'],
            },
            'vault:writer': {
              name: 'Secret writer',
              assignable: 'org',
              permissions: ['vault:secrets.read', 'vault:secrets.write'],
            },
            'vault:support': {
              name: 'Vault support',
              assignable: 'platform',
              permissions: ['vault:secrets.read'],
            },
          },
          orgDefaults: { owner: 'vault:writer' },
          scopeGrants: { 'vault:secrets.read': ['vault:secrets.read'] },
        },
      },
      userId,
    );
    expect(reg.ok).toBe(true);

    const allScopes = await resolveAllScopes(env);
    expect(allScopes['vault:secrets.read']).toBe('Read organization secrets');

    const custom = await createCustomRole(env.DB, NOW, {
      orgId,
      service: 'vault',
      name: 'Auditor Vault',
      permissions: ['vault:secrets.read'],
      createdBy: userId,
    });
    expect(custom.ok).toBe(true);

    const assigned = await assignRole(env, NOW, {
      orgId,
      principal: { kind: 'user', id: userId },
      role: 'vault:reader',
      resource: { type: 'vault', id: 'prod' },
      grantedBy: userId,
    });
    expect(assigned.ok).toBe(true);

    const req = await createRequest(env.DB, NOW, {
      orgId,
      requester: userId,
      role: 'vault:reader',
      hours: 4,
      reason: 'Need temporary vault access for deploy',
    });
    expect(req.ok).toBe(true);

    const sup = await grantSupport(env.DB, NOW, {
      orgId,
      service: 'vault',
      hours: 2,
      reason: 'Investigating secret rotation issue',
      grantedBy: userId,
    });
    expect(sup.ok).toBe(true);

    const sources = await explain(env.DB, NOW, { orgId, userId, service: 'vault' });
    expect(sources.some((s) => s.kind === 'default' && s.role === 'vault:writer')).toBe(true);

    await env.DB.prepare(
      'INSERT INTO deletion_notices (service, user_id, created_at) VALUES (?, ?, ?)',
    )
      .bind('vault', 'usr_deleted_1', NOW)
      .run();
    const notices = await pendingNotices(env.DB);
    expect(notices.find((n) => n.service === 'vault')?.name).toBe('2earl Vault');
  });
});
