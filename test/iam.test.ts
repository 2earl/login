import { RES } from './resources';
import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { check, effective, explainCheck } from '../src/authz/engine';
import { attachIamPolicy, createIamPolicy, evaluateIamDecision } from '../src/authz/iam';
import { setOAuthClock } from '../src/oauth';
import { createServiceAccount } from '../src/service-accounts';
import { enrolInApps } from './enrol';
import {
  FakeGoogle,
  ORIGIN,
  call,
  count,
  freshIp,
  resetDatabase,
  signIn,
  testJwks,
} from './helpers';

const FORM = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Origin: ORIGIN,
  'Sec-Fetch-Site': 'same-origin',
};

let now: number;
let app: ReturnType<typeof createApp>;
let google: FakeGoogle;
let session: string;
let userId: string;
let orgId: string;

beforeEach(async () => {
  await resetDatabase();
  now = Math.floor(Date.now() / 1000);
  setOAuthClock(() => now);
  google = new FakeGoogle();
  app = createApp({ fetch: google.fetch, googleJwks: testJwks, now: () => now });
  session = (await signIn(app, google, { claims: { iat: now, exp: now + 3600 } })).session ?? '';
  userId = (await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>())?.id ?? '';

  const created = await call(app, '/orgs', {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams({ name: 'IAM Corp', slug: 'iam-corp' }),
    cookies: { '__Host-session': session },
    ip: freshIp(),
  });
  orgId = /\/orgs\/([^?/]+)/.exec(created.headers.get('Location') ?? '')?.[1] ?? '';
  await enrolInApps(orgId);
});

describe('Full IAM Policy Engine', () => {
  it('enforces explicit Deny over RBAC Allow, wildcard actions, and resource patterns', async () => {
    // Owner has kyc:sessions.read and kyc:data.delete via RBAC orgDefaults.
    const before = await explainCheck(env, {
      subject: { type: 'user', id: userId },
      action: 'kyc:data.delete',
      orgId,
      resource: { type: 'case', id: 'c_123/doc' },
      context: { now },
    });
    expect(before.allowed).toBe(true);
    expect(before.reason).toBe('rbac_allow');

    // Attach an explicit Deny on kyc:data.* for case:c_123/*.
    const denyPol = await createIamPolicy(env.DB, now, {
      orgId,
      name: 'Deny Case Deletion',
      effect: 'deny',
      actions: ['kyc:data.*'],
      resources: ['case:c_123/*'],
      createdBy: userId,
    });
    if (!denyPol.ok) throw new Error(denyPol.reason);

    await attachIamPolicy(env.DB, now, {
      policyId: denyPol.policy.id,
      orgId,
      principalType: 'user',
      principalId: userId,
      createdBy: userId,
    });

    // Denied on matching resource.
    const denied = await explainCheck(env, {
      subject: { type: 'user', id: userId },
      action: 'kyc:data.delete',
      orgId,
      resource: { type: 'case', id: 'c_123/doc' },
      context: { now },
    });
    expect(denied.allowed).toBe(false);
    expect(denied.reason).toBe('explicit_deny');

    // Still allowed on non-matching resource.
    const otherRes = await check(env, {
      subject: { type: 'user', id: userId },
      action: 'kyc:data.delete',
      orgId,
      resource: { type: 'case', id: 'c_999/doc' },
      context: { now },
    });
    expect(otherRes).toBe(true);
  });

  it('caps permissions using Permission Boundaries and expires JIT attachments', async () => {
    const boundary = await createIamPolicy(env.DB, now, {
      orgId,
      name: 'Read-Only Boundary',
      effect: 'allow',
      actions: ['kyc:sessions.read'],
      resources: ['*'],
      createdBy: userId,
    });
    if (!boundary.ok) throw new Error(boundary.reason);

    await attachIamPolicy(env.DB, now, {
      policyId: boundary.policy.id,
      orgId,
      principalType: 'user',
      principalId: userId,
      isBoundary: true,
      expiresAt: now + 300,
      createdBy: userId,
    });

    // kyc:sessions.read is within the boundary -> allowed.
    expect(
      await check(env, {
        subject: { type: 'user', id: userId },
        action: 'kyc:sessions.read',
        orgId,
        context: { now },
      }),
    ).toBe(true);

    // kyc:data.delete is outside the boundary -> blocked even for org owner!
    const blocked = await explainCheck(env, {
      subject: { type: 'user', id: userId },
      action: 'kyc:data.delete',
      orgId,
      context: { now },
    });
    expect(blocked.allowed).toBe(false);
    expect(blocked.reason).toBe('boundary_blocked');

    // Once the boundary attachment expires, normal RBAC applies again.
    expect(
      await check(env, {
        subject: { type: 'user', id: userId },
        action: 'kyc:data.delete',
        orgId,
        context: { now: now + 301 },
      }),
    ).toBe(true);
  });

  it('evaluates service_account principals and non-manifest services via evaluateIamDecision', async () => {
    const sa = await createServiceAccount(env, now, {
      orgId,
      name: 'MCP Bot',
      resource: RES.MCP_RESOURCE,
      scopes: ['mcp:tools.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!sa.ok) throw new Error(sa.reason);

    const denyMcp = await createIamPolicy(env.DB, now, {
      orgId,
      name: 'Deny MCP Tools',
      effect: 'deny',
      actions: ['mcp:tools.*'],
      resources: ['*'],
      createdBy: userId,
    });
    if (!denyMcp.ok) throw new Error(denyMcp.reason);

    await attachIamPolicy(env.DB, now, {
      policyId: denyMcp.policy.id,
      orgId,
      principalType: 'service_account',
      principalId: sa.account.id,
      createdBy: userId,
    });

    const evalRes = await evaluateIamDecision(env.DB, {
      subject: { type: 'service_account', id: sa.account.id },
      orgId,
      action: 'mcp:tools.read',
      resourceKey: '*',
      context: { now },
    });
    expect(evalRes.decision).toBe('deny');
    expect(evalRes.matchedPolicies[0]?.name).toBe('Deny MCP Tools');
  });

  it('manages IAM policies, attachments, and policy simulator via /orgs/:org/iam', async () => {
    await env.DB.prepare("UPDATE sessions SET aal = 'aal2', aal2_at = ?").bind(now).run();

    const getRes = await call(app, `/orgs/${orgId}/iam`, {
      cookies: { '__Host-session': session },
      ip: freshIp(),
    });
    expect(getRes.status).toBe(200);
    expect(await getRes.text()).toContain('Policy simulator');

    const createRes = await call(app, `/orgs/${orgId}/iam`, {
      method: 'POST',
      headers: FORM,
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'create_policy',
        name: 'Block Evidence',
        effect: 'deny',
        actions: 'kyc:evidence.read',
        resources: '*',
      }),
      ip: freshIp(),
    });
    expect(createRes.status).toBe(200);
    expect(await createRes.text()).toContain('IAM policy created.');

    const policy = await env.DB.prepare('SELECT id FROM iam_policies WHERE org_id = ?')
      .bind(orgId)
      .first<{ id: string }>();
    expect(policy?.id).toBeTruthy();

    const attachRes = await call(app, `/orgs/${orgId}/iam`, {
      method: 'POST',
      headers: FORM,
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'attach_policy',
        policy_id: policy?.id ?? '',
        principal: `user:${userId}`,
        ttl_minutes: '30',
      }),
      ip: freshIp(),
    });
    expect(attachRes.status).toBe(200);
    expect(await attachRes.text()).toContain('IAM policy attached.');

    const simRes = await call(app, `/orgs/${orgId}/iam`, {
      method: 'POST',
      headers: FORM,
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'simulate',
        principal: `user:${userId}`,
        sim_action: 'kyc:evidence.read',
      }),
      ip: freshIp(),
    });
    expect(simRes.status).toBe(200);
    const simHtml = await simRes.text();
    expect(simHtml).toContain('Denied');
    expect(simHtml).toContain('explicit_deny');
    expect(simHtml).toContain('Block Evidence');

    expect(await count('iam_policies')).toBe(1);
    expect(await count('iam_policy_attachments')).toBe(1);
  });

  it('prevents org IAM allow policies from escalating to platform-only permissions', async () => {
    await env.DB.prepare("UPDATE sessions SET aal = 'aal2', aal2_at = ?").bind(now).run();

    // Even a wildcard allow policy in a customer org cannot grant platform/Merkez permissions.
    const wildAllow = await createIamPolicy(env.DB, now, {
      orgId,
      name: 'Wildcard Allow',
      effect: 'allow',
      actions: ['*'],
      resources: ['*'],
      createdBy: userId,
    });
    expect(wildAllow.ok).toBe(true);
    if (!wildAllow.ok) return;
    await attachIamPolicy(env.DB, now, {
      orgId,
      policyId: wildAllow.policy.id,
      principalType: 'user',
      principalId: userId,
    });

    // Platform-only Emanet Merkez permission must NOT be granted in customer org scope.
    expect(
      await check(env, {
        subject: { type: 'user', id: userId },
        action: 'emanet:control.money',
        orgId,
        context: { now },
      }),
    ).toBe(false);
    const eff = await effective(env, {
      subject: { type: 'user', id: userId },
      service: 'emanet',
      orgId,
      context: { now },
    });
    expect(eff.permissions.has('emanet:control.money')).toBe(false);
    expect(eff.permissions.has('emanet:control.review')).toBe(false);

    // /orgs/:org/iam does not expose platform-only actions and rejects explicit allow policies for them.
    const iamHtml = await (
      await call(app, `/orgs/${orgId}/iam`, {
        cookies: { '__Host-session': session },
        ip: freshIp(),
      })
    ).text();
    expect(iamHtml).not.toContain('emanet:control.money');
    expect(iamHtml).not.toContain('login:staff.');

    const forgedAllow = await call(app, `/orgs/${orgId}/iam`, {
      method: 'POST',
      headers: FORM,
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'create_policy',
        name: 'Escalate Merkez',
        effect: 'allow',
        actions: 'emanet:control.money',
        resources: '*',
      }),
      ip: freshIp(),
    });
    expect(forgedAllow.status).toBe(400);
    expect(await forgedAllow.text()).toContain('aren’t available in this organization');
  });

  it('blocks login:* actions, wildcards, unenrolled services, non-members, and cross-tenant IDOR on /orgs/:org/iam', async () => {
    await env.DB.prepare("UPDATE sessions SET aal = 'aal2', aal2_at = ?").bind(now).run();

    // 1. /orgs/:org/iam never exposes login:* permissions (e.g. login:owners.manage).
    const iamHtml = await (
      await call(app, `/orgs/${orgId}/iam`, {
        cookies: { '__Host-session': session },
        ip: freshIp(),
      })
    ).text();
    expect(iamHtml).not.toContain('login:owners.manage');
    expect(iamHtml).not.toContain('login:members.manage');

    // 2. Wildcard *, login:*, and platform prefix allow policies are rejected by create_policy.
    for (const badAction of ['*', 'login:*', 'login:owners.manage', 'emanet:control.*']) {
      const res = await call(app, `/orgs/${orgId}/iam`, {
        method: 'POST',
        headers: FORM,
        cookies: { '__Host-session': session },
        body: new URLSearchParams({
          action: 'create_policy',
          name: `Bad ${badAction}`,
          effect: 'allow',
          actions: badAction,
          resources: '*',
        }),
        ip: freshIp(),
      });
      expect(res.status).toBe(400);
    }

    // Valid enrolled-service wildcard allow policy is still accepted.
    const goodWild = await call(app, `/orgs/${orgId}/iam`, {
      method: 'POST',
      headers: FORM,
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'create_policy',
        name: 'KYC Sessions',
        effect: 'allow',
        actions: 'kyc:sessions.*',
        resources: '*',
      }),
      ip: freshIp(),
    });
    expect(goodWild.status).toBe(200);

    // 3. Even if a wildcard Allow policy is attached directly in DB to an outsider (non-member),
    //    or to a member for login:* or an unenrolled service, engine.ts NEVER grants access.
    const outsiderId = 'usr_outsider_test';
    await env.DB.prepare(
      `INSERT INTO users (id, primary_email, status, created_at, updated_at)
       VALUES (?, 'outsider@example.com', 'active', ?, ?)`,
    )
      .bind(outsiderId, now, now)
      .run();

    const wild = await createIamPolicy(env.DB, now, {
      orgId,
      name: 'Wildcard DB',
      effect: 'allow',
      actions: ['*'],
      resources: ['*'],
      createdBy: userId,
    });
    if (!wild.ok) throw new Error(wild.reason);
    await attachIamPolicy(env.DB, now, {
      orgId,
      policyId: wild.policy.id,
      principalType: 'user',
      principalId: outsiderId,
    });

    // Outsider (not a member of orgId) gets NOTHING from IAM allow.
    expect(
      await check(env, {
        subject: { type: 'user', id: outsiderId },
        action: 'kyc:sessions.read',
        orgId,
        context: { now },
      }),
    ).toBe(false);
    expect(
      await check(env, {
        subject: { type: 'user', id: outsiderId },
        action: 'login:owners.manage',
        orgId,
        context: { now },
      }),
    ).toBe(false);
    const outsiderEff = await effective(env, {
      subject: { type: 'user', id: outsiderId },
      service: 'kyc',
      orgId,
      context: { now },
    });
    expect(outsiderEff.permissions.size).toBe(0);

    // Unenrolled service (suspend kyc in org_services) also gets NOTHING even for an active member.
    await env.DB.prepare(
      "UPDATE org_services SET status = 'suspended' WHERE org_id = ? AND service = 'kyc'",
    )
      .bind(orgId)
      .run();
    await attachIamPolicy(env.DB, now, {
      orgId,
      policyId: wild.policy.id,
      principalType: 'user',
      principalId: userId,
    });
    expect(
      await check(env, {
        subject: { type: 'user', id: userId },
        action: 'kyc:sessions.read',
        orgId,
        context: { now },
      }),
    ).toBe(false);

    // 4. attach_policy and simulate reject outsiders (cross-tenant IDOR) and login:* actions.
    const badAttach = await call(app, `/orgs/${orgId}/iam`, {
      method: 'POST',
      headers: FORM,
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'attach_policy',
        policy_id: wild.policy.id,
        principal: `user:${outsiderId}`,
      }),
      ip: freshIp(),
    });
    expect(badAttach.status).toBe(400);

    const badSimUser = await call(app, `/orgs/${orgId}/iam`, {
      method: 'POST',
      headers: FORM,
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'simulate',
        principal: `user:${outsiderId}`,
        sim_action: 'emanet:cases.read',
      }),
      ip: freshIp(),
    });
    expect(badSimUser.status).toBe(400);

    const badSimLogin = await call(app, `/orgs/${orgId}/iam`, {
      method: 'POST',
      headers: FORM,
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'simulate',
        principal: `user:${userId}`,
        sim_action: 'login:owners.manage',
      }),
      ip: freshIp(),
    });
    expect(badSimLogin.status).toBe(400);
  });
});
