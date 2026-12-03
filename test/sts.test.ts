import { RES } from './resources';
import { createHash, randomBytes } from 'node:crypto';
import { env } from 'cloudflare:workers';
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { connectedApps } from '../src/connected-apps';
import { authorizationServer, setOAuthClock } from '../src/oauth';
import { publicKeys } from '../src/oidc';
import { createResourceServer } from '../src/introspection';
import { createServiceAccount } from '../src/service-accounts';
import { ACCESS_TOKEN_TYPE } from '../src/sts';
import { JWT_ACCESS_TOKEN_TYPE } from '../src/sts-jwt';
import { upsertStsPolicy } from '../src/sts-policies';
import { checkAccessToken } from '../src/token-check';
import { enrolInApps } from './enrol';
import { makeStaff } from './staff-helpers';
import {
  FakeGoogle,
  ORIGIN,
  call,
  consentBody,
  count,
  freshIp,
  parseConsent,
  resetDatabase,
  setCookies,
  signIn,
  testJwks,
} from './helpers';

const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' };

let now: number;
let app: ReturnType<typeof createApp>;
let google: FakeGoogle;
let session: string;
let userId: string;
let orgId: string;
let clientId: string;
let kycRs: { id: string; secret: string };
let mcpRs: { id: string; secret: string };

const basic = (id: string, secret: string) =>
  `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`;

async function issueUserToken(
  options: {
    scope?: string;
    resource?: string;
    dpop?: string;
  } = {},
) {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const query = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: 'https://client.example/callback',
    scope: options.scope ?? 'mcp:tools.read mcp:promptshare.read',
    state: 's',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    resource: options.resource ?? RES.MCP_RESOURCE,
  });
  const consent = await call(app, `/authorize?${query.toString()}`, {
    cookies: { '__Host-session': session },
    ip: freshIp(),
  });
  const handle = parseConsent(await consent.text());
  const scopes = (options.scope ?? 'mcp:tools.read mcp:promptshare.read').split(' ');
  const body = consentBody(handle, { decision: 'approve' });
  for (const s of scopes) body.append('scope', s);
  const approved = await call(app, '/authorize', {
    method: 'POST',
    headers: { ...FORM, Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' },
    body,
    cookies: { '__Host-session': session, ...setCookies(consent) },
    ip: freshIp(),
  });
  const code = new URL(approved.headers.get('Location') ?? '').searchParams.get('code') ?? '';
  const headers: Record<string, string> = { ...FORM };
  if (options.dpop) headers.DPoP = options.dpop;
  const tok = await call(app, '/oauth/token', {
    method: 'POST',
    headers,
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: 'https://client.example/callback',
      client_id: clientId,
      code_verifier: verifier,
      resource: options.resource ?? RES.MCP_RESOURCE,
    }),
    ip: freshIp(),
  });
  expect(tok.status).toBe(200);
  return tok.json<{
    access_token: string;
    expires_in: number;
    scope: string;
    token_type: string;
  }>();
}

async function makeDpopProof(
  keyPair: Awaited<ReturnType<typeof generateKeyPair>>,
  htm: string,
  htu: string,
  ath?: string,
) {
  const jwk = await exportJWK(keyPair.publicKey);
  return new SignJWT({
    htm,
    htu,
    jti: randomBytes(12).toString('base64url'),
    ...(ath ? { ath } : {}),
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk })
    .setIssuedAt(now)
    .sign(keyPair.privateKey);
}

async function introspect(rs: { id: string; secret: string }, token: string) {
  const res = await call(app, '/oauth/introspect', {
    method: 'POST',
    headers: { ...FORM, Authorization: basic(rs.id, rs.secret) },
    body: new URLSearchParams({ token }),
    ip: freshIp(),
  });
  expect(res.status).toBe(200);
  return res.json<Record<string, unknown>>();
}

beforeEach(async () => {
  now = Math.floor(Date.now() / 1000);
  setOAuthClock(() => now);
  await resetDatabase();
  google = new FakeGoogle();
  app = createApp({ fetch: google.fetch, googleJwks: testJwks, now: () => now });
  session = (await signIn(app, google, { claims: { iat: now, exp: now + 3600 } })).session ?? '';
  userId = (await env.DB.prepare('SELECT id FROM users').first<{ id: string }>())?.id ?? '';
  await makeStaff(session);

  const created = await call(app, '/orgs', {
    method: 'POST',
    headers: { ...FORM, Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' },
    body: new URLSearchParams({ name: 'Acme Corp' }),
    cookies: { '__Host-session': session },
    ip: freshIp(),
  });
  orgId = /\/orgs\/([^?/]+)/.exec(created.headers.get('Location') ?? '')?.[1] ?? '';
  await enrolInApps(orgId);

  const client = await authorizationServer(env)
    .getOAuthApi(env)
    .createClient({
      redirectUris: ['https://client.example/callback'],
      clientName: 'MCP Client',
      tokenEndpointAuthMethod: 'none',
    });
  clientId = client.clientId;
  kycRs = await createResourceServer(env.DB, now, 'KYC RS', RES.KYC_RESOURCE);
  mcpRs = await createResourceServer(env.DB, now, 'MCP RS', RES.MCP_RESOURCE);
});

describe('RFC 8693 Security Token Service (STS)', () => {
  it('downscopes an access token without escalation, refresh tokens, or cluttering connected apps', async () => {
    const userTok = await issueUserToken({ scope: 'mcp:tools.read mcp:promptshare.read' });

    // Scope escalation is refused.
    const escalated = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        scope: 'mcp:promptshare.write',
      }),
      ip: freshIp(),
    });
    expect(escalated.status).toBe(400);
    expect((await escalated.json<{ error: string }>()).error).toBe('invalid_scope');

    // Cross-service without an actor is refused.
    const cross = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        resource: RES.KYC_RESOURCE,
      }),
      ip: freshIp(),
    });
    expect(cross.status).toBe(400);
    expect((await cross.json<{ error: string }>()).error).toBe('invalid_target');

    // Valid downscope to mcp:tools.read.
    const downscoped = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        scope: 'mcp:tools.read',
      }),
      ip: freshIp(),
    });
    expect(downscoped.status).toBe(200);
    const body = await downscoped.json<Record<string, unknown>>();
    expect(body.issued_token_type).toBe(ACCESS_TOKEN_TYPE);
    expect(body.scope).toBe('mcp:tools.read');
    expect(body.refresh_token).toBeUndefined();

    const inspected = await introspect(mcpRs, String(body.access_token));
    expect(inspected).toMatchObject({
      active: true,
      sub: userId,
      scope: 'mcp:tools.read',
      aud: RES.MCP_RESOURCE,
    });
    expect(inspected.act).toBeUndefined();

    // Ephemeral STS grants do not appear in connectedApps().
    const apps = await connectedApps(authorizationServer(env).getOAuthApi(env), userId);
    expect(apps).toHaveLength(1);
    expect(apps[0]?.name).toBe('MCP Client');
    expect(await count('audit_events', "event = 'sts.token_exchanged'")).toBe(1);
  });

  it('preserves DPoP binding on self-attenuation and refuses stripping it', async () => {
    const userinfoRs = await createResourceServer(env.DB, now, 'Userinfo RS', `${ORIGIN}/userinfo`);
    const key = await generateKeyPair('ES256', { extractable: true });
    const proof1 = await makeDpopProof(key, 'POST', `${ORIGIN}/oauth/token`);
    const userTok = await issueUserToken({
      resource: `${ORIGIN}/userinfo`,
      scope: 'openid profile',
      dpop: proof1,
    });
    expect(userTok.token_type).toBe('DPoP');

    // Exchanging without a DPoP proof fails.
    const noProof = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
      }),
      ip: freshIp(),
    });
    expect(noProof.status).toBe(400);

    // Exchanging with the same DPoP key succeeds and remains DPoP-bound.
    const proof2 = await makeDpopProof(key, 'POST', `${ORIGIN}/oauth/token`);
    const ok = await call(app, '/oauth/token', {
      method: 'POST',
      headers: { ...FORM, DPoP: proof2 },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        scope: 'openid',
      }),
      ip: freshIp(),
    });
    expect(ok.status).toBe(200);
    const body = await ok.json<{ access_token: string; token_type: string; scope: string }>();
    expect(body.token_type).toBe('DPoP');
    expect(body.scope).toBe('openid');
    const info = await introspect(userinfoRs, body.access_token);
    expect(info.active).toBe(true);
    expect(info.token_type).toBe('DPoP');
  });

  it('performs On-Behalf-Of (OBO) delegation with actor_token, preserving act chain and capping lifetime', async () => {
    const made = await createServiceAccount(env, now, {
      orgId,
      name: 'MCP-to-KYC Gateway',
      resource: RES.KYC_RESOURCE,
      scopes: ['kyc:sessions.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!made.ok) throw new Error(made.reason);

    // Actor obtains its own service_account access token.
    const actorTokRes = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: made.account.id,
        client_secret: made.secret ?? '',
      }),
      ip: freshIp(),
    });
    expect(actorTokRes.status).toBe(200);
    const actorTok = await actorTokRes.json<{ access_token: string }>();

    const userTok = await issueUserToken({ scope: 'mcp:tools.read' });

    // Advance clock 13 minutes so subject token only has ~120s left.
    now += 13 * 60;

    const obo = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        actor_token: actorTok.access_token,
        actor_token_type: ACCESS_TOKEN_TYPE,
        resource: RES.KYC_RESOURCE,
        scope: 'kyc:sessions.read',
      }),
      ip: freshIp(),
    });
    expect(obo.status).toBe(200);
    const body = await obo.json<{ access_token: string; expires_in: number; scope: string }>();
    expect(body.scope).toBe('kyc:sessions.read');
    expect(body.expires_in).toBeLessThanOrEqual(125);
    expect(body.expires_in).toBeGreaterThan(100);

    const inspected = await introspect(kycRs, body.access_token);
    expect(inspected).toMatchObject({
      active: true,
      sub: userId,
      sub_type: 'user',
      organization: orgId,
      aud: RES.KYC_RESOURCE,
      scope: 'kyc:sessions.read',
      act: { sub: made.account.id, client_id: made.account.clientId },
    });

    const checked = await checkAccessToken(env, now, RES.KYC_RESOURCE, {
      authorization: `Bearer ${body.access_token}`,
      dpop: null,
      method: 'GET',
      url: RES.KYC_RESOURCE,
    });
    expect(checked.ok).toBe(true);
    if (checked.ok) {
      expect(checked.token.act).toEqual({ sub: made.account.id, client_id: made.account.clientId });
    }

    // Once the subject token's remaining 120s elapses, the OBO token is immediately inactive!
    now += 125;
    expect((await introspect(kycRs, body.access_token)).active).toBe(false);
    const expiredCheck = await checkAccessToken(env, now, RES.KYC_RESOURCE, {
      authorization: `Bearer ${body.access_token}`,
      dpop: null,
      method: 'GET',
      url: RES.KYC_RESOURCE,
    });
    expect(expiredCheck.ok).toBe(false);
  });

  it('enforces organization boundaries and same-resource scope intersection on OBO exchange', async () => {
    // Create a second org that the user does NOT belong to.
    const org2Id = 'org_other_sts_test';
    await env.DB.prepare(
      "INSERT INTO organizations (id, name, status, kind, created_at, updated_at) VALUES (?, 'Other Org', 'active', 'customer', ?, ?)",
    )
      .bind(org2Id, now, now)
      .run();
    await enrolInApps(org2Id);
    const strangerSa = await createServiceAccount(env, now, {
      orgId: org2Id,
      name: 'Other Org SA',
      resource: RES.KYC_RESOURCE,
      scopes: ['kyc:sessions.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!strangerSa.ok) throw new Error(strangerSa.reason);

    const userTok = await issueUserToken({ scope: 'mcp:tools.read' });

    // Other Org's service account cannot exchange a token for a user outside Other Org.
    const crossOrg = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        client_id: strangerSa.account.id,
        client_secret: strangerSa.secret ?? '',
      }),
      ip: freshIp(),
    });
    expect(crossOrg.status).toBe(400);
    expect((await crossOrg.json<{ error: string }>()).error).toBe('invalid_grant');

    // Same-resource OBO with client_secret: cannot escalate beyond subject token's scopes.
    const sameResSa = await createServiceAccount(env, now, {
      orgId,
      name: 'MCP Gateway SA',
      resource: RES.MCP_RESOURCE,
      scopes: ['mcp:tools.read', 'mcp:promptshare.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!sameResSa.ok) throw new Error(sameResSa.reason);

    const narrowUserTok = await issueUserToken({ scope: 'mcp:tools.read' });
    const escalate = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: narrowUserTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        client_id: sameResSa.account.id,
        client_secret: sameResSa.secret ?? '',
        scope: 'mcp:promptshare.read',
      }),
      ip: freshIp(),
    });
    expect(escalate.status).toBe(400);
    expect((await escalate.json<{ error: string }>()).error).toBe('invalid_scope');
  });

  it('enforces cross-resource STS delegation policies, custom TTL, and require_aal2', async () => {
    const mcpSa = await createServiceAccount(env, now, {
      orgId,
      name: 'MCP Orchestrator',
      resource: RES.MCP_RESOURCE,
      scopes: ['mcp:tools.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!mcpSa.ok) throw new Error(mcpSa.reason);

    const userTok = await issueUserToken({ scope: 'mcp:tools.read' });

    // Without a delegation policy, MCP SA cannot exchange a user token for KYC.
    const denied = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        client_id: mcpSa.account.id,
        client_secret: mcpSa.secret ?? '',
        resource: RES.KYC_RESOURCE,
        scope: 'kyc:sessions.read',
      }),
      ip: freshIp(),
    });
    expect(denied.status).toBe(400);
    expect((await denied.json<{ error: string }>()).error).toBe('invalid_target');

    // Grant cross-resource policy with maxTtlSeconds=180 and requireAal2=true.
    const saved = await upsertStsPolicy(env, now, {
      orgId,
      actorAccountId: mcpSa.account.id,
      targetResource: RES.KYC_RESOURCE,
      allowedScopes: ['kyc:sessions.read'],
      maxTtlSeconds: 180,
      requireAal2: true,
      createdBy: userId,
    });
    expect(saved.ok).toBe(true);

    // User token was issued at AAL1 (aal2At === null), so requireAal2 rejects it.
    const noAal2 = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        client_id: mcpSa.account.id,
        client_secret: mcpSa.secret ?? '',
        resource: RES.KYC_RESOURCE,
        scope: 'kyc:sessions.read',
      }),
      ip: freshIp(),
    });
    expect(noAal2.status).toBe(400);
    expect((await noAal2.json<{ error: string }>()).error).toBe('invalid_grant');

    // Upgrade session to AAL2 and issue a fresh user token.
    await env.DB.prepare("UPDATE sessions SET aal = 'aal2', aal2_at = ?").bind(now).run();
    const aal2Tok = await issueUserToken({ scope: 'mcp:tools.read' });

    const ok = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: aal2Tok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        client_id: mcpSa.account.id,
        client_secret: mcpSa.secret ?? '',
        resource: RES.KYC_RESOURCE,
        scope: 'kyc:sessions.read',
      }),
      ip: freshIp(),
    });
    expect(ok.status).toBe(200);
    const body = await ok.json<{
      access_token: string;
      scope: string;
      expires_in: number;
    }>();
    expect(body.scope).toBe('kyc:sessions.read');
    expect(body.expires_in).toBeLessThanOrEqual(180);

    const verified = await checkAccessToken(env, now, RES.KYC_RESOURCE, {
      authorization: `Bearer ${body.access_token}`,
      dpop: null,
      method: 'GET',
      url: RES.KYC_RESOURCE,
    });
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.token.act?.sub).toBe(mcpSa.account.id);
      expect(verified.token.userId).toBe(userId);
    }
  });

  it('issues RFC 9068 STS JWTs verifiable offline, via introspect, checkAccessToken, and chained exchange', async () => {
    const mcpSa = await createServiceAccount(env, now, {
      orgId,
      name: 'MCP JWT Actor',
      resource: RES.MCP_RESOURCE,
      scopes: ['mcp:tools.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!mcpSa.ok) throw new Error(mcpSa.reason);

    const kycSa = await createServiceAccount(env, now, {
      orgId,
      name: 'KYC JWT Actor',
      resource: RES.KYC_RESOURCE,
      scopes: ['kyc:sessions.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!kycSa.ok) throw new Error(kycSa.reason);

    await upsertStsPolicy(env, now, {
      orgId,
      actorAccountId: mcpSa.account.id,
      targetResource: RES.KYC_RESOURCE,
      allowedScopes: ['kyc:sessions.read'],
      maxTtlSeconds: 240,
      requireAal2: false,
      createdBy: userId,
    });

    const userTok = await issueUserToken({ scope: 'mcp:tools.read' });

    const exch = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: userTok.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        requested_token_type: JWT_ACCESS_TOKEN_TYPE,
        client_id: mcpSa.account.id,
        client_secret: mcpSa.secret ?? '',
        resource: RES.KYC_RESOURCE,
        scope: 'kyc:sessions.read',
      }),
      ip: freshIp(),
    });
    expect(exch.status).toBe(200);
    const jwtBody = await exch.json<{
      access_token: string;
      issued_token_type: string;
      expires_in: number;
      scope: string;
    }>();
    expect(jwtBody.issued_token_type).toBe(JWT_ACCESS_TOKEN_TYPE);
    expect(jwtBody.expires_in).toBeLessThanOrEqual(240);
    expect(jwtBody.access_token.split('.')).toHaveLength(3);

    // Offline verification using JWKS.
    const keys = await publicKeys(env);
    const jwks = createLocalJWKSet({ keys });
    const { payload, protectedHeader } = await jwtVerify(jwtBody.access_token, jwks, {
      issuer: env.ISSUER,
      audience: RES.KYC_RESOURCE,
      typ: 'at+jwt',
    });
    expect(protectedHeader.typ).toBe('at+jwt');
    expect(payload.sub).toBe(userId);
    expect(payload.scope).toBe('kyc:sessions.read');
    expect((payload.act as { sub: string }).sub).toBe(mcpSa.account.id);

    // Introspection & checkAccessToken accept the STS JWT.
    const intro = await call(app, '/oauth/introspect', {
      method: 'POST',
      headers: { ...FORM, Authorization: basic(kycRs.id, kycRs.secret) },
      body: new URLSearchParams({ token: jwtBody.access_token }),
      ip: freshIp(),
    });
    expect(intro.status).toBe(200);
    const introBody = await intro.json<{
      active: boolean;
      sub?: string;
      act?: { sub: string };
    }>();
    expect(introBody.active).toBe(true);
    expect(introBody.sub).toBe(userId);
    expect(introBody.act?.sub).toBe(mcpSa.account.id);

    const checked = await checkAccessToken(env, now, RES.KYC_RESOURCE, {
      authorization: `Bearer ${jwtBody.access_token}`,
      dpop: null,
      method: 'GET',
      url: RES.KYC_RESOURCE,
    });
    expect(checked.ok).toBe(true);

    // Chained exchange using the STS JWT as subject_token.
    const chained = await call(app, '/oauth/token', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: jwtBody.access_token,
        subject_token_type: JWT_ACCESS_TOKEN_TYPE,
        client_id: kycSa.account.id,
        client_secret: kycSa.secret ?? '',
        resource: RES.KYC_RESOURCE,
        scope: 'kyc:sessions.read',
      }),
      ip: freshIp(),
    });
    expect(chained.status).toBe(200);
    const chainedBody = await chained.json<{ access_token: string }>();
    const chainedCheck = await checkAccessToken(env, now, RES.KYC_RESOURCE, {
      authorization: `Bearer ${chainedBody.access_token}`,
      dpop: null,
      method: 'GET',
      url: RES.KYC_RESOURCE,
    });
    expect(chainedCheck.ok).toBe(true);
    if (chainedCheck.ok) {
      expect(chainedCheck.token.act?.sub).toBe(kycSa.account.id);
      expect(chainedCheck.token.act?.act?.sub).toBe(mcpSa.account.id);
    }
  });

  it('manages STS delegation policies from the org service account page', async () => {
    const sa = await createServiceAccount(env, now, {
      orgId,
      name: 'UI Policy SA',
      resource: RES.MCP_RESOURCE,
      scopes: ['mcp:tools.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!sa.ok) throw new Error(sa.reason);

    // Ensure session has AAL2 so ownerChange allows POST.
    await env.DB.prepare('UPDATE sessions SET aal2_at = ?').bind(now).run();

    const add = await call(app, `/orgs/${orgId}/service-accounts/${sa.account.id}`, {
      method: 'POST',
      headers: { ...FORM, Origin: ORIGIN },
      cookies: { '__Host-session': session },
      body: new URLSearchParams([
        ['action', 'add_sts_policy'],
        ['scope', `${RES.KYC_RESOURCE} kyc:sessions.read`],
        ['max_ttl_seconds', '120'],
        ['require_aal2', '1'],
      ]),
      ip: freshIp(),
    });
    expect(add.status).toBe(200);
    const html = await add.text();
    expect(html).toContain('Delegation policy saved.');
    expect(html).toContain('120s max');
    expect(html).toContain('Requires second factor');
    expect(html).toContain('kyc:sessions.read');

    const policyRow = await env.DB.prepare('SELECT id FROM sts_policies WHERE actor_account_id = ?')
      .bind(sa.account.id)
      .first<{ id: string }>();
    expect(policyRow?.id).toBeTruthy();

    const remove = await call(app, `/orgs/${orgId}/service-accounts/${sa.account.id}`, {
      method: 'POST',
      headers: { ...FORM, Origin: ORIGIN },
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'remove_sts_policy',
        policy_id: policyRow?.id ?? '',
      }),
      ip: freshIp(),
    });
    expect(remove.status).toBe(200);
    expect(await remove.text()).toContain('Delegation policy removed.');
    expect(await count('sts_policies')).toBe(0);
  });
});
