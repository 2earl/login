import { RES } from './resources';
import { enrolInApps } from './enrol';
import { env } from 'cloudflare:workers';
import { SignJWT, exportJWK, exportSPKI, generateKeyPair } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { makeStaff } from './staff-helpers';
import { createApp } from '../src/app';
import { setOAuthClock } from '../src/oauth';
import { forgetRemoteDocuments, parsePublicKeys } from '../src/machine-credentials';
import {
  addCredential,
  createServiceAccount,
  removeCredential,
  updateServiceAccount,
} from '../src/service-accounts';
import { FakeGoogle, NOW, ORIGIN, call, resetDatabase, signIn, testJwks } from './helpers';

/** Phase 14 (DESIGN §4.33): credentials that rotate, keys by URL, networks, federation (RFC 8693). */

const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' };
let app: ReturnType<typeof createApp>;
let userId: string;
let orgId: string;
let session: string;

beforeEach(async () => {
  setOAuthClock(() => NOW);
  await resetDatabase();
  forgetRemoteDocuments();
  const google = new FakeGoogle();
  app = createApp({ fetch: google.fetch, googleJwks: testJwks, now: () => NOW });
  session = (await signIn(app, google)).session ?? '';
  userId = (await env.DB.prepare('SELECT id FROM users').first<{ id: string }>())?.id ?? '';
  await makeStaff(session);
  const created = await call(app, '/orgs', {
    method: 'POST',
    headers: { ...FORM, Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' },
    body: new URLSearchParams({ name: 'Acme Bank' }),
    cookies: { '__Host-session': session },
  });
  orgId = /\/orgs\/([^?/]+)/.exec(created.headers.get('Location') ?? '')?.[1] ?? '';
  await enrolInApps(orgId);
});
afterEach(() => vi.restoreAllMocks());

const tokenCall = (body: Record<string, string>, ip?: string) =>
  call(app, '/oauth/token', {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams(body),
    ...(ip ? { ip } : {}),
  });
const withSecret = (id: string, secret: string, ip?: string) =>
  tokenCall({ grant_type: 'client_credentials', client_id: id, client_secret: secret }, ip);

async function account(
  credential: Parameters<typeof createServiceAccount>[2]['credential'],
  networks: string[] = [],
) {
  const made = await createServiceAccount(env, NOW, {
    orgId,
    name: 'Backend',
    resource: RES.KYC_RESOURCE,
    scopes: ['kyc:sessions.read'],
    credential,
    networks,
    createdBy: userId,
  });
  if (!made.ok) throw new Error(made.reason);
  return made;
}

describe('credentials that rotate (phase 14)', () => {
  it('keeps the client ID: a second secret works beside the first, then the first is removed', async () => {
    const made = await account({ kind: 'secret' });
    const id = made.account.id;
    expect((await withSecret(id, made.secret ?? '')).status).toBe(200);
    const added = await addCredential(env, NOW, id, { kind: 'secret', label: 'New' }, userId);
    if (!added.ok) throw new Error(added.reason);
    expect((await withSecret(id, added.secret ?? '')).status).toBe(200);
    expect((await withSecret(id, made.secret ?? '')).status).toBe(200);
    // A third secret at once is refused: at most two.
    expect(await addCredential(env, NOW, id, { kind: 'secret' }, userId)).toEqual({
      ok: false,
      reason: 'too_many_secrets',
    });
    const first = made.account.credentials[0]?.id ?? '';
    expect((await removeCredential(env.DB, id, first)).ok).toBe(true);
    expect((await withSecret(id, made.secret ?? '')).status).toBe(401);
    expect((await withSecret(id, added.secret ?? '')).status).toBe(200);
    // The last one stays.
    expect(await removeCredential(env.DB, id, added.credentials[0]?.id ?? '')).toEqual({
      ok: false,
      reason: 'last_credential',
    });
    const used = await env.DB.prepare(
      'SELECT last_used_at FROM service_account_credentials WHERE account_id = ?',
    )
      .bind(id)
      .first<{ last_used_at: number }>();
    expect(used?.last_used_at).toBe(NOW);
  });

  it('refuses an expired credential', async () => {
    const made = await account({ kind: 'secret', expiresAt: NOW + 60 });
    expect((await withSecret(made.account.id, made.secret ?? '')).status).toBe(200);
    await env.DB.prepare('UPDATE service_account_credentials SET expires_at = ?')
      .bind(NOW - 1)
      .run();
    expect((await withSecret(made.account.id, made.secret ?? '')).status).toBe(401);
    expect(
      await account({ kind: 'secret', expiresAt: NOW - 5 }).catch(
        (e: unknown) => (e as Error).message,
      ),
    ).toBe('invalid_expiry');
  });

  it('takes a public key as PEM, refuses a private one, and accepts JWTs it signed', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
    const pem = await exportSPKI(publicKey);
    expect(
      await parsePublicKeys('-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----'),
    ).toBeNull();
    const parsed = await parsePublicKeys(pem);
    expect(parsed?.[0]).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' });
    expect(parsed?.[0]?.kid).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const made = await account({ kind: 'public_key', key: pem });
    const id = made.account.id;
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: parsed?.[0]?.kid ?? '' })
      .setIssuer(id)
      .setSubject(id)
      .setAudience(`${env.ISSUER}/oauth/token`)
      .setIssuedAt(NOW)
      .setExpirationTime(NOW + 60)
      .setJti(crypto.randomUUID())
      .sign(privateKey);
    expect(
      (
        await tokenCall({
          grant_type: 'client_credentials',
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: jwt,
        })
      ).status,
    ).toBe(200);
  });

  it('reads keys from the customer’s JWK set URL', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
    const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256' };
    const real = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url === 'https://keys.acme.example/jwks.json')
        return Promise.resolve(Response.json({ keys: [jwk] }));
      return real(input, init);
    });
    const made = await account({ kind: 'jwks_uri', uri: 'https://keys.acme.example/jwks.json' });
    const id = made.account.id;
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(id)
      .setSubject(id)
      .setAudience(env.ISSUER)
      .setIssuedAt(NOW)
      .setExpirationTime(NOW + 60)
      .setJti(crypto.randomUUID())
      .sign(privateKey);
    const res = await tokenCall({
      grant_type: 'client_credentials',
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: jwt,
    });
    expect(res.status).toBe(200);
    expect(
      await account({ kind: 'jwks_uri', uri: 'http://keys.acme.example/jwks.json' }).catch(
        (e: unknown) => (e as Error).message,
      ),
    ).toBe('invalid_uri');
  });

  it('gives tokens only from the account’s networks', async () => {
    const made = await account({ kind: 'secret' }, ['203.0.113.0/24']);
    expect((await withSecret(made.account.id, made.secret ?? '', '203.0.113.7')).status).toBe(200);
    const elsewhere = await withSecret(made.account.id, made.secret ?? '', '198.51.100.4');
    expect(elsewhere.status).toBe(400);
    expect(await elsewhere.json()).toMatchObject({ error: 'unauthorized_client' });
    const opened = await updateServiceAccount(env, made.account.id, { networks: '' });
    expect(opened.ok).toBe(true);
    expect((await withSecret(made.account.id, made.secret ?? '', '198.51.100.4')).status).toBe(200);
    const disabled = await updateServiceAccount(env, made.account.id, { status: 'disabled' });
    expect(disabled.ok).toBe(true);
    expect((await withSecret(made.account.id, made.secret ?? '')).status).toBe(401);
  });
});

describe('workload identity federation: token exchange (RFC 8693)', () => {
  const ISSUER = 'https://token.actions.githubusercontent.com';
  const SUBJECT = 'repo:acme/payments:ref:refs/heads/main';

  async function platform() {
    const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
    const jwk = { ...(await exportJWK(publicKey)), kid: 'gh1', alg: 'RS256' };
    const real = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url === `${ISSUER}/.well-known/openid-configuration`)
        return Promise.resolve(
          Response.json({ issuer: ISSUER, jwks_uri: `${ISSUER}/.well-known/jwks` }),
        );
      if (url === `${ISSUER}/.well-known/jwks`)
        return Promise.resolve(Response.json({ keys: [jwk] }));
      return real(input, init);
    });
    return (claims: { sub?: string; aud?: string; iss?: string; exp?: number } = {}) =>
      new SignJWT({ repository: 'acme/payments' })
        .setProtectedHeader({ alg: 'RS256', kid: 'gh1' })
        .setIssuer(claims.iss ?? ISSUER)
        .setSubject(claims.sub ?? SUBJECT)
        .setAudience(claims.aud ?? env.ISSUER)
        .setIssuedAt(NOW)
        .setExpirationTime(claims.exp ?? NOW + 300)
        .sign(privateKey);
  }
  const exchange = (clientId: string, subjectToken: string) =>
    tokenCall({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
      subject_token: subjectToken,
      client_id: clientId,
    });

  it('exchanges a GitHub Actions token for an access token, no secret anywhere', async () => {
    const sign = await platform();
    const made = await account({ kind: 'federated', issuer: ISSUER, subject: SUBJECT });
    expect(made.secret).toBeNull();
    expect(made.account.credentials[0]).toMatchObject({ kind: 'federated', audience: env.ISSUER });
    const res = await exchange(made.account.id, await sign());
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({
      token_type: 'bearer',
      issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      scope: 'kyc:sessions.read',
    });
  });

  it('refuses another branch, another audience, another issuer, and a token that lives too long', async () => {
    const sign = await platform();
    const made = await account({ kind: 'federated', issuer: ISSUER, subject: SUBJECT });
    const id = made.account.id;
    for (const token of [
      await sign({ sub: 'repo:acme/payments:ref:refs/heads/feature' }),
      await sign({ aud: 'https://elsewhere.example' }),
      await sign({ iss: 'https://evil.example' }),
      await sign({ exp: NOW + 3 * 86400 }),
    ]) {
      const res = await exchange(id, token);
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ error: 'invalid_grant' });
    }
    // A subject with a wildcard is refused when the credential is made.
    expect(
      await account({ kind: 'federated', issuer: ISSUER, subject: 'repo:acme/*' }).catch(
        (e: unknown) => (e as Error).message,
      ),
    ).toBe('invalid_subject');
  });

  it('is advertised in the metadata', async () => {
    const meta = await (
      await call(app, '/.well-known/oauth-authorization-server')
    ).json<{
      grant_types_supported: string[];
    }>();
    expect(meta.grant_types_supported).toContain('urn:ietf:params:oauth:grant-type:token-exchange');
  });
});

describe('ServiceAccounts entrypoint: apps manage their customers’ accounts', () => {
  it('lets an owner with a fresh second factor make and rotate KYC keys, nothing else', async () => {
    const { ServiceAccounts } = await import('../src/service-accounts-entrypoint');
    // The entrypoint as KYC binds it: props { service: 'kyc' }.
    const api = new ServiceAccounts(
      { props: { service: 'kyc' } } as unknown as ExecutionContext,
      env,
    );
    const fresh = { userId, aal2At: Math.floor(Date.now() / 1000) - 60 };
    const stale = { userId, aal2At: null };
    expect(
      await api.create({
        orgId,
        actor: stale,
        name: 'API',
        scopes: ['kyc:sessions.read'],
        credential: { kind: 'secret' },
      }),
    ).toEqual({ ok: false, reason: 'second_factor_required' });
    const made = await api.create({
      orgId,
      actor: fresh,
      name: 'API',
      scopes: ['kyc:sessions.read', 'kyc:sessions.write'],
      credential: { kind: 'secret' },
    });
    if (!made.ok) throw new Error(made.reason);
    expect(made.account.resource).toBe(RES.KYC_RESOURCE);
    expect(made.secret).toMatch(/^2earl_sa_/);
    // An MCP account of the same organization is not KYC's to see.
    await createServiceAccount(env, NOW, {
      orgId,
      name: 'Other app',
      resource: RES.MCP_RESOURCE,
      scopes: ['mcp:tools.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    const listed = await api.list({ orgId, actor: stale });
    expect(listed.ok && listed.accounts.map((a) => a.name)).toEqual(['API']);
    const rotated = await api.addCredential({
      orgId,
      actor: fresh,
      accountId: made.account.id,
      credential: {
        kind: 'federated',
        issuer: 'https://token.actions.githubusercontent.com',
        subject: 'repo:acme/x:ref:refs/heads/main',
      },
    });
    expect(rotated.ok && rotated.account.credentials.map((c) => c.kind).sort()).toEqual([
      'federated',
      'secret',
    ]);
    // Not a member: nothing.
    expect(await api.list({ orgId, actor: { userId: 'stranger', aal2At: null } })).toEqual({
      ok: false,
      reason: 'not_admin',
    });
    const event = await env.DB.prepare(
      "SELECT detail FROM audit_events WHERE event = 'org.service_account_credential_added'",
    ).first<{ detail: string }>();
    expect(JSON.parse(event?.detail ?? '{}')).toMatchObject({ via: 'kyc' });
  });
});

describe('the service account page (owners)', () => {
  it('shows credentials, the commands with the client ID, and adds a federated credential', async () => {
    const made = await account({ kind: 'secret' });
    const id = made.account.id;
    const page = await call(app, `/orgs/${orgId}/service-accounts/${id}`, {
      cookies: { '__Host-session': session },
    });
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain(id);
    expect(html).toContain('grant_type=client_credentials');
    expect(html).toContain('token.actions.githubusercontent.com');
    const settings = await (
      await call(app, `/orgs/${orgId}/settings`, { cookies: { '__Host-session': session } })
    ).text();
    expect(settings).toContain(`/orgs/${orgId}/service-accounts/${id}`);
  });
});
