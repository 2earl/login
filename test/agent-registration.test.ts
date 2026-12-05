import { RES } from './resources';
import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { CLAIM_GRANT } from '../src/agent-registration';
import { deviceCallback } from '../src/device';
import { authorizationServer, setOAuthClock } from '../src/oauth';
import {
  FakeGoogle,
  NOW,
  ORIGIN,
  OWNER_EMAIL,
  call,
  consentBody,
  count,
  makeApp,
  parseConsent,
  resetDatabase,
  setCookies,
  signIn,
} from './helpers';

/** DESIGN §4.43: agent registration (auth.md), the device grant bound to an email address. */

const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' };
const JSON_BODY = { 'Content-Type': 'application/json' };
const SAME_ORIGIN = { Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' };
/** An address no test account owns. */
const STRANGER = 'stranger@example.org';

let app: ReturnType<typeof makeApp>;
let google: FakeGoogle;
let session: string;
let now: number;

interface Registered {
  registration_type: string;
  client_id: string;
  claim_token: string;
  claim: { user_code: string; verification_uri: string; verification_uri_complete: string };
  user_code: string;
  expires_in: number;
  interval: number;
  error?: string;
}

async function register(body: Record<string, unknown>, path = '/agent/identity') {
  const response = await call(app, path, {
    method: 'POST',
    headers: JSON_BODY,
    body: JSON.stringify({ resource: RES.MCP_RESOURCE, scope: 'mcp:tools.read', ...body }),
  });
  return { response, body: await response.json<Registered>() };
}

async function poll(claimToken: string) {
  const response = await call(app, '/oauth/token', {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams({ grant_type: CLAIM_GRANT, claim_token: claimToken }),
  });
  return { response, body: await response.json<Record<string, unknown>>() };
}

async function enterCode(userCode: string) {
  return call(app, '/device', {
    method: 'POST',
    headers: { ...FORM, ...SAME_ORIGIN },
    body: new URLSearchParams({ user_code: userCode }),
    cookies: { '__Host-session': session },
  });
}

async function approve(userCode: string) {
  const cookies = { '__Host-session': session };
  const entered = await enterCode(userCode);
  expect(entered.status).toBe(303);
  const authorize = entered.headers.get('Location') ?? '';
  const page = await call(app, authorize, { cookies });
  const html = await page.text();
  const body = consentBody(parseConsent(html), { decision: 'approve' });
  body.delete('scope');
  const scope = new URL(authorize, ORIGIN).searchParams.get('scope') ?? '';
  for (const s of scope.split(' ')) body.append('scope', s);
  const decided = await call(app, '/authorize', {
    method: 'POST',
    headers: { ...FORM, ...SAME_ORIGIN },
    body,
    cookies: { ...cookies, ...setCookies(page) },
  });
  const callback = new URL(decided.headers.get('Location') ?? 'about:blank');
  expect(callback.origin + callback.pathname).toBe(deviceCallback(env));
  const done = await call(app, callback.pathname + callback.search, { cookies });
  return { html, done: await done.text() };
}

beforeEach(async () => {
  now = NOW;
  setOAuthClock(() => now);
  await resetDatabase();
  await env.DB.prepare('DELETE FROM device_codes').run();
  google = new FakeGoogle();
  app = makeApp(google, () => now);
  session = (await signIn(app, google)).session ?? '';
});

describe('agent registration (auth.md)', () => {
  it('is announced in the server metadata, with current and earlier field names', async () => {
    const meta = await (
      await call(app, '/.well-known/oauth-authorization-server')
    ).json<Record<string, unknown>>();
    expect(meta.issuer).toBe(ORIGIN);
    expect(meta.grant_types_supported).toEqual(expect.arrayContaining([CLAIM_GRANT]));
    expect(meta.agent_auth).toEqual({
      skill: `${ORIGIN}/auth.md`,
      identity_endpoint: `${ORIGIN}/agent/identity`,
      claim_endpoint: `${ORIGIN}/agent/identity/claim`,
      register_uri: `${ORIGIN}/agent/auth`,
      claim_uri: `${ORIGIN}/agent/auth/claim`,
      identity_types_supported: ['service_auth', 'identity_assertion'],
      service_auth: { credential_types_supported: ['access_token'] },
      identity_assertion: {
        assertion_types_supported: ['verified_email'],
        credential_types_supported: ['access_token'],
      },
    });
  });

  it('publishes /auth.md as Markdown with an auth.md heading', async () => {
    const response = await call(app, '/auth.md');
    expect(response.status).toBe(200);
    expect(response.headers.get('Content-Type')).toContain('text/markdown');
    const text = await response.text();
    expect(text.split('\n')[0]).toMatch(/^# .*auth\.md/);
    expect(text).toContain(`${ORIGIN}/agent/identity`);
    expect(text).toContain(CLAIM_GRANT);
  });

  it('gives the agent a token once the owner of that address approves', async () => {
    const { response, body } = await register({
      type: 'service_auth',
      login_hint: OWNER_EMAIL.toUpperCase(),
      agent_name: 'Test agent',
    });
    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(body.registration_type).toBe('service_auth');
    expect(body.claim.verification_uri).toBe(`${ORIGIN}/device`);
    expect(body.claim.user_code).toBe(body.user_code);
    expect(body).toMatchObject({ expires_in: 600, interval: 5 });
    expect(await count('audit_events', "event = 'agent.registered'")).toBe(1);

    expect((await poll(body.claim_token)).body.error).toBe('authorization_pending');

    const { html, done } = await approve(body.user_code);
    expect(html).toContain('Test agent');
    expect(done).toContain('Your device is signed in');

    now += 15;
    const tokens = await poll(body.claim_token);
    expect(tokens.response.status).toBe(200);
    const validated = await authorizationServer(env).validateToken(
      RES.MCP_RESOURCE,
      String(tokens.body.access_token),
      env,
    );
    expect(validated?.scope).toEqual(['mcp:tools.read']);
    expect(typeof tokens.body.refresh_token).toBe('string');
    expect((await poll(body.claim_token)).body.error).toBe('invalid_grant');
  });

  it('accepts the earlier verified_email shape at the earlier path', async () => {
    const { response, body } = await register(
      { type: 'identity_assertion', assertion_type: 'verified_email', assertion: OWNER_EMAIL },
      '/agent/auth',
    );
    expect(response.status).toBe(200);
    expect(body.registration_type).toBe('service_auth');
  });

  it('lets no one else approve it', async () => {
    const { body } = await register({ type: 'service_auth', login_hint: STRANGER });
    const entered = await enterCode(body.user_code);
    expect(entered.status).toBe(403);
    expect(await entered.text()).toContain('different email address');
    expect(await count('device_codes', "status = 'pending'")).toBe(1);
    now += 15;
    expect((await poll(body.claim_token)).body.error).toBe('authorization_pending');
  });

  it('keeps device codes and claim tokens apart', async () => {
    const cli = (
      await authorizationServer(env)
        .getOAuthApi(env)
        .createClient({
          redirectUris: [deviceCallback(env)],
          clientName: 'Command-line tool',
          tokenEndpointAuthMethod: 'none',
        })
    ).clientId;
    const started = await call(app, '/oauth/device_authorization', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        client_id: cli,
        scope: 'mcp:tools.read',
        resource: RES.MCP_RESOURCE,
      }),
    });
    const device = await started.json<{ device_code: string }>();
    // A plain device code is not a claim token: it needs its client ID.
    expect((await poll(device.device_code)).body.error).toBe('invalid_grant');
  });

  it('refuses what 2earl does not offer, and requests it cannot place', async () => {
    expect((await register({ type: 'anonymous' })).body.error).toBe('anonymous_not_enabled');
    expect(
      (
        await register({
          type: 'identity_assertion',
          assertion_type: 'urn:ietf:params:oauth:token-type:id-jag',
          assertion: 'x.y.z',
        })
      ).body.error,
    ).toBe('identity_assertion_not_enabled');
    expect((await register({ type: 'service_auth', login_hint: 'nope' })).body.error).toBe(
      'invalid_login_hint',
    );
    expect(
      (await register({ type: 'service_auth', login_hint: STRANGER, resource: 'https://x.test' }))
        .body.error,
    ).toBe('invalid_target');
    expect(
      (await register({ type: 'service_auth', login_hint: STRANGER, scope: 'kyc:admin' })).body
        .error,
    ).toBe('invalid_scope');
    expect(await count('device_codes')).toBe(0);
  });

  it('gives a lost claim back, and forgets it once it expires', async () => {
    const { body } = await register({ type: 'service_auth', login_hint: STRANGER });
    const again = await call(app, '/agent/identity/claim', {
      method: 'POST',
      headers: JSON_BODY,
      body: JSON.stringify({ claim_token: body.claim_token }),
    });
    expect((await again.json<{ claim: { user_code: string } }>()).claim.user_code).toBe(
      body.user_code,
    );
    now += 601;
    const late = await call(app, '/agent/auth/claim', {
      method: 'POST',
      headers: JSON_BODY,
      body: JSON.stringify({ claim_token: body.claim_token }),
    });
    expect((await late.json<{ error: string }>()).error).toBe('invalid_claim_token');
    expect((await poll(body.claim_token)).body.error).toBe('expired_token');
  });
});
