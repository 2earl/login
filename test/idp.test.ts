import { RES } from './resources';
import { createHash, createVerify, randomBytes } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';
import { env } from 'cloudflare:workers';
import { DOMParser } from '@xmldom/xmldom';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { SignedXml } from 'xml-crypto';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { authorizationServer, setOAuthClock } from '../src/oauth';
import { publicKeys } from '../src/oidc';
import { createServiceAccount } from '../src/service-accounts';
import { ACCESS_TOKEN_TYPE } from '../src/sts';
import { JWT_ACCESS_TOKEN_TYPE } from '../src/sts-jwt';
import { checkAccessToken } from '../src/token-check';
import { totpCode, totpStep } from '../src/totp';
import { enrolInApps } from './enrol';
import {
  FakeGoogle,
  ORIGIN,
  call,
  consentBody,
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
let dispatchedLogouts: Array<{ url: string; logoutToken: string }>;

const basic = (id: string, secret: string) =>
  `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`;

beforeEach(async () => {
  await resetDatabase();
  now = Math.floor(Date.now() / 1000);
  setOAuthClock(() => now);
  dispatchedLogouts = [];
  google = new FakeGoogle();
  app = createApp({
    now: () => now,
    googleJwks: testJwks,
    fetch: async (input, init) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://rp.example/backchannel-logout') {
        const body = typeof init?.body === 'string' ? init.body : '';
        const params = new URLSearchParams(body);
        const tok = params.get('logout_token') ?? '';
        dispatchedLogouts.push({ url, logoutToken: tok });
        return new Response(null, { status: 200 });
      }
      return google.fetch(input, init);
    },
  });

  const signed = await signIn(app, google, {
    claims: { iat: now, exp: now + 3600 },
  });
  session = signed.session ?? '';
  const userRow = await env.DB.prepare('SELECT id, primary_email FROM users LIMIT 1').first<{
    id: string;
    primary_email: string;
  }>();
  userId = userRow?.id ?? '';
  const userEmail = userRow?.primary_email ?? '';
  expect(userEmail).toBeTruthy();

  const created = await call(app, '/orgs', {
    method: 'POST',
    headers: { ...FORM, Origin: ORIGIN },
    body: new URLSearchParams({ name: 'IdP Org', slug: 'idp-org' }),
    cookies: { '__Host-session': session },
    ip: freshIp(),
  });
  orgId = /\/orgs\/([^?/]+)/.exec(created.headers.get('Location') ?? '')?.[1] ?? '';
  await enrolInApps(orgId);
});

describe('Full IdP Server Capabilities', () => {
  it('advertises revocation, registration, back-channel logout, and claims in discovery', async () => {
    const res = await call(app, '/.well-known/openid-configuration', { ip: freshIp() });
    expect(res.status).toBe(200);
    const meta = await res.json<Record<string, unknown>>();
    expect(meta.revocation_endpoint).toBe(`${ORIGIN}/oauth/revoke`);
    expect(meta.registration_endpoint).toBe(`${ORIGIN}/oauth/register`);
    expect(meta.backchannel_logout_supported).toBe(true);
    expect(meta.backchannel_logout_session_supported).toBe(true);
    expect(meta.claims_parameter_supported).toBe(true);
    expect(meta.token_exchange_supported).toBe(true);
  });

  it('supports RFC 7591 Dynamic Client Registration and RFC 7009 Token Revocation', async () => {
    // 1. Reject invalid redirect URI.
    const badReg = await call(app, '/oauth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Bad Client',
        redirect_uris: ['http://insecure.example/cb'],
      }),
      ip: freshIp(),
    });
    expect(badReg.status).toBe(400);
    expect((await badReg.json<{ error: string }>()).error).toBe('invalid_redirect_uri');

    // 2. Register confidential client with backchannel_logout_uri.
    const reg = await call(app, '/oauth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Dynamic RP',
        redirect_uris: ['https://rp.example/callback'],
        token_endpoint_auth_method: 'client_secret_basic',
        backchannel_logout_uri: 'https://rp.example/backchannel-logout',
      }),
      ip: freshIp(),
    });
    expect(reg.status).toBe(201);
    const client = await reg.json<{
      client_id: string;
      client_secret: string;
      backchannel_logout_uri: string;
    }>();
    expect(client.client_id).toBeTruthy();
    expect(client.client_secret).toBeTruthy();
    expect(client.backchannel_logout_uri).toBe('https://rp.example/backchannel-logout');

    // 3. Complete OAuth code flow with openid + PKCE.
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const authUrl = `/authorize?${new URLSearchParams({
      response_type: 'code',
      client_id: client.client_id,
      redirect_uri: 'https://rp.example/callback',
      scope: 'openid profile email',
      state: 'st1',
      nonce: 'n1',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    }).toString()}`;
    const consent = await call(app, authUrl, {
      cookies: { '__Host-session': session },
      ip: freshIp(),
    });
    const handle = parseConsent(await consent.text());
    const cBody = consentBody(handle, { decision: 'approve' });
    for (const s of ['openid', 'profile', 'email']) cBody.append('scope', s);
    const approved = await call(app, '/authorize', {
      method: 'POST',
      headers: { ...FORM, Origin: ORIGIN },
      body: cBody,
      cookies: { '__Host-session': session, ...setCookies(consent) },
      ip: freshIp(),
    });
    const code = new URL(approved.headers.get('Location') ?? '').searchParams.get('code') ?? '';

    const tokRes = await call(app, '/oauth/token', {
      method: 'POST',
      headers: { ...FORM, Authorization: basic(client.client_id, client.client_secret) },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: 'https://rp.example/callback',
        code_verifier: verifier,
      }),
      ip: freshIp(),
    });
    expect(tokRes.status).toBe(200);
    const tokens = await tokRes.json<{ access_token: string; id_token: string }>();

    // Verify ID token has `sid`.
    const jwks = createLocalJWKSet({ keys: await publicKeys(env) });
    const { payload: idPayload } = await jwtVerify(tokens.id_token, jwks, {
      issuer: ORIGIN,
      audience: client.client_id,
    });
    expect(typeof idPayload.sid).toBe('string');

    // 4. Reject bad client secret on /oauth/revoke.
    const badRevoke = await call(app, '/oauth/revoke', {
      method: 'POST',
      headers: { ...FORM, Authorization: basic(client.client_id, 'wrong-secret') },
      body: new URLSearchParams({ token: tokens.access_token }),
      ip: freshIp(),
    });
    expect(badRevoke.status).toBe(401);

    // 5. Revoke opaque access token via /oauth/revoke.
    const revokeRes = await call(app, '/oauth/revoke', {
      method: 'POST',
      headers: { ...FORM, Authorization: basic(client.client_id, client.client_secret) },
      body: new URLSearchParams({ token: tokens.access_token }),
      ip: freshIp(),
    });
    expect(revokeRes.status).toBe(200);

    // Token is now rejected.
    const afterRevoke = await checkAccessToken(env, now, `${ORIGIN}/userinfo`, {
      authorization: `Bearer ${tokens.access_token}`,
      dpop: null,
      method: 'GET',
      url: `${ORIGIN}/userinfo`,
    });
    expect(afterRevoke.ok).toBe(false);

    // Re-revoking unknown/revoked token still returns 200 per RFC 7009.
    const idempotentRevoke = await call(app, '/oauth/revoke', {
      method: 'POST',
      headers: { ...FORM, Authorization: basic(client.client_id, client.client_secret) },
      body: new URLSearchParams({ token: 'nonexistent-token' }),
      ip: freshIp(),
    });
    expect(idempotentRevoke.status).toBe(200);
  });

  it('revokes RFC 9068 STS JWTs via /oauth/revoke', async () => {
    const sa = await createServiceAccount(env, now, {
      orgId,
      name: 'Revocable SA',
      resource: RES.MCP_RESOURCE,
      scopes: ['mcp:tools.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    if (!sa.ok) throw new Error(sa.reason);

    const cc = await call(app, '/oauth/token', {
      method: 'POST',
      headers: { ...FORM, Authorization: basic(sa.account.id, sa.secret ?? '') },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        resource: RES.MCP_RESOURCE,
      }),
      ip: freshIp(),
    });
    expect(cc.status).toBe(200);
    const ccBody = await cc.json<{ access_token: string }>();

    const exch = await call(app, '/oauth/token', {
      method: 'POST',
      headers: { ...FORM, Authorization: basic(sa.account.id, sa.secret ?? '') },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: ccBody.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        requested_token_type: JWT_ACCESS_TOKEN_TYPE,
        resource: RES.MCP_RESOURCE,
      }),
      ip: freshIp(),
    });
    expect(exch.status).toBe(200);
    const jwt = (await exch.json<{ access_token: string }>()).access_token;

    const before = await checkAccessToken(env, now, RES.MCP_RESOURCE, {
      authorization: `Bearer ${jwt}`,
      dpop: null,
      method: 'GET',
      url: RES.MCP_RESOURCE,
    });
    expect(before.ok).toBe(true);

    const rev = await call(app, '/oauth/revoke', {
      method: 'POST',
      headers: { ...FORM, Authorization: basic(sa.account.id, sa.secret ?? '') },
      body: new URLSearchParams({ token: jwt }),
      ip: freshIp(),
    });
    expect(rev.status).toBe(200);

    const after = await checkAccessToken(env, now, RES.MCP_RESOURCE, {
      authorization: `Bearer ${jwt}`,
      dpop: null,
      method: 'GET',
      url: RES.MCP_RESOURCE,
    });
    expect(after.ok).toBe(false);
  });

  it('dispatches OIDC Back-Channel Logout tokens on sign-out', async () => {
    const reg = await call(app, '/oauth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Logout RP',
        redirect_uris: ['https://rp.example/callback'],
        token_endpoint_auth_method: 'none',
        backchannel_logout_uri: 'https://rp.example/backchannel-logout',
      }),
      ip: freshIp(),
    });
    const client = await reg.json<{ client_id: string }>();

    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const consent = await call(
      app,
      `/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: 'https://rp.example/callback',
        scope: 'openid',
        state: 's',
        code_challenge: challenge,
        code_challenge_method: 'S256',
      }).toString()}`,
      { cookies: { '__Host-session': session }, ip: freshIp() },
    );
    const handle = parseConsent(await consent.text());
    const cBody = consentBody(handle, { decision: 'approve' });
    cBody.append('scope', 'openid');
    await call(app, '/authorize', {
      method: 'POST',
      headers: { ...FORM, Origin: ORIGIN },
      body: cBody,
      cookies: { '__Host-session': session, ...setCookies(consent) },
      ip: freshIp(),
    });

    const out = await call(app, '/logout', {
      method: 'POST',
      headers: { ...FORM, Origin: ORIGIN },
      cookies: { '__Host-session': session },
      ip: freshIp(),
    });
    expect(out.status).toBe(303);
    expect(dispatchedLogouts).toHaveLength(1);

    const jwks = createLocalJWKSet({ keys: await publicKeys(env) });
    const { payload, protectedHeader } = await jwtVerify(
      dispatchedLogouts[0]?.logoutToken ?? '',
      jwks,
      {
        issuer: ORIGIN,
        audience: client.client_id,
        typ: 'logout+jwt',
      },
    );
    expect(protectedHeader.typ).toBe('logout+jwt');
    expect(payload.nonce).toBeUndefined();
    expect(typeof payload.sid).toBe('string');
    expect(
      (payload.events as Record<string, unknown>)[
        'http://schemas.openid.net/event/backchannel-logout'
      ],
    ).toEqual({});
  });

  it('enforces OIDC claims parameter for ACR AAL2 step-up', async () => {
    const oauth = authorizationServer(env).getOAuthApi(env);
    const client = await oauth.createClient({
      clientName: 'Claims RP',
      redirectUris: ['https://rp.example/callback'],
      tokenEndpointAuthMethod: 'none',
      grantTypes: ['authorization_code'],
      responseTypes: ['code'],
    });
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const claims = JSON.stringify({
      id_token: { acr: { essential: true, values: ['urn:2earl:aal2'] } },
    });
    const res = await call(
      app,
      `/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: client.clientId,
        redirect_uri: 'https://rp.example/callback',
        scope: 'openid',
        state: 's',
        claims,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      }).toString()}`,
      { cookies: { '__Host-session': session }, ip: freshIp() },
    );
    expect(res.status).toBe(303);
    expect(res.headers.get('Location')).toContain('/account/security');
  });

  it('acts as a SAML 2.0 Identity Provider with signed Assertions verifiable by xml-crypto', async () => {
    const totpPage = await (
      await call(app, '/account/security/totp', {
        cookies: { '__Host-session': session },
        ip: freshIp(),
      })
    ).text();
    const totpSecret = (
      /<code class="secret">([A-Z2-7 ]+)<\/code>/.exec(totpPage)?.[1] ?? ''
    ).replace(/ /g, '');
    const enrol = await call(app, '/account/security/totp', {
      method: 'POST',
      headers: { ...FORM, Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' },
      cookies: { '__Host-session': session },
      body: new URLSearchParams({ code: await totpCode(totpSecret, totpStep(now)) }),
      ip: freshIp(),
    });
    expect(enrol.status).toBe(303);

    // 1. Register SAML 2.0 SP via /admin/apps.
    const spEntityId = 'https://sp.example/saml/metadata';
    const spAcsUrl = 'https://sp.example/saml/acs';
    const addSp = await call(app, '/admin/apps', {
      method: 'POST',
      headers: { ...FORM, Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' },
      cookies: { '__Host-session': session },
      body: new URLSearchParams({
        action: 'saml_idp_create',
        name: 'Acme SAML SP',
        entity_id: spEntityId,
        acs_url: spAcsUrl,
      }),
      ip: freshIp(),
    });
    expect(addSp.status).toBe(200);
    expect(await addSp.text()).toContain(spEntityId);

    // 2. Fetch IdP Metadata & extract X.509 cert.
    const metaRes = await call(app, '/saml/idp/metadata', { ip: freshIp() });
    expect(metaRes.status).toBe(200);
    const metaXml = await metaRes.text();
    const certMatch = /<ds:X509Certificate>([^<]+)<\/ds:X509Certificate>/.exec(metaXml);
    expect(certMatch?.[1]).toBeTruthy();
    const pemCert = `-----BEGIN CERTIFICATE-----\n${certMatch?.[1] ?? ''}\n-----END CERTIFICATE-----`;

    // 3. SP-initiated HTTP-Redirect SSO with deflated AuthnRequest.
    const authnReqXml =
      `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req123" Version="2.0" IssueInstant="2026-12-01T00:00:00Z" AssertionConsumerServiceURL="${spAcsUrl}">` +
      `<saml:Issuer>${spEntityId}</saml:Issuer>` +
      '</samlp:AuthnRequest>';
    const deflated = deflateRawSync(Buffer.from(authnReqXml, 'utf8')).toString('base64');

    const ssoRes = await call(
      app,
      `/saml/idp/sso?${new URLSearchParams({ SAMLRequest: deflated, RelayState: 'relay-42' }).toString()}`,
      { cookies: { '__Host-session': session }, ip: freshIp() },
    );
    expect(ssoRes.status).toBe(200);
    const ssoHtml = await ssoRes.text();
    expect(ssoHtml).toContain(`action="${spAcsUrl}"`);
    expect(ssoHtml).toContain('name="RelayState" value="relay-42"');

    const samlRespMatch = /name="SAMLResponse" value="([^"]+)"/.exec(ssoHtml);
    expect(samlRespMatch?.[1]).toBeTruthy();
    const samlRespXml = Buffer.from(samlRespMatch?.[1] ?? '', 'base64').toString('utf8');

    // 4. Verify XML-DSig signature on the Assertion using xml-crypto!
    const doc = new DOMParser().parseFromString(samlRespXml, 'text/xml');
    const assertions = doc.getElementsByTagNameNS(
      'urn:oasis:names:tc:SAML:2.0:assertion',
      'Assertion',
    );
    expect(assertions.length).toBe(1);
    const sigs = doc.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature');
    expect(sigs.length).toBe(1);

    class EcdsaSha256 {
      getAlgorithmName() {
        return 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';
      }
      getSignature() {
        return '';
      }
      verifySignature(
        material: string,
        key: string | Buffer,
        signatureValue: string,
        cb?: (err: Error | null, valid?: boolean) => void,
      ) {
        const v = createVerify('SHA256');
        v.update(material);
        const ok = v.verify({ key, dsaEncoding: 'ieee-p1363' }, signatureValue, 'base64');
        if (cb) cb(null, ok);
        return ok;
      }
    }

    const verifier = new SignedXml({ publicCert: pemCert });
    verifier.SignatureAlgorithms['http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256'] =
      EcdsaSha256;
    const sig = sigs.item(0);
    if (!sig) throw new Error('missing signature');
    verifier.loadSignature(sig);
    const valid = verifier.checkSignature(samlRespXml);
    expect(valid).toBe(true);
    expect(samlRespXml).toContain('InResponseTo="_req123"');
    expect(samlRespXml).toContain(userId);
  });
});
