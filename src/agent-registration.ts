import type { Hono } from 'hono';
import type { Deps } from './app';
import { audit } from './audit';
import {
  createDeviceRequest,
  deviceCallback,
  deviceHash,
  NO_STORE,
  oauthError,
  pollDeviceRequest,
  type DeviceRow,
} from './device';
import { clientIp, type AppContext, type AppEnv } from './http';
import { authorizationServer } from './oauth';
import { resolveServiceForResource } from './service-registry';

/**
 * Agent registration (auth.md, DESIGN §4.43): an AI agent gets access for a person without that
 * person filling in a sign-up form in the agent.
 *
 * Only the `service_auth` type is offered (the protocol's verified-email path; `identity_assertion`
 * with `assertion_type: verified_email` before auth.md v0.6). It is the device grant (§4.13) with
 * an email address attached:
 * 1. The agent posts `{ type, login_hint, resource, scope? }` to `/agent/identity`. login registers a
 *    public client for it and stores a device request bound to that address.
 * 2. The agent shows the person the code and the link (`/device`). The person signs in (or signs
 *    up), and only an account that owns that address may continue to the ordinary consent page.
 * 3. The agent polls `/oauth/token` with the claim grant and its claim token, and gets the same
 *    tokens a device would: an access token for that one resource, and a refresh token.
 *
 * Not offered: `anonymous` (2earl has no access without a person) and ID-JAG (login trusts no
 * agent provider's issuer yet). Both answer `*_not_enabled`.
 *
 * Discovery names both the current fields (v0.6: `identity_endpoint`, `claim_endpoint`,
 * `service_auth`) and the earlier ones (v0.1: `register_uri`, `claim_uri`, `verified_email`), which
 * scanners still check.
 */

export const CLAIM_GRANT = 'urn:workos:agent-auth:grant-type:claim';

const PATHS = {
  identity: '/agent/identity',
  claim: '/agent/identity/claim',
  /** auth.md v0.1 names. */
  legacyIdentity: '/agent/auth',
  legacyClaim: '/agent/auth/claim',
} as const;

/** The `agent_auth` block of the authorization server metadata. */
export function agentAuthMetadata(env: Env): Record<string, unknown> {
  return {
    skill: `${env.ISSUER}/auth.md`,
    identity_endpoint: `${env.ISSUER}${PATHS.identity}`,
    claim_endpoint: `${env.ISSUER}${PATHS.claim}`,
    register_uri: `${env.ISSUER}${PATHS.legacyIdentity}`,
    claim_uri: `${env.ISSUER}${PATHS.legacyClaim}`,
    identity_types_supported: ['service_auth', 'identity_assertion'],
    service_auth: { credential_types_supported: ['access_token'] },
    identity_assertion: {
      assertion_types_supported: ['verified_email'],
      credential_types_supported: ['access_token'],
    },
  };
}

/** A plain address check: the person proves the address by signing in, not this. */
function isEmail(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= 254 &&
    /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(value)
  );
}

/** What the agent calls itself, shown on the consent page as a registered app's name is. */
function agentName(raw: unknown): string {
  if (typeof raw !== 'string') return 'AI agent';
  // Control characters out, so the name shows as one plain line.
  let clean = '';
  for (const ch of raw) {
    const code = ch.codePointAt(0) ?? 0;
    if (code >= 0x20 && code !== 0x7f) clean += ch;
  }
  clean = clean.trim().slice(0, 80);
  return clean || 'AI agent';
}

type Registration = { ok: true; email: string } | { ok: false; error: string; description: string };

/** The registration types, current and earlier, mapped to the one login offers. */
function readType(body: Record<string, unknown>): Registration {
  if (body.type === 'service_auth') {
    return isEmail(body.login_hint)
      ? { ok: true, email: body.login_hint }
      : {
          ok: false,
          error: 'invalid_login_hint',
          description: 'login_hint must be an email address',
        };
  }
  if (body.type === 'identity_assertion') {
    if (body.assertion_type === 'verified_email') {
      return isEmail(body.assertion)
        ? { ok: true, email: body.assertion }
        : {
            ok: false,
            error: 'invalid_login_hint',
            description: 'assertion must be an email address',
          };
    }
    return {
      ok: false,
      error: 'identity_assertion_not_enabled',
      description: 'Only the verified_email assertion is accepted; use type service_auth',
    };
  }
  if (body.type === 'anonymous') {
    return {
      ok: false,
      error: 'anonymous_not_enabled',
      description: 'Access always belongs to a person; use type service_auth with their email',
    };
  }
  return {
    ok: false,
    error: 'invalid_request',
    description: 'type must be service_auth (or identity_assertion with verified_email)',
  };
}

function claimBlock(env: Env, userCode: string, expiresIn: number, interval: number) {
  return {
    user_code: userCode,
    verification_uri: `${env.ISSUER}/device`,
    verification_uri_complete: `${env.ISSUER}/device?user_code=${userCode}`,
    expires_in: expiresIn,
    interval,
  };
}

async function register(c: AppContext, deps: Deps): Promise<Response> {
  const { success } = await c.env.TOKEN_RATE_LIMITER.limit({ key: clientIp(c) ?? 'unknown' });
  if (!success) return c.json({ error: 'slow_down' }, 429, NO_STORE);
  const body = await c.req.json<Record<string, unknown>>().catch(() => null);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return oauthError(c, 'invalid_request', 'A JSON object body is required');
  }
  const kind = readType(body);
  if (!kind.ok) return oauthError(c, kind.error, kind.description);

  const resource = typeof body.resource === 'string' ? body.resource : '';
  const service = resource ? await resolveServiceForResource(c.env, resource) : undefined;
  if (!service) {
    return oauthError(
      c,
      'invalid_target',
      'Name the resource: the "resource" of its protected resource metadata (RFC 9728)',
    );
  }
  // Scopes that only an app's own client may hold (§4.32) are never an agent's.
  const offered = Object.keys(service.scopes).filter((s) => !service.firstPartyClients?.[s]);
  const requested =
    typeof body.scope === 'string' ? body.scope.split(' ').filter(Boolean) : offered;
  if (requested.length === 0 || !requested.every((s) => offered.includes(s))) {
    return oauthError(c, 'invalid_scope', `Ask for scopes of this resource: ${offered.join(' ')}`);
  }

  const now = deps.now();
  const client = await authorizationServer(c.env)
    .getOAuthApi(c.env)
    .createClient({
      clientName: agentName(body.agent_name ?? body.client_name),
      redirectUris: [deviceCallback(c.env)],
      tokenEndpointAuthMethod: 'none',
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
    });
  const request = await createDeviceRequest(c.env, now, {
    clientId: client.clientId,
    scope: requested,
    resource,
    loginHint: kind.email.toLowerCase(),
  });
  await audit(c.env.DB, now, 'agent.registered', {
    clientId: client.clientId,
    ipPrefix: clientIp(c),
  });
  const claim = claimBlock(c.env, request.userCode, request.expiresIn, request.interval);
  return c.json(
    {
      registration_type: 'service_auth',
      client_id: client.clientId,
      claim_token: request.deviceCode,
      claim,
      // auth.md v0.4 puts the claim fields at the top level too.
      ...claim,
      token_endpoint: `${c.env.ISSUER}/oauth/token`,
      grant_type: CLAIM_GRANT,
      scope: requested.join(' '),
      resource,
    },
    200,
    NO_STORE,
  );
}

/** The claim attempt again, for an agent that lost it; the code stays the same. */
async function claim(c: AppContext, deps: Deps): Promise<Response> {
  const body = await c.req.json<Record<string, unknown>>().catch(() => null);
  const token = body?.claim_token;
  if (typeof token !== 'string' || !token) {
    return oauthError(c, 'invalid_request', 'claim_token is required');
  }
  const row = await c.env.DB.prepare(
    `SELECT * FROM device_codes
     WHERE id_hash = ? AND login_hint IS NOT NULL AND status = 'pending' AND expires_at > ?`,
  )
    .bind(await deviceHash(c.env, token), deps.now())
    .first<DeviceRow>();
  if (!row) {
    return oauthError(c, 'invalid_claim_token', 'Expired or unknown: register again');
  }
  return c.json(
    { claim: claimBlock(c.env, row.user_code, row.expires_at - deps.now(), row.interval) },
    200,
    NO_STORE,
  );
}

/** The token endpoint's answer for the claim grant (app.ts). */
export async function claimTokenResponse(
  c: AppContext,
  now: number,
  form: FormData,
  exchangeEnv: Env = c.env,
): Promise<Response> {
  const token = form.get('claim_token');
  if (typeof token !== 'string' || !token) {
    return oauthError(c, 'invalid_request', 'claim_token is required');
  }
  return pollDeviceRequest(c, now, token, { agentOnly: true }, exchangeEnv);
}

/** `/auth.md`: the same, in words an agent reads (agent_auth.skill). */
export function loginAuthMd(env: Env): string {
  const iss = env.ISSUER;
  return `# 2earl login auth.md

How an AI agent gets access to a 2earl service for a person. 2earl login (${iss}) is the
authorization server for every 2earl service.

## Who this is for

Agents acting for a person. Access always belongs to a person with a 2earl account, who approves it
and can take it back at any time. There is no anonymous access.

## Discovery

- Authorization server metadata (RFC 8414): ${iss}/.well-known/oauth-authorization-server (see \`agent_auth\`)
- Each service's protected resource metadata (RFC 9728) gives its \`resource\` and \`scopes_supported\`.

## Registration methods

- \`service_auth\`: supported. You name the person's email address; they approve.
- \`identity_assertion\` with \`assertion_type: verified_email\`: the same, under its earlier name.
- \`anonymous\` and ID-JAG: not offered (\`anonymous_not_enabled\`, \`identity_assertion_not_enabled\`).

Ask the person for their email address and for consent before you register.

## Register

\`POST ${iss}${PATHS.identity}\` (also \`${PATHS.legacyIdentity}\`), JSON:

\`\`\`json
{ "type": "service_auth", "login_hint": "person@example.com",
  "resource": "<the service's resource>", "scope": "<space-separated, optional>",
  "agent_name": "<your name, shown to the person>" }
\`\`\`

The answer has \`claim_token\` (keep it secret) and \`claim\` with \`user_code\`,
\`verification_uri\`, \`verification_uri_complete\`, \`expires_in\` (600) and \`interval\` (5).

## Claim

Show the person \`verification_uri_complete\` and the \`user_code\`. They sign in (or create an
account) with that email address, check the code and approve. Another account can't approve it.
Lost the code? \`POST ${iss}${PATHS.claim}\` with \`{ "claim_token": "…" }\`.

## Get a token

Poll \`POST ${iss}/oauth/token\` (form) every \`interval\` seconds with
\`grant_type=${CLAIM_GRANT}\` and \`claim_token\`. Until the person approves you get
\`authorization_pending\` (\`slow_down\` adds 5 seconds); \`access_denied\` and \`expired_token\` end
it. Then you get an \`access_token\` for that one resource and a \`refresh_token\`.

## Use the credential

Send \`Authorization: Bearer <access token>\` to the resource. Refresh with
\`grant_type=refresh_token\` and your \`client_id\`; revoke at \`${iss}/oauth/revoke\`. The person
sees and can disconnect you under Connected apps.
`;
}

export function registerAgentRoutes(app: Hono<AppEnv>, deps: Deps): void {
  for (const path of [PATHS.identity, PATHS.legacyIdentity]) {
    app.post(path, (c) => register(c, deps));
  }
  for (const path of [PATHS.claim, PATHS.legacyClaim]) {
    app.post(path, (c) => claim(c, deps));
  }
  app.get('/auth.md', (c) =>
    c.body(loginAuthMd(c.env), 200, {
      'Content-Type': 'text/markdown; charset=utf-8',
      'Cache-Control': 'public, max-age=300',
      'Access-Control-Allow-Origin': '*',
    }),
  );
}
