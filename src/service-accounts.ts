import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify, type JWK } from 'jose';
import { audit } from './audit';
import {
  type Credential,
  type CredentialInput,
  type CredentialProblem,
  type CredentialRow,
  FEDERATION_ALGS,
  MAX_FEDERATED_LIFETIME,
  MAX_SECRETS,
  credentialRows,
  credentialsOf,
  insertCredentials,
  issuerKeysUrl,
  issuerOf,
  markUsed,
  prepareCredential,
  remoteKeys,
  toCredential,
} from './machine-credentials';
import { inRange, parseRanges } from './org-policy';
import { pkceChallenge, randomToken, sha256Hex, timingSafeEqual } from './crypto';
import { workerCtx, type AppContext } from './http';
import { ACCESS_TOKEN_TTL_SECONDS, authorizationServer, type GrantProps } from './oauth';
import { activeServicesOf } from './customers';
import { resolveAllResources, resolveServiceForResource } from './service-registry';
import { IDENTITY, allResources, scopesFor, serviceForResource, type Service } from './services';
import { setting } from './config';

/**
 * Service accounts (DESIGN §4.33): an organization's backends, which act for the organization and
 * never for a person. A backend gets an access token with the client credentials grant
 * (RFC 6749 §4.4), authenticated with a secret (HTTP Basic or form fields) or with a JWT signed by
 * its own key (RFC 7523, `private_key_jwt`), or exchanges a token another OIDC issuer gave its
 * workload (RFC 8693, workload identity federation). An account holds any number of credentials
 * (`src/machine-credentials.ts`), so they rotate without a new client ID, and may be limited to
 * networks.
 *
 * The OAuth library has no client credentials grant, so, as for the device grant, login builds it
 * on the library's code flow and never mints tokens itself: each service account has a client of
 * its own in the library, login completes an authorization for the account and exchanges the code
 * at once. Its tokens are validated like everyone else's: `userId` is the account (`sa_…`), and
 * `props` say so (`kind: 'service_account'`, `org`). No refresh token, no ID token, no session, no
 * consent; access ends when the token does (15 minutes) or when the account is disabled.
 */

export const CLIENT_CREDENTIALS = 'client_credentials';
export const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_TOKEN_TYPES = [
  'urn:ietf:params:oauth:token-type:jwt',
  'urn:ietf:params:oauth:token-type:id_token',
];
export const JWT_BEARER_ASSERTION = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
export const ASSERTION_ALGS = ['ES256', 'EdDSA', 'RS256'] as const;
/** The longest a client assertion may be valid for, in seconds. */
export const MAX_ASSERTION_LIFETIME = 5 * 60;
const ID = /^sa_[A-Za-z0-9_-]{8,40}$/;
const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };

/** The redirect URI of service accounts' library clients: login's own, with no page behind it. */
export const serviceAccountCallback = (env: Env) => `${env.ISSUER}/service-accounts/callback`;

export interface ServiceAccount {
  id: string;
  orgId: string;
  name: string;
  status: 'active' | 'disabled';
  clientId: string;
  resource: string;
  scopes: string[];
  /** CIDR ranges tokens may be asked from; empty: anywhere. */
  networks: string[];
  createdAt: number;
  lastUsedAt: number | null;
}

/** An account with its credentials (never a secret: only its last four characters). */
export interface ServiceAccountView extends ServiceAccount {
  credentials: Credential[];
}

export interface ServiceAccountRow {
  id: string;
  org_id: string;
  name: string;
  status: 'active' | 'disabled';
  client_id: string;
  resource: string;
  scopes: string;
  networks: string | null;
  created_at: number;
  last_used_at: number | null;
}

type Row = ServiceAccountRow;

export const toServiceAccount = (row: Row): ServiceAccount => ({
  id: row.id,
  orgId: row.org_id,
  name: row.name,
  status: row.status,
  clientId: row.client_id,
  resource: row.resource,
  scopes: row.scopes.split(' ').filter(Boolean),
  networks: row.networks ? (JSON.parse(row.networks) as string[]) : [],
  createdAt: row.created_at,
  lastUsedAt: row.last_used_at,
});

const toAccount = toServiceAccount;

/**
 * The scopes a service account may hold for a resource: the service's, but never login's own
 * (`openid`, `email`, …: an account is nobody's sign-in) and never an app's own sign-in scope.
 */
export function serviceAccountScopesFor(service: Service | undefined): string[] {
  if (!service || service.id === IDENTITY.id) return [];
  return Object.keys(service.scopes).filter((s) => !service.firstPartyClients?.[s]);
}

export function serviceAccountScopes(env: Env, resource: string): string[] {
  return serviceAccountScopesFor(serviceForResource(env, resource));
}

/** Resources a service account can be made for (global). */
export function serviceAccountResources(env: Env): string[] {
  return allResources(env).filter((r) => serviceAccountScopes(env, r).length > 0);
}

export async function resolveServiceAccountScopes(env: Env, resource: string): Promise<string[]> {
  return serviceAccountScopesFor(await resolveServiceForResource(env, resource));
}

/**
 * Resources a specific organization may create service accounts or STS policies for: those of
 * the services 2earl staff turned on for it (`org_services`, active), whatever the service. An
 * app's team gets its own app's, unless that app's accounts belong to its customers.
 */
export async function orgServiceAccountResources(
  env: Env,
  db: D1Database,
  orgId: string,
): Promise<{ resource: string; label: string; scopes: string[] }[]> {
  const org = await db
    .prepare('SELECT kind, internal_service FROM organizations WHERE id = ?')
    .bind(orgId)
    .first<{ kind: string; internal_service: string | null }>();
  if (!org) return [];
  const active = org.kind === 'customer' ? await activeServicesOf(db, orgId) : new Set<string>();
  const resources = await resolveAllResources(env);
  const out: { resource: string; label: string; scopes: string[] }[] = [];
  for (const resource of resources) {
    const svc = await resolveServiceForResource(env, resource);
    if (!svc) continue;
    const scopes = serviceAccountScopesFor(svc);
    if (scopes.length === 0) continue;
    if (org.kind === 'customer') {
      // Only what 2earl staff turned on for this organization (DESIGN §4.38).
      if (!active.has(svc.id)) continue;
    } else if (svc.authz?.customers || svc.id !== org.internal_service) {
      // An app's team: its own app only, and never an app whose accounts belong to customers.
      continue;
    }
    out.push({ resource, label: svc.name, scopes });
  }
  return out;
}

export type CreateResult =
  | { ok: true; account: ServiceAccountView; secret: string | null }
  | {
      ok: false;
      reason:
        | 'invalid_name'
        | 'invalid_resource'
        | 'resource_not_granted'
        | 'invalid_scopes'
        | 'invalid_networks'
        | 'too_many'
        | CredentialProblem;
    };

/** CIDR ranges as stored (JSON) from what people type; null when one isn't a range. */
export function networksOf(input: readonly string[] | string | null | undefined): string[] | null {
  const text = Array.isArray(input) ? input.join('\n') : typeof input === 'string' ? input : '';
  const { ranges, invalid } = parseRanges(text);
  return invalid.length > 0 || ranges.length > 20 ? null : ranges;
}

/** Whether an organization may use a resource now: its service is on and active for it. */
export async function resourceOnFor(env: Env, orgId: string, resource: string): Promise<boolean> {
  return (await orgServiceAccountResources(env, env.DB, orgId)).some(
    (r) => r.resource === resource,
  );
}

export async function createServiceAccount(
  env: Env,
  now: number,
  input: {
    orgId: string;
    name: string;
    resource: string;
    scopes: readonly string[];
    /** Its first credential. */
    credential: CredentialInput;
    networks?: readonly string[];
    createdBy: string;
  },
): Promise<CreateResult> {
  const name = input.name.replace(/\s+/g, ' ').trim().slice(0, 60);
  if (!name) return { ok: false, reason: 'invalid_name' };
  const svc = await resolveServiceForResource(env, input.resource);
  const allowed = serviceAccountScopesFor(svc);
  if (allowed.length === 0) return { ok: false, reason: 'invalid_resource' };
  const granted = await orgServiceAccountResources(env, env.DB, input.orgId);
  if (!granted.some((g) => g.resource === input.resource)) {
    return { ok: false, reason: 'resource_not_granted' };
  }
  const scopes = [...new Set(input.scopes)].sort();
  if (scopes.length === 0 || !scopes.every((s) => allowed.includes(s))) {
    return { ok: false, reason: 'invalid_scopes' };
  }
  const networks = networksOf(input.networks ?? []);
  if (!networks) return { ok: false, reason: 'invalid_networks' };
  const made = await prepareCredential(env.ISSUER, now, input.credential);
  if (!made.ok) return made;
  const existing = await env.DB.prepare(
    'SELECT COUNT(*) AS n FROM service_accounts WHERE org_id = ?',
  )
    .bind(input.orgId)
    .first<{ n: number }>();
  if ((existing?.n ?? 0) >= setting('machines.max_service_accounts'))
    return { ok: false, reason: 'too_many' };

  const id = `sa_${randomToken(12)}`;
  const client = await authorizationServer(env)
    .getOAuthApi(env)
    .createClient({
      clientName: `Service account: ${name}`,
      redirectUris: [serviceAccountCallback(env)],
      tokenEndpointAuthMethod: 'none',
      grantTypes: ['authorization_code'],
      responseTypes: ['code'],
    });
  await env.DB.prepare(
    `INSERT INTO service_accounts
       (id, org_id, name, client_id, resource, scopes, networks, created_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      id,
      input.orgId,
      name,
      client.clientId,
      input.resource,
      scopes.join(' '),
      networks.length ? JSON.stringify(networks) : null,
      input.createdBy,
      now,
    )
    .run();
  await insertCredentials(env.DB, id, made.rows, input.createdBy, now);
  const account = await serviceAccountView(env.DB, id);
  if (!account) throw new Error('service account not stored');
  return { ok: true, account, secret: made.secret };
}

/** Adds a credential: a rotation. At most ten per account, two of them secrets. */
export async function addCredential(
  env: Env,
  now: number,
  accountId: string,
  input: CredentialInput,
  createdBy: string,
): Promise<
  | { ok: true; credentials: Credential[]; secret: string | null }
  | { ok: false; reason: CredentialProblem | 'not_found' | 'too_many' | 'too_many_secrets' }
> {
  const account = await serviceAccount(env.DB, accountId);
  if (!account) return { ok: false, reason: 'not_found' };
  const made = await prepareCredential(env.ISSUER, now, input);
  if (!made.ok) return made;
  const current = await credentialRows(env.DB, accountId);
  if (current.length + made.rows.length > setting('machines.max_credentials'))
    return { ok: false, reason: 'too_many' };
  if (input.kind === 'secret' && current.filter((c) => c.kind === 'secret').length >= MAX_SECRETS) {
    return { ok: false, reason: 'too_many_secrets' };
  }
  await insertCredentials(env.DB, accountId, made.rows, createdBy, now);
  const ids = new Set(made.rows.map((r) => r.id));
  return {
    ok: true,
    credentials: (await credentialsOf(env.DB, accountId)).filter((c) => ids.has(c.id)),
    secret: made.secret,
  };
}

/** Removes a credential at once. The last one stays: delete or disable the account instead. */
export async function removeCredential(
  db: D1Database,
  accountId: string,
  credentialId: string,
): Promise<
  { ok: true; credential: Credential } | { ok: false; reason: 'not_found' | 'last_credential' }
> {
  const rows = await credentialRows(db, accountId);
  const row = rows.find((r) => r.id === credentialId);
  if (!row) return { ok: false, reason: 'not_found' };
  if (rows.length === 1) return { ok: false, reason: 'last_credential' };
  await db
    .prepare('DELETE FROM service_account_credentials WHERE id = ? AND account_id = ?')
    .bind(credentialId, accountId)
    .run();
  return { ok: true, credential: toCredential(row) };
}

/**
 * Changes an account: name, scopes (of its resource), networks, or status. Disabling ends its
 * tokens at once.
 */
export async function updateServiceAccount(
  env: Env,
  accountId: string,
  change: {
    name?: string;
    scopes?: readonly string[];
    networks?: readonly string[] | string;
    status?: 'active' | 'disabled';
  },
): Promise<
  | { ok: true; account: ServiceAccount }
  | { ok: false; reason: 'not_found' | 'invalid_name' | 'invalid_scopes' | 'invalid_networks' }
> {
  const account = await serviceAccount(env.DB, accountId);
  if (!account) return { ok: false, reason: 'not_found' };
  const sets: string[] = [];
  const binds: (string | null)[] = [];
  if (change.name !== undefined) {
    const name = change.name.replace(/\s+/g, ' ').trim().slice(0, 60);
    if (!name) return { ok: false, reason: 'invalid_name' };
    sets.push('name = ?');
    binds.push(name);
  }
  if (change.scopes !== undefined) {
    const allowed = serviceAccountScopesFor(await resolveServiceForResource(env, account.resource));
    const scopes = [...new Set(change.scopes)].sort();
    if (scopes.length === 0 || !scopes.every((s) => allowed.includes(s))) {
      return { ok: false, reason: 'invalid_scopes' };
    }
    sets.push('scopes = ?');
    binds.push(scopes.join(' '));
  }
  if (change.networks !== undefined) {
    const networks = networksOf(change.networks);
    if (!networks) return { ok: false, reason: 'invalid_networks' };
    sets.push('networks = ?');
    binds.push(networks.length ? JSON.stringify(networks) : null);
  }
  if (change.status !== undefined) {
    sets.push('status = ?');
    binds.push(change.status);
  }
  if (sets.length > 0) {
    await env.DB.prepare(`UPDATE service_accounts SET ${sets.join(', ')} WHERE id = ?`)
      .bind(...binds, accountId)
      .run();
  }
  // Fewer scopes or a disabled account: tokens already out end now, not in 15 minutes.
  if (change.status === 'disabled' || change.scopes !== undefined) await revokeAll(env, accountId);
  const after = await serviceAccount(env.DB, accountId);
  if (!after) return { ok: false, reason: 'not_found' };
  return { ok: true, account: after };
}

export async function listServiceAccounts(
  db: D1Database,
  orgId: string,
): Promise<ServiceAccountView[]> {
  const { results } = await db
    .prepare('SELECT * FROM service_accounts WHERE org_id = ? ORDER BY created_at, id')
    .bind(orgId)
    .all<Row>();
  const { results: creds } = await db
    .prepare(
      `SELECT c.* FROM service_account_credentials c JOIN service_accounts a ON a.id = c.account_id
       WHERE a.org_id = ? ORDER BY c.created_at, c.id`,
    )
    .bind(orgId)
    .all<CredentialRow>();
  return results.map((r) => ({
    ...toAccount(r),
    credentials: creds.filter((c) => c.account_id === r.id).map(toCredential),
  }));
}

export async function serviceAccount(db: D1Database, id: string): Promise<ServiceAccount | null> {
  if (!ID.test(id)) return null;
  const row = await db.prepare('SELECT * FROM service_accounts WHERE id = ?').bind(id).first<Row>();
  return row ? toAccount(row) : null;
}

export async function serviceAccountView(
  db: D1Database,
  id: string,
): Promise<ServiceAccountView | null> {
  const account = await serviceAccount(db, id);
  return account ? { ...account, credentials: await credentialsOf(db, id) } : null;
}

/** Ends every token the account holds (within a minute everywhere: KV). */
async function revokeAll(env: Env, id: string): Promise<void> {
  const oauth = authorizationServer(env).getOAuthApi(env);
  let cursor: string | undefined;
  do {
    const page = await oauth.listUserGrants(id, { limit: 100, ...(cursor ? { cursor } : {}) });
    for (const grant of page.items) await oauth.revokeGrant(grant.id, id);
    cursor = page.cursor;
  } while (cursor);
}

/**
 * Deletes the account. Its tokens are revoked and its library client deleted right after, and
 * again by the cron until done (`service_account_cleanup`, filled by a trigger).
 */
export async function deleteServiceAccount(
  env: Env,
  orgId: string,
  id: string,
): Promise<ServiceAccount | null> {
  const account = await serviceAccount(env.DB, id);
  if (account?.orgId !== orgId) return null;
  await env.DB.prepare('DELETE FROM service_accounts WHERE id = ? AND org_id = ?')
    .bind(id, orgId)
    .run();
  await cleanUpServiceAccounts(env);
  return account;
}

/** Revokes the tokens and deletes the library clients of deleted accounts. */
export async function cleanUpServiceAccounts(env: Env): Promise<number> {
  const { results } = await env.DB.prepare(
    'SELECT id, client_id FROM service_account_cleanup ORDER BY created_at LIMIT 50',
  ).all<{ id: string; client_id: string }>();
  const oauth = authorizationServer(env).getOAuthApi(env);
  let done = 0;
  for (const row of results) {
    try {
      await revokeAll(env, row.id);
      await oauth.deleteClient(row.client_id);
      await env.DB.prepare('DELETE FROM service_account_cleanup WHERE id = ?').bind(row.id).run();
      done++;
    } catch (error) {
      console.error(
        'service account clean-up failed',
        error instanceof Error ? error.name : 'unknown',
      );
    }
  }
  return done;
}

// ---- The client credentials grant --------------------------------------------------------------

export function tokenError(
  c: AppContext,
  error: string,
  description: string,
  status = 400,
): Response {
  const headers: Record<string, string> = { ...NO_STORE };
  if (error === 'invalid_client')
    headers['WWW-Authenticate'] = `Basic realm="${new URL(c.env.ISSUER).host}"`;
  return c.json({ error, error_description: description }, status as 400, headers);
}

function basicCredentials(header: string | undefined): { id: string; secret: string } | null {
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header?.trim() ?? '');
  if (!match?.[1]) return null;
  try {
    const decoded = atob(match[1]);
    const colon = decoded.indexOf(':');
    if (colon < 1) return null;
    return {
      id: decodeURIComponent(decoded.slice(0, colon).replace(/\+/g, ' ')),
      secret: decodeURIComponent(decoded.slice(colon + 1).replace(/\+/g, ' ')),
    };
  } catch {
    return null;
  }
}

const active = (r: CredentialRow, now: number) => r.expires_at === null || r.expires_at > now;

type Method = 'client_secret_basic' | 'client_secret_post' | 'private_key_jwt' | 'token_exchange';

/** Verifies a JWT against one key; null when it doesn't verify with it. */
async function verifyWith(token: string, key: JWK, options: Parameters<typeof jwtVerify>[2]) {
  try {
    const alg = key.alg ?? (key.kty === 'EC' ? 'ES256' : key.kty === 'OKP' ? 'EdDSA' : 'RS256');
    return await jwtVerify(token, await importJWK({ ...key, alg }, alg), options);
  } catch {
    return null;
  }
}

/** Authenticates the calling backend. Null for any failure: the caller learns nothing more. */
async function authenticate(
  c: AppContext,
  now: number,
  form: FormData,
): Promise<{ row: Row; credential: CredentialRow; method: Method } | null> {
  const field = (name: string) => {
    const v = form.get(name);
    return typeof v === 'string' ? v : null;
  };
  const assertion = field('client_assertion');
  if (assertion !== null) {
    if (field('client_assertion_type') !== JWT_BEARER_ASSERTION) return null;
    let claimed: string | undefined;
    let kid: string | undefined;
    try {
      claimed = decodeJwt(assertion).iss;
      kid = decodeProtectedHeader(assertion).kid;
    } catch {
      return null;
    }
    if (typeof claimed !== 'string' || !ID.test(claimed)) return null;
    const sent = field('client_id');
    if (sent !== null && sent !== claimed) return null;
    const row = await c.env.DB.prepare('SELECT * FROM service_accounts WHERE id = ?')
      .bind(claimed)
      .first<Row>();
    if (!row) return null;
    const creds = (await credentialRows(c.env.DB, row.id)).filter(
      (r) => (r.kind === 'public_key' || r.kind === 'jwks_uri') && active(r, now),
    );
    const options = {
      issuer: row.id,
      subject: row.id,
      audience: [c.env.ISSUER, `${c.env.ISSUER}/oauth/token`],
      algorithms: [...ASSERTION_ALGS],
      currentDate: new Date(now * 1000),
      clockTolerance: 30,
    };
    let verified: { payload: { exp?: number; iat?: number; jti?: string } } | null = null;
    let used: CredentialRow | null = null;
    for (const cred of creds) {
      let keys: JWK[] = [];
      if (cred.kind === 'public_key' && cred.public_jwk)
        keys = [JSON.parse(cred.public_jwk) as JWK];
      else if (cred.jwks_uri) {
        try {
          keys = await remoteKeys(cred.jwks_uri, now);
        } catch {
          continue;
        }
      }
      for (const key of keys) {
        if (kid !== undefined && key.kid !== undefined && key.kid !== kid) continue;
        if (
          !(ASSERTION_ALGS as readonly string[]).includes(
            key.alg ?? (key.kty === 'EC' ? 'ES256' : key.kty === 'OKP' ? 'EdDSA' : 'RS256'),
          )
        )
          continue;
        verified = await verifyWith(assertion, key, options);
        if (verified) break;
      }
      if (verified) {
        used = cred;
        break;
      }
    }
    if (!verified || !used) return null;
    const { payload } = verified;
    if (typeof payload.exp !== 'number' || typeof payload.jti !== 'string') return null;
    if (payload.jti.length === 0 || payload.jti.length > 200) return null;
    const issuedAt = typeof payload.iat === 'number' ? payload.iat : now;
    if (
      payload.exp - issuedAt > MAX_ASSERTION_LIFETIME ||
      payload.exp > now + MAX_ASSERTION_LIFETIME
    )
      return null;
    // Used once (RFC 7523 §3): the ID is remembered until the assertion has expired.
    const once = await c.env.DB.prepare(
      'INSERT INTO client_assertion_jti (id_hash, expires_at) VALUES (?, ?) ON CONFLICT DO NOTHING',
    )
      .bind(await sha256Hex(`${row.id}\n${payload.jti}`), payload.exp + 60)
      .run();
    if (once.meta.changes === 0) return null;
    return { row, credential: used, method: 'private_key_jwt' };
  }

  const basic = basicCredentials(c.req.header('Authorization'));
  const id = basic?.id ?? field('client_id');
  const secret = basic?.secret ?? field('client_secret');
  if (!id || !secret || !ID.test(id)) {
    // Hash anyway, so unknown IDs take as long as wrong secrets.
    await sha256Hex(secret ?? '');
    return null;
  }
  const presented = await sha256Hex(secret);
  const row = await c.env.DB.prepare('SELECT * FROM service_accounts WHERE id = ?')
    .bind(id)
    .first<Row>();
  if (!row) return null;
  const match = (await credentialRows(c.env.DB, row.id)).find(
    (r) =>
      r.kind === 'secret' &&
      r.secret_hash !== null &&
      active(r, now) &&
      timingSafeEqual(presented, r.secret_hash),
  );
  if (!match) return null;
  return { row, credential: match, method: basic ? 'client_secret_basic' : 'client_secret_post' };
}

/** Whether the request comes from a network the account allows (all, when none are set). */
export function fromAllowedNetwork(c: AppContext, account: ServiceAccount): boolean {
  if (account.networks.length === 0) return true;
  const ip = c.req.header('CF-Connecting-IP') ?? '';
  return ip !== '' && account.networks.some((range) => inRange(ip, range));
}

export { authenticate as authenticateServiceAccount };

/**
 * The token endpoint's answer for `grant_type=client_credentials`. Called from app.ts for that
 * grant only. `exchangeEnv` carries a DPoP proof's key when the request had one.
 */
export async function clientCredentialsResponse(
  c: AppContext,
  now: number,
  form: FormData,
  exchangeEnv: Env = c.env,
): Promise<Response> {
  const auth = await authenticate(c, now, form);
  if (!auth) return tokenError(c, 'invalid_client', 'Client authentication failed', 401);
  return issueToken(c, now, form, exchangeEnv, auth.row, auth.credential, auth.method);
}

/**
 * Workload identity federation (RFC 8693): `grant_type=…:token-exchange`, `client_id` the
 * service account, `subject_token` a JWT its workload got from another OIDC issuer. Accepted when
 * one of the account's federated credentials names that issuer, the token's subject and an
 * audience it carries, exactly; the issuer's keys come from its discovery document.
 */
export async function tokenExchangeResponse(
  c: AppContext,
  now: number,
  form: FormData,
  exchangeEnv: Env = c.env,
): Promise<Response> {
  const field = (name: string) => {
    const v = form.get(name);
    return typeof v === 'string' ? v : null;
  };
  const refused = () => tokenError(c, 'invalid_grant', 'The subject token was not accepted');
  const type = field('subject_token_type');
  if (!type || !JWT_TOKEN_TYPES.includes(type)) {
    return tokenError(c, 'invalid_request', 'subject_token_type must be a JWT type');
  }
  if (field('actor_token') !== null) {
    return tokenError(c, 'invalid_request', 'actor_token is not supported');
  }
  const token = field('subject_token');
  const clientId = field('client_id');
  if (!token || !clientId || !ID.test(clientId)) {
    return tokenError(c, 'invalid_request', 'client_id and subject_token are required');
  }
  const row = await c.env.DB.prepare('SELECT * FROM service_accounts WHERE id = ?')
    .bind(clientId)
    .first<Row>();
  if (!row) return tokenError(c, 'invalid_client', 'Client authentication failed', 401);
  let claimedIssuer: string | null;
  try {
    claimedIssuer = issuerOf(decodeJwt(token).iss);
  } catch {
    return refused();
  }
  if (!claimedIssuer) return refused();
  const creds = (await credentialRows(c.env.DB, row.id)).filter(
    (r) => r.kind === 'federated' && r.issuer === claimedIssuer && active(r, now),
  );
  if (creds.length === 0) return refused();
  let payload: { sub?: string; aud?: string | string[]; exp?: number; iat?: number } | null = null;
  try {
    const keys = await remoteKeys(await issuerKeysUrl(claimedIssuer, now), now);
    const { kid, alg } = decodeProtectedHeader(token);
    for (const key of keys) {
      if (kid !== undefined && key.kid !== undefined && key.kid !== kid) continue;
      if (!alg || !FEDERATION_ALGS.includes(alg)) break;
      try {
        const verified = await jwtVerify(token, await importJWK({ ...key, alg }, alg), {
          issuer: [claimedIssuer, `${claimedIssuer}/`],
          algorithms: FEDERATION_ALGS,
          currentDate: new Date(now * 1000),
          clockTolerance: 60,
        });
        payload = verified.payload;
        break;
      } catch {
        /* the next key */
      }
    }
  } catch {
    return refused();
  }
  if (!payload || typeof payload.exp !== 'number') return refused();
  if (payload.exp - (typeof payload.iat === 'number' ? payload.iat : now) > MAX_FEDERATED_LIFETIME)
    return refused();
  const audiences = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
  const match = creds.find(
    (r) => r.subject === payload.sub && audiences.includes(r.audience ?? ''),
  );
  if (!match) return refused();
  return issueToken(c, now, form, exchangeEnv, row, match, 'token_exchange');
}

async function issueToken(
  c: AppContext,
  now: number,
  form: FormData,
  exchangeEnv: Env,
  row: Row,
  credential: CredentialRow,
  method: Method,
): Promise<Response> {
  const account = toAccount(row);
  if (account.status !== 'active') {
    return tokenError(c, 'invalid_client', 'Client authentication failed', 401);
  }
  if (!fromAllowedNetwork(c, account)) {
    return tokenError(c, 'unauthorized_client', 'Not allowed from this network');
  }
  const resourceField = form.get('resource');
  const resource = typeof resourceField === 'string' ? resourceField : account.resource;
  if (resource !== account.resource) {
    return tokenError(c, 'invalid_target', 'This service account is for another resource');
  }
  const scopeField = form.get('scope');
  const requested =
    typeof scopeField === 'string' ? scopeField.split(' ').filter(Boolean) : account.scopes;
  const service = await resolveServiceForResource(c.env, resource);
  if (
    !service ||
    requested.length === 0 ||
    !requested.every((s) => account.scopes.includes(s)) ||
    scopesFor(service, requested).length !== requested.length
  ) {
    return tokenError(c, 'invalid_scope', 'Ask for scopes this service account was given');
  }
  // A service account outlives the day it was made: no token once the service is off or
  // suspended for its organization (DESIGN §4.38, §4.40).
  if (!(await resourceOnFor(c.env, account.orgId, resource))) {
    return tokenError(
      c,
      'unauthorized_client',
      'This service is not turned on for the organization',
    );
  }

  const oauth = authorizationServer(c.env).getOAuthApi(c.env);
  const verifier = randomToken(48);
  const props: GrantProps = {
    uid: account.id,
    authTime: now,
    aal2At: null,
    kind: 'service_account',
    org: account.orgId,
  };
  const { redirectTo } = await oauth.completeAuthorization({
    request: {
      responseType: 'code',
      clientId: account.clientId,
      redirectUri: serviceAccountCallback(c.env),
      scope: requested,
      state: randomToken(16),
      codeChallenge: await pkceChallenge(verifier),
      codeChallengeMethod: 'S256',
      resource,
    },
    userId: account.id,
    metadata: { serviceAccount: account.id },
    scope: requested,
    props,
  });
  const code = new URL(redirectTo).searchParams.get('code');
  if (!code) throw new Error('no authorization code for the service account');
  const exchanged = await authorizationServer(c.env).fetch(
    new Request(`${c.env.ISSUER}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: serviceAccountCallback(c.env),
        client_id: account.clientId,
        code_verifier: verifier,
        resource,
      }),
    }),
    exchangeEnv,
    workerCtx(c),
  );
  if (!exchanged.ok) return exchanged;
  const body = await exchanged.json<Record<string, unknown>>();

  // Earlier grants whose tokens have expired: gone, so an account's grants don't pile up.
  const older = await oauth.listUserGrants(account.id, { limit: 100 });
  for (const grant of older.items) {
    if (grant.createdAt < now - ACCESS_TOKEN_TTL_SECONDS - 60) {
      await oauth.revokeGrant(grant.id, account.id);
    }
  }
  if (account.lastUsedAt === null || now - account.lastUsedAt > 3600) {
    await c.env.DB.prepare('UPDATE service_accounts SET last_used_at = ? WHERE id = ?')
      .bind(now, account.id)
      .run();
    await audit(c.env.DB, now, 'service_account.used', {
      clientId: account.clientId,
      detail: { org: account.orgId, service_account: account.id, method },
    });
  }
  await markUsed(c.env.DB, credential, now);
  return c.json(
    {
      access_token: body.access_token,
      token_type: body.token_type,
      expires_in: body.expires_in,
      scope: body.scope,
      ...(method === 'token_exchange'
        ? { issued_token_type: 'urn:ietf:params:oauth:token-type:access_token' }
        : {}),
    },
    200,
    NO_STORE,
  );
}
