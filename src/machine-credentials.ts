import {
  calculateJwkThumbprint,
  exportJWK,
  importJWK,
  importSPKI,
  importX509,
  type JWK,
} from 'jose';
import { randomToken, sha256Hex } from './crypto';

/**
 * Credentials of service accounts (DESIGN §4.33, phase 14). An account holds any number of them,
 * so a key or secret rotates without a new client ID:
 *
 * - `secret`: a random secret, shown once; 2earl keeps its SHA-256 and last four characters.
 * - `public_key`: one public signing key (PEM, certificate, JWK or each key of a JWK set) for
 *   `private_key_jwt` (RFC 7523).
 * - `jwks_uri`: the customer's own JWK set URL, read (and cached for five minutes) when a JWT
 *   arrives, so they rotate keys on their side without telling 2earl.
 * - `federated`: workload identity federation. Tokens another OIDC issuer gives the customer's
 *   workload (GitHub Actions, GitLab CI, Google Cloud, a Kubernetes cluster) are exchanged at the
 *   token endpoint (RFC 8693) when issuer, subject and audience match exactly. No secret exists.
 */

export type CredentialKind = 'secret' | 'public_key' | 'jwks_uri' | 'federated';

export interface Credential {
  id: string;
  kind: CredentialKind;
  label: string;
  /** Last four characters of a secret. */
  secretHint: string | null;
  kid: string | null;
  /** RFC 7638 thumbprint of a public key. */
  thumbprint: string | null;
  jwksUri: string | null;
  issuer: string | null;
  subject: string | null;
  audience: string | null;
  expiresAt: number | null;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface CredentialRow {
  id: string;
  account_id: string;
  kind: CredentialKind;
  label: string;
  secret_hash: string | null;
  secret_hint: string | null;
  public_jwk: string | null;
  kid: string | null;
  thumbprint: string | null;
  jwks_uri: string | null;
  issuer: string | null;
  subject: string | null;
  audience: string | null;
  expires_at: number | null;
  created_at: number;
  last_used_at: number | null;
}

export const toCredential = (r: CredentialRow): Credential => ({
  id: r.id,
  kind: r.kind,
  label: r.label,
  secretHint: r.secret_hint,
  kid: r.kid,
  thumbprint: r.thumbprint,
  jwksUri: r.jwks_uri,
  issuer: r.issuer,
  subject: r.subject,
  audience: r.audience,
  expiresAt: r.expires_at,
  createdAt: r.created_at,
  lastUsedAt: r.last_used_at,
});

export const MAX_CREDENTIALS = 10;
/** Two at once: the old one and its replacement while a rotation rolls out. */
export const MAX_SECRETS = 2;
/** Signing algorithms of keys customers register (client assertions). */
export const KEY_ALGS = ['ES256', 'EdDSA', 'RS256'] as const;
/** Algorithms accepted from federated issuers (what GitHub, GitLab, Google, Kubernetes use). */
export const FEDERATION_ALGS = ['RS256', 'RS384', 'RS512', 'PS256', 'ES256', 'ES384', 'EdDSA'];
/** The longest an issuer's token may claim to live: a day. Longer is not a workload token. */
export const MAX_FEDERATED_LIFETIME = 24 * 3600;
/** The longest a credential may be set to last. */
export const MAX_CREDENTIAL_DAYS = 2 * 366;

/** Issuers whose workloads commonly call APIs, with the subject their tokens carry. */
export const FEDERATION_PRESETS = [
  {
    id: 'github',
    name: 'GitHub Actions',
    issuer: 'https://token.actions.githubusercontent.com',
    subject: 'repo:ORG/REPO:ref:refs/heads/main',
  },
  {
    id: 'gitlab',
    name: 'GitLab CI/CD',
    issuer: 'https://gitlab.com',
    subject: 'project_path:GROUP/PROJECT:ref_type:branch:ref:main',
  },
  {
    id: 'google',
    name: 'Google Cloud',
    issuer: 'https://accounts.google.com',
    subject: 'the Google service account’s unique ID (21 digits)',
  },
  {
    id: 'kubernetes',
    name: 'Kubernetes',
    issuer: 'https://your-cluster-issuer.example',
    subject: 'system:serviceaccount:NAMESPACE:NAME',
  },
] as const;

/** An https URL without credentials or fragment, at most 500 characters; null otherwise. */
export function httpsUrl(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 500) return null;
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'https:' || u.username || u.password || u.hash) return null;
    return u.toString();
  } catch {
    return null;
  }
}

/** An issuer as its tokens name it: https, no trailing slash. */
export function issuerOf(raw: unknown): string | null {
  const url = httpsUrl(raw);
  if (!url || new URL(url).search) return null;
  return url.replace(/\/+$/, '');
}

function cleanKey(raw: JWK, alg: string): JWK {
  const { kty, crv, x, y, n, e, kid } = raw;
  return Object.fromEntries(
    Object.entries({ kty, crv, x, y, n, e, kid, alg, use: 'sig' }).filter(
      ([, v]) => v !== undefined,
    ),
  );
}

async function checkedKey(raw: unknown): Promise<JWK | null> {
  if (typeof raw !== 'object' || raw === null) return null;
  const k = raw as JWK;
  if ('d' in k || 'p' in k || 'k' in k) return null;
  const alg = k.alg ?? (k.kty === 'EC' ? 'ES256' : k.kty === 'OKP' ? 'EdDSA' : 'RS256');
  if (!(KEY_ALGS as readonly string[]).includes(alg)) return null;
  if (k.use !== undefined && k.use !== 'sig') return null;
  try {
    await importJWK({ ...k, alg }, alg);
  } catch {
    return null;
  }
  const clean = cleanKey(k, alg);
  if (!clean.kid) clean.kid = await calculateJwkThumbprint(clean);
  return clean;
}

const PEM = /-----BEGIN (PUBLIC KEY|CERTIFICATE)-----[\s\S]+?-----END \1-----/g;

/**
 * Public signing keys as people have them: PEM (`BEGIN PUBLIC KEY`), a certificate, one JWK or a
 * JWK set. At most five; never a private key. Null when anything doesn't parse.
 */
export async function parsePublicKeys(text: string): Promise<JWK[] | null> {
  const trimmed = text.trim();
  if (trimmed.length === 0 || trimmed.length > 20_000) return null;
  if (/PRIVATE KEY/.test(trimmed)) return null;
  const out: JWK[] = [];
  const pems = trimmed.match(PEM);
  if (pems) {
    for (const pem of pems) {
      let found: JWK | null = null;
      for (const alg of KEY_ALGS) {
        try {
          const key = pem.includes('CERTIFICATE')
            ? await importX509(pem, alg, { extractable: true })
            : await importSPKI(pem, alg, { extractable: true });
          found = await checkedKey({ ...(await exportJWK(key)), alg });
          if (found) break;
        } catch {
          /* try the next algorithm */
        }
      }
      if (!found) return null;
      out.push(found);
    }
  } else {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return null;
    }
    const list = Array.isArray((parsed as { keys?: unknown }).keys)
      ? (parsed as { keys: unknown[] }).keys
      : [parsed];
    for (const raw of list) {
      const key = await checkedKey(raw);
      if (!key) return null;
      out.push(key);
    }
  }
  return out.length > 0 && out.length <= 5 ? out : null;
}

// ---- Remote documents: JWK set URLs and OIDC discovery ----------------------------------------

const MAX_DOCUMENT = 100_000;
const CACHE_SECONDS = 300;
const cache = new Map<string, { at: number; value: unknown }>();

/** A small JSON document over https: no redirects, five seconds, 100 kB; cached five minutes. */
async function fetchJson(url: string, now: number, fetcher: typeof fetch): Promise<unknown> {
  const hit = cache.get(url);
  if (hit && now - hit.at < CACHE_SECONDS) return hit.value;
  const res = await fetcher(url, {
    headers: { accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(`fetch ${String(res.status)}`);
  const text = await res.text();
  if (text.length > MAX_DOCUMENT) throw new Error('too large');
  const value: unknown = JSON.parse(text);
  if (cache.size > 200) cache.clear();
  cache.set(url, { at: now, value });
  return value;
}

/** Forget cached documents (tests). */
export const forgetRemoteDocuments = () => {
  cache.clear();
};

/** The public signing keys at a JWK set URL; keys that aren't usable are skipped. */
export async function remoteKeys(
  url: string,
  now: number,
  fetcher: typeof fetch = fetch,
): Promise<JWK[]> {
  const doc = (await fetchJson(url, now, fetcher)) as { keys?: unknown };
  if (!Array.isArray(doc.keys)) throw new Error('no keys');
  const out: JWK[] = [];
  for (const raw of doc.keys.slice(0, 50)) {
    if (typeof raw !== 'object' || raw === null) continue;
    const k = raw as JWK;
    if ('d' in k || 'p' in k || 'k' in k || (k.use !== undefined && k.use !== 'sig')) continue;
    out.push(k);
  }
  return out;
}

/** An OIDC issuer's JWK set URL, from its discovery document, which must name it exactly. */
export async function issuerKeysUrl(
  issuer: string,
  now: number,
  fetcher: typeof fetch = fetch,
): Promise<string> {
  const doc = (await fetchJson(`${issuer}/.well-known/openid-configuration`, now, fetcher)) as {
    issuer?: unknown;
    jwks_uri?: unknown;
  };
  if (typeof doc.issuer !== 'string' || doc.issuer.replace(/\/+$/, '') !== issuer) {
    throw new Error('issuer mismatch');
  }
  const url = httpsUrl(doc.jwks_uri);
  if (!url) throw new Error('no jwks_uri');
  return url;
}

// ---- Making credentials ----------------------------------------------------------------------

export type CredentialInput = {
  label?: string;
  /** Unix seconds; optional. */
  expiresAt?: number | null;
} & (
  | { kind: 'secret' }
  | { kind: 'public_key'; key: string }
  | { kind: 'jwks_uri'; uri: string }
  | { kind: 'federated'; issuer: string; subject: string; audience?: string | null }
);

export type CredentialProblem =
  | 'invalid_keys'
  | 'invalid_uri'
  | 'invalid_issuer'
  | 'invalid_subject'
  | 'invalid_audience'
  | 'invalid_expiry'
  | 'invalid_kind';

type NewRow = Omit<CredentialRow, 'account_id' | 'created_at' | 'last_used_at'>;

/** Rows for one input (a JWK set gives one row per key) and the secret, when one was made. */
export async function prepareCredential(
  issuer: string,
  now: number,
  input: CredentialInput,
): Promise<
  { ok: true; rows: NewRow[]; secret: string | null } | { ok: false; reason: CredentialProblem }
> {
  const expires = input.expiresAt ?? null;
  if (
    expires !== null &&
    (!Number.isInteger(expires) || expires <= now || expires > now + MAX_CREDENTIAL_DAYS * 86400)
  ) {
    return { ok: false, reason: 'invalid_expiry' };
  }
  const label = (input.label ?? '').replace(/\s+/g, ' ').trim().slice(0, 60);
  const base = {
    secret_hash: null,
    secret_hint: null,
    public_jwk: null,
    kid: null,
    thumbprint: null,
    jwks_uri: null,
    issuer: null,
    subject: null,
    audience: null,
    expires_at: expires,
  };
  const id = () => `sac_${randomToken(12)}`;
  switch (input.kind) {
    case 'secret': {
      const secret = `2earl_sa_${randomToken(32)}`;
      return {
        ok: true,
        secret,
        rows: [
          {
            ...base,
            id: id(),
            kind: 'secret',
            label: label || 'Secret',
            secret_hash: await sha256Hex(secret),
            secret_hint: secret.slice(-4),
          },
        ],
      };
    }
    case 'public_key': {
      const keys = await parsePublicKeys(input.key);
      if (!keys) return { ok: false, reason: 'invalid_keys' };
      const rows: NewRow[] = [];
      for (const key of keys) {
        const thumbprint = await calculateJwkThumbprint(key);
        rows.push({
          ...base,
          id: id(),
          kind: 'public_key',
          label: label || `Key ${(key.kid ?? thumbprint).slice(0, 16)}`,
          public_jwk: JSON.stringify(key),
          kid: key.kid ?? null,
          thumbprint,
        });
      }
      return { ok: true, secret: null, rows };
    }
    case 'jwks_uri': {
      const uri = httpsUrl(input.uri);
      if (!uri) return { ok: false, reason: 'invalid_uri' };
      return {
        ok: true,
        secret: null,
        rows: [
          { ...base, id: id(), kind: 'jwks_uri', label: label || new URL(uri).host, jwks_uri: uri },
        ],
      };
    }
    case 'federated': {
      const iss = issuerOf(input.issuer);
      if (!iss) return { ok: false, reason: 'invalid_issuer' };
      const subject = typeof input.subject === 'string' ? input.subject.trim() : '';
      if (subject.length === 0 || subject.length > 300 || /[\s*]/.test(subject)) {
        return { ok: false, reason: 'invalid_subject' };
      }
      const audience = (input.audience ?? '').trim() || issuer;
      if (audience.length > 300 || /\s/.test(audience)) {
        return { ok: false, reason: 'invalid_audience' };
      }
      return {
        ok: true,
        secret: null,
        rows: [
          {
            ...base,
            id: id(),
            kind: 'federated',
            label: label || new URL(iss).host,
            issuer: iss,
            subject,
            audience,
          },
        ],
      };
    }
    default:
      return { ok: false, reason: 'invalid_kind' };
  }
}

export async function insertCredentials(
  db: D1Database,
  accountId: string,
  rows: NewRow[],
  createdBy: string | null,
  now: number,
): Promise<void> {
  await db.batch(
    rows.map((r) =>
      db
        .prepare(
          `INSERT INTO service_account_credentials
             (id, account_id, kind, label, secret_hash, secret_hint, public_jwk, kid, thumbprint,
              jwks_uri, issuer, subject, audience, expires_at, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          r.id,
          accountId,
          r.kind,
          r.label,
          r.secret_hash,
          r.secret_hint,
          r.public_jwk,
          r.kid,
          r.thumbprint,
          r.jwks_uri,
          r.issuer,
          r.subject,
          r.audience,
          r.expires_at,
          createdBy,
          now,
        ),
    ),
  );
}

export async function credentialRows(db: D1Database, accountId: string): Promise<CredentialRow[]> {
  const { results } = await db
    .prepare(
      'SELECT * FROM service_account_credentials WHERE account_id = ? ORDER BY created_at, id',
    )
    .bind(accountId)
    .all<CredentialRow>();
  return results;
}

export async function credentialsOf(db: D1Database, accountId: string): Promise<Credential[]> {
  return (await credentialRows(db, accountId)).map(toCredential);
}

/** Records a use at most once an hour, so a busy backend doesn't write on every token. */
export async function markUsed(db: D1Database, row: CredentialRow, now: number): Promise<void> {
  if (row.last_used_at !== null && now - row.last_used_at < 3600) return;
  await db
    .prepare('UPDATE service_account_credentials SET last_used_at = ? WHERE id = ?')
    .bind(now, row.id)
    .run();
}
