import { scrypt } from 'node:crypto';
import { base64url, hmacHex, timingSafeEqual } from './crypto';
import { setting } from './config';

/**
 * Passwords (DESIGN §4.46): a credential of an account, kept only as a hash.
 *
 * **Hash.** scrypt (N = 2^15, r = 8, p = 3, OWASP's recommendation), a random salt per password,
 * the input keyed first with a pepper so a copy of the database alone can't be checked offline.
 * Stored as `scrypt$<N>.<r>.<p>$<pepper id>$<salt>$<hash>`: the parameters and the pepper travel
 * with the hash, so either can change and old hashes still verify, then are replaced at the next
 * sign-in (`needsRehash`).
 *
 * **Pepper.** `PASSWORD_PEPPER` when the Worker has it (pepper id `p`); otherwise one derived
 * from `SESSION_PEPPER` for this purpose only (pepper id `s`), so passwords work without a new
 * secret, and move to `PASSWORD_PEPPER` once it is set.
 *
 * **Policy.** At least `password.min_length` characters (default 12), at most 128; no rules
 * about character kinds (NIST SP 800-63B); not the address or the brand; not in the Pwned
 * Passwords list (only the first five characters of its SHA-1 leave the Worker).
 */

const PARAMS = { N: 2 ** 15, r: 8, p: 3 } as const;
const MAXMEM = 64 * 1024 * 1024;
export const MAX_LENGTH = 128;

const encoder = new TextEncoder();

function scryptAsync(
  password: string,
  salt: Uint8Array,
  params: { N: number; r: number; p: number },
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 32, { ...params, maxmem: MAXMEM }, (error, key) => {
      if (error) reject(error);
      else resolve(new Uint8Array(key));
    });
  });
}

function fromBase64url(text: string): Uint8Array {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
}

/** The pepper to use for new hashes, and its id. */
function currentPepper(env: Env): { id: 'p' | 's'; value: string } {
  const own = (env as unknown as Record<string, unknown>).PASSWORD_PEPPER;
  if (typeof own === 'string' && own.length >= 16) return { id: 'p', value: own };
  return { id: 's', value: env.SESSION_PEPPER };
}

function pepperFor(env: Env, id: string): string | null {
  if (id === 'p') {
    const own = (env as unknown as Record<string, unknown>).PASSWORD_PEPPER;
    return typeof own === 'string' && own.length >= 16 ? own : null;
  }
  if (id === 's') return env.SESSION_PEPPER;
  return null;
}

async function keyed(pepper: string, password: string): Promise<string> {
  return hmacHex(pepper, `password:${password.normalize('NFKC')}`);
}

export async function hashPassword(env: Env, password: string): Promise<string> {
  const pepper = currentPepper(env);
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const hash = await scryptAsync(await keyed(pepper.value, password), salt, PARAMS);
  return `scrypt$${String(PARAMS.N)}.${String(PARAMS.r)}.${String(PARAMS.p)}$${pepper.id}$${base64url(salt)}$${base64url(hash)}`;
}

/**
 * Test accounts' hashes from before temporary users (DESIGN §4.42, migration 0049): PBKDF2-SHA-256
 * of the password keyed with SESSION_PEPPER, the salt used as text. Replaced at the next sign-in.
 */
async function verifyLegacyTest(env: Env, stored: string, password: string): Promise<boolean> {
  const [, iterations = '', salt = '', hash = ''] = stored.split('$');
  const rounds = Number(iterations);
  if (!(rounds >= 1000 && rounds <= 1_000_000)) return false;
  const keyedInput = await hmacHex(env.SESSION_PEPPER, `test-account-password:${password}`);
  const material = await crypto.subtle.importKey(
    'raw',
    encoder.encode(keyedInput),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode(salt), iterations: rounds },
    material,
    256,
  );
  return timingSafeEqual(base64url(new Uint8Array(bits)), hash);
}

/** Whether `password` matches `stored`. Unknown formats never match. */
export async function verifyPassword(env: Env, stored: string, password: string): Promise<boolean> {
  if (stored.startsWith('pbkdf2-test$')) return verifyLegacyTest(env, stored, password);
  const parts = stored.split('$');
  if (parts.length !== 5 || parts[0] !== 'scrypt') return false;
  const [, params = '', pepperId = '', salt = '', hash = ''] = parts;
  const [N, r, p] = params.split('.').map(Number);
  if (!N || !r || !p || N > 2 ** 17 || r > 16 || p > 8) return false;
  const pepper = pepperFor(env, pepperId);
  if (!pepper) return false;
  const derived = await scryptAsync(await keyed(pepper, password), fromBase64url(salt), {
    N,
    r,
    p,
  });
  return timingSafeEqual(base64url(derived), hash);
}

/** Whether a hash that verified should be replaced (other parameters, or the old pepper). */
export function needsRehash(env: Env, stored: string): boolean {
  const [, params, pepperId] = stored.split('$');
  return (
    params !== `${String(PARAMS.N)}.${String(PARAMS.r)}.${String(PARAMS.p)}` ||
    pepperId !== currentPepper(env).id
  );
}

/** Work equal to one verification, for unknown addresses: the answer time tells nothing. */
export async function dummyVerify(env: Env, password: string): Promise<void> {
  const salt = new Uint8Array(16);
  await scryptAsync(await keyed(currentPepper(env).value, password), salt, PARAMS);
}

// ---- Policy -------------------------------------------------------------------------------------

export type PolicyFailure = 'too_short' | 'too_long' | 'personal' | 'breached';

/** Why a new password isn't accepted, or null. `fetchFn` reaches Pwned Passwords. */
export async function checkPolicy(
  password: string,
  context: { email?: string | null; brand?: string },
  fetchFn: typeof fetch,
): Promise<PolicyFailure | null> {
  // Characters as people count them, not UTF-16 units.
  const length = Array.from(new Intl.Segmenter().segment(password)).length;
  if (length < setting('password.min_length')) return 'too_short';
  if (length > MAX_LENGTH) return 'too_long';
  const lower = password.toLowerCase();
  const local = context.email?.split('@')[0]?.toLowerCase() ?? '';
  if (
    (context.email && lower === context.email.toLowerCase()) ||
    (local.length >= 4 && lower.includes(local) && lower.replace(local, '').length < 6) ||
    (context.brand && lower.replaceAll(context.brand.toLowerCase(), '').length < 4)
  ) {
    return 'personal';
  }
  if (setting('password.breach_check') === 1 && (await isBreached(password, fetchFn))) {
    return 'breached';
  }
  return null;
}

/**
 * Pwned Passwords' range API (k-anonymity): only the first five hex characters of the SHA-1
 * leave the Worker. A network failure lets the password through, and is logged.
 */
export async function isBreached(password: string, fetchFn: typeof fetch): Promise<boolean> {
  const digest = await crypto.subtle.digest('SHA-1', encoder.encode(password));
  const hex = [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  try {
    const response = await fetchFn(`https://api.pwnedpasswords.com/range/${hex.slice(0, 5)}`, {
      headers: { 'Add-Padding': 'true', 'User-Agent': 'login-password-check' },
      signal: AbortSignal.timeout(2000),
    });
    if (!response.ok) throw new Error(`pwned_http_${String(response.status)}`);
    const suffix = hex.slice(5);
    const body = await response.text();
    return body.split('\n').some((line) => {
      const [candidate, count] = line.trim().split(':');
      return candidate === suffix && Number(count) > 0;
    });
  } catch (error) {
    console.warn('breach check unavailable', error instanceof Error ? error.name : 'unknown');
    return false;
  }
}

// ---- Credentials ------------------------------------------------------------------------------

export interface PasswordState {
  set: boolean;
  setAt: number | null;
  lastUsedAt: number | null;
  lockedUntil: number | null;
  mustChange: boolean;
}

export async function passwordState(db: D1Database, userId: string): Promise<PasswordState> {
  const row = await db
    .prepare(
      `SELECT set_at, last_used_at, locked_until, must_change FROM password_credentials
       WHERE user_id = ?`,
    )
    .bind(userId)
    .first<{
      set_at: number;
      last_used_at: number | null;
      locked_until: number | null;
      must_change: number;
    }>();
  return row
    ? {
        set: true,
        setAt: row.set_at,
        lastUsedAt: row.last_used_at,
        lockedUntil: row.locked_until,
        mustChange: row.must_change === 1,
      }
    : { set: false, setAt: null, lastUsedAt: null, lockedUntil: null, mustChange: false };
}

/** Statement that sets (or replaces) an account's password from a hash. */
export function setPasswordStatement(
  db: D1Database,
  now: number,
  userId: string,
  hash: string,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO password_credentials (user_id, hash, set_at) VALUES (?1, ?2, ?3)
       ON CONFLICT (user_id) DO UPDATE SET hash = ?2, set_at = ?3, failed_count = 0,
         locked_until = NULL, must_change = 0`,
    )
    .bind(userId, hash, now);
}

export async function removePassword(db: D1Database, userId: string): Promise<boolean> {
  const result = await db
    .prepare('DELETE FROM password_credentials WHERE user_id = ?')
    .bind(userId)
    .run();
  return result.meta.changes > 0;
}

export async function unlockPassword(db: D1Database, userId: string): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE password_credentials SET failed_count = 0, locked_until = NULL
       WHERE user_id = ? AND (locked_until IS NOT NULL OR failed_count > 0)`,
    )
    .bind(userId)
    .run();
  return result.meta.changes > 0;
}

export async function requirePasswordChange(db: D1Database, userId: string): Promise<boolean> {
  const result = await db
    .prepare('UPDATE password_credentials SET must_change = 1 WHERE user_id = ?')
    .bind(userId)
    .run();
  return result.meta.changes > 0;
}

/**
 * The account that signs in with this address and password, if any: an account with a verified
 * address at it (any sign-in method), a temporary account (DESIGN §4.47), or an organization-
 * created managed login account (`{username}@2earl.com`).
 */
export async function accountForPassword(db: D1Database, email: string): Promise<string | null> {
  const row = await db
    .prepare(
      `SELECT user_id FROM identities WHERE email = ?1 COLLATE NOCASE AND email_verified = 1
       UNION ALL SELECT user_id FROM temporary_users WHERE email = lower(?1)
       UNION ALL SELECT u.id AS user_id FROM users u
         JOIN password_credentials p ON p.user_id = u.id
         WHERE u.primary_email = lower(?1) AND u.managed_by IS NOT NULL
       LIMIT 1`,
    )
    .bind(email)
    .first<{ user_id: string }>();
  return row?.user_id ?? null;
}

export type PasswordCheck =
  | { ok: true; userId: string; mustChange: boolean }
  | { ok: false; reason: 'wrong' | 'locked'; userId: string | null };

/**
 * Checks an address and password. Unknown addresses and accounts without a password cost the
 * same work and get the same answer. `password.max_failures` wrong passwords in a row lock the
 * password for `password.lock_minutes`.
 */
export async function checkPassword(
  env: Env,
  now: number,
  email: string,
  password: string,
): Promise<PasswordCheck> {
  const db = env.DB;
  const userId = await accountForPassword(db, email);
  const row = userId
    ? await db
        .prepare(
          `SELECT hash, failed_count, locked_until, must_change FROM password_credentials
           WHERE user_id = ?`,
        )
        .bind(userId)
        .first<{
          hash: string;
          failed_count: number;
          locked_until: number | null;
          must_change: number;
        }>()
    : null;
  if (!row || !userId) {
    await dummyVerify(env, password);
    return { ok: false, reason: 'wrong', userId };
  }
  if (row.locked_until !== null && row.locked_until > now) {
    await dummyVerify(env, password);
    return { ok: false, reason: 'locked', userId };
  }
  if (!(await verifyPassword(env, row.hash, password.slice(0, MAX_LENGTH * 4)))) {
    const failures = row.failed_count + 1;
    const lock =
      failures >= setting('password.max_failures') ? now + setting('password.lock_minutes') : null;
    await db
      .prepare(
        'UPDATE password_credentials SET failed_count = ?, locked_until = ? WHERE user_id = ?',
      )
      .bind(lock ? 0 : failures, lock, userId)
      .run();
    return { ok: false, reason: lock ? 'locked' : 'wrong', userId };
  }
  const rehash = needsRehash(env, row.hash) ? await hashPassword(env, password) : null;
  await db
    .prepare(
      `UPDATE password_credentials SET failed_count = 0, locked_until = NULL, last_used_at = ?,
         hash = COALESCE(?, hash)
       WHERE user_id = ?`,
    )
    .bind(now, rehash, userId)
    .run();
  return { ok: true, userId, mustChange: row.must_change === 1 };
}
