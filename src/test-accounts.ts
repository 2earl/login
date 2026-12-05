import { base64url, hmacHex, timingSafeEqual } from './crypto';

/**
 * Test accounts for app-directory reviewers (DESIGN §4.42). OpenAI's review needs a demo account
 * that signs in "with no further configuration": no second factor, no email code, no magic link.
 * A Google account would have to be shared and is challenged from unknown devices, so 2earl keeps
 * its own: staff create one on /admin/invitations, give its username and password to the
 * reviewer, and delete it after the review.
 *
 * What keeps them narrow:
 * - they sign in only at /login/test, with the username and password staff made;
 * - they have no other way in (no Google, no email code, no passkey) and can't add one;
 * - they can't have a second factor, a staff role or an organization;
 * - ten wrong passwords in a row lock the account for 15 minutes, on top of the per-address limit.
 *
 * Passwords are generated here (never chosen by a person) and stored as PBKDF2-SHA-256, 100,000
 * iterations (the Workers runtime's limit), a random salt per account, and the input keyed with
 * SESSION_PEPPER, so a dump of the database alone can't be checked offline.
 */

export const PASSWORD_ITERATIONS = 100_000;
export const MAX_FAILURES = 10;
export const LOCK_SECONDS = 15 * 60;

const encoder = new TextEncoder();

/** A password a person can type: 24 characters, about 140 bits. No look-alike characters. */
export function generatePassword(): string {
  const alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  // 256 % 54 leaves a small bias; rejection sampling removes it.
  const out: string[] = [];
  let i = 0;
  while (out.length < 24) {
    if (i >= bytes.length) {
      crypto.getRandomValues(bytes);
      i = 0;
    }
    const b = bytes[i++] ?? 0;
    if (b < 256 - (256 % alphabet.length)) out.push(alphabet[b % alphabet.length] ?? 'a');
  }
  return `${out.slice(0, 8).join('')}-${out.slice(8, 16).join('')}-${out.slice(16).join('')}`;
}

/** `openai-review` from "OpenAI review": what the reviewer types as the username. */
export function usernameFor(label: string): string {
  return label
    .normalize('NFKD')
    .replace(/[^\x20-\x7e]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
}

async function derive(
  pepper: string,
  password: string,
  salt: string,
  iterations: number,
): Promise<string> {
  const keyed = await hmacHex(pepper, `test-account-password:${password}`);
  const material = await crypto.subtle.importKey('raw', encoder.encode(keyed), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode(salt), iterations },
    material,
    256,
  );
  return base64url(new Uint8Array(bits));
}

function newSalt(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return base64url(bytes);
}

export interface TestAccount {
  userId: string;
  username: string;
  label: string;
  createdAt: number;
  passwordSetAt: number;
  lastLoginAt: number | null;
  lockedUntil: number | null;
}

export async function listTestAccounts(db: D1Database): Promise<TestAccount[]> {
  const { results } = await db
    .prepare(
      `SELECT user_id, username, label, created_at, password_set_at, last_login_at, locked_until
       FROM test_accounts ORDER BY created_at`,
    )
    .all<{
      user_id: string;
      username: string;
      label: string;
      created_at: number;
      password_set_at: number;
      last_login_at: number | null;
      locked_until: number | null;
    }>();
  return results.map((r) => ({
    userId: r.user_id,
    username: r.username,
    label: r.label,
    createdAt: r.created_at,
    passwordSetAt: r.password_set_at,
    lastLoginAt: r.last_login_at,
    lockedUntil: r.locked_until,
  }));
}

/** Whether any test account exists: only then does the sign-in page link to /login/test. */
export async function anyTestAccount(db: D1Database): Promise<boolean> {
  return (await db.prepare('SELECT 1 AS x FROM test_accounts LIMIT 1').first()) !== null;
}

export async function isTestAccount(db: D1Database, userId: string): Promise<boolean> {
  return (
    (await db
      .prepare('SELECT 1 AS x FROM test_accounts WHERE user_id = ?')
      .bind(userId)
      .first()) !== null
  );
}

export type CreateResult =
  | { ok: true; userId: string; username: string; password: string }
  | { ok: false; reason: 'invalid_label' | 'username_taken' };

/** A new account and its first password, shown to staff once. */
export async function createTestAccount(
  db: D1Database,
  pepper: string,
  now: number,
  label: string,
  createdBy: string,
): Promise<CreateResult> {
  const name = label.trim().slice(0, 80);
  const username = usernameFor(name);
  if (!name || username.length < 3) return { ok: false, reason: 'invalid_label' };
  const taken = await db
    .prepare('SELECT 1 AS x FROM test_accounts WHERE username = ?')
    .bind(username)
    .first();
  if (taken) return { ok: false, reason: 'username_taken' };
  const userId = crypto.randomUUID();
  const password = generatePassword();
  const salt = newSalt();
  const hash = await derive(pepper, password, salt, PASSWORD_ITERATIONS);
  await db.batch([
    db
      .prepare(
        `INSERT INTO users (id, status, display_name, primary_email, created_at, updated_at)
         VALUES (?, 'active', ?, NULL, ?, ?)`,
      )
      .bind(userId, name, now, now),
    db
      .prepare(
        `INSERT INTO test_accounts (user_id, username, label, password_hash, salt, iterations,
           created_by, created_at, password_set_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(userId, username, name, hash, salt, PASSWORD_ITERATIONS, createdBy, now, now),
  ]);
  return { ok: true, userId, username, password };
}

/** A new password for the account; the old one stops working and the lock is lifted. */
export async function resetTestPassword(
  db: D1Database,
  pepper: string,
  now: number,
  userId: string,
): Promise<string | null> {
  const password = generatePassword();
  const salt = newSalt();
  const hash = await derive(pepper, password, salt, PASSWORD_ITERATIONS);
  const result = await db
    .prepare(
      `UPDATE test_accounts SET password_hash = ?, salt = ?, iterations = ?, password_set_at = ?,
         failed_count = 0, locked_until = NULL
       WHERE user_id = ?`,
    )
    .bind(hash, salt, PASSWORD_ITERATIONS, now, userId)
    .run();
  if (result.meta.changes === 0) return null;
  // Whoever had the old password is signed out.
  await db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId).run();
  return password;
}

export type PasswordCheck =
  | { ok: true; userId: string }
  | { ok: false; reason: 'wrong' | 'locked'; userId: string | null; lockedUntil?: number };

/**
 * Checks a username and password. Unknown usernames cost the same work as known ones, so the
 * answer time doesn't tell which usernames exist.
 */
export async function checkTestPassword(
  db: D1Database,
  pepper: string,
  now: number,
  username: string,
  password: string,
): Promise<PasswordCheck> {
  const row = await db
    .prepare(
      `SELECT user_id, password_hash, salt, iterations, failed_count, locked_until
       FROM test_accounts WHERE username = ?`,
    )
    .bind(username.trim().toLowerCase().slice(0, 80))
    .first<{
      user_id: string;
      password_hash: string;
      salt: string;
      iterations: number;
      failed_count: number;
      locked_until: number | null;
    }>();
  const derived = await derive(
    pepper,
    password.slice(0, 200),
    row?.salt ?? 'no-such-account',
    row?.iterations ?? PASSWORD_ITERATIONS,
  );
  if (!row) return { ok: false, reason: 'wrong', userId: null };
  if (row.locked_until !== null && row.locked_until > now) {
    return { ok: false, reason: 'locked', userId: row.user_id, lockedUntil: row.locked_until };
  }
  if (!timingSafeEqual(derived, row.password_hash)) {
    const failures = row.failed_count + 1;
    const lock = failures >= MAX_FAILURES ? now + LOCK_SECONDS : null;
    await db
      .prepare('UPDATE test_accounts SET failed_count = ?, locked_until = ? WHERE user_id = ?')
      .bind(lock ? 0 : failures, lock, row.user_id)
      .run();
    return lock
      ? { ok: false, reason: 'locked', userId: row.user_id, lockedUntil: lock }
      : { ok: false, reason: 'wrong', userId: row.user_id };
  }
  await db
    .prepare(
      'UPDATE test_accounts SET failed_count = 0, locked_until = NULL, last_login_at = ? WHERE user_id = ?',
    )
    .bind(now, row.user_id)
    .run();
  return { ok: true, userId: row.user_id };
}
