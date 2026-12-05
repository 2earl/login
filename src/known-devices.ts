import { setting } from './config';
import { hmacHex, randomToken } from './crypto';

/**
 * Known devices (DESIGN §4.50). Each browser gets a random device cookie the first time it signs
 * in; login keeps only an HMAC of it per account, with a coarse name and when it was seen.
 *
 * - A sign-in from a browser the account hasn't used before is emailed to the person, with the
 *   way to sign out everywhere (`signin.new_device_email`), unless it is the account's first.
 * - After a second factor, a person may have the browser remembered for
 *   `mfa.remember_days` (0, the default, offers nothing): signing in there again then skips the
 *   challenge. Never for staff areas or changes that need a fresh second factor, never when the
 *   account's organization requires one, and forgotten when the password or a factor changes.
 */

export const DEVICE_COOKIE = '__Host-device';
/** About 400 days, the longest browsers keep a cookie. */
export const DEVICE_COOKIE_SECONDS = 400 * 86_400;

/** A new device cookie value. */
export const newDeviceToken = () => randomToken(32);

export async function deviceHash(pepper: string, token: string): Promise<string> {
  return (await hmacHex(pepper, `device:${token}`)).slice(0, 48);
}

export interface SeenResult {
  /** The account never signed in from this browser before. */
  isNew: boolean;
  /** The account had signed in from somewhere before (so a new browser is worth telling). */
  hadOthers: boolean;
}

/** Records a sign-in from this browser. */
export async function seeDevice(
  db: D1Database,
  now: number,
  userId: string,
  hash: string,
  label: string | null,
  ipPrefix: string | null,
): Promise<SeenResult> {
  const before = await db
    .prepare(
      `SELECT EXISTS (SELECT 1 FROM known_devices WHERE user_id = ?1 AND device_hash = ?2) AS known,
              EXISTS (SELECT 1 FROM known_devices WHERE user_id = ?1) AS any_device,
              EXISTS (SELECT 1 FROM audit_events WHERE actor_user_id = ?1
                        AND event = 'login.succeeded') AS signed_in_before`,
    )
    .bind(userId, hash)
    .first<{ known: number; any_device: number; signed_in_before: number }>();
  await db
    .prepare(
      `INSERT INTO known_devices (user_id, device_hash, label, ip_prefix, first_seen_at, last_seen_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?5)
       ON CONFLICT (user_id, device_hash) DO UPDATE SET last_seen_at = ?5, label = ?3,
         ip_prefix = ?4`,
    )
    .bind(userId, hash, label, ipPrefix, now)
    .run();
  return {
    isNew: before?.known !== 1,
    hadOthers: before?.any_device === 1 || before?.signed_in_before === 1,
  };
}

/** Remembers this browser for the second factor, for `mfa.remember_days`. False when it's off. */
export async function trustDevice(
  db: D1Database,
  now: number,
  userId: string,
  hash: string,
): Promise<boolean> {
  const seconds = setting('mfa.remember_days');
  if (seconds <= 0) return false;
  const result = await db
    .prepare('UPDATE known_devices SET mfa_trusted_until = ? WHERE user_id = ? AND device_hash = ?')
    .bind(now + seconds, userId, hash)
    .run();
  return result.meta.changes > 0;
}

/** No browser of the account skips the second factor any more. */
export function untrustAllStatement(db: D1Database, userId: string): D1PreparedStatement {
  return db
    .prepare('UPDATE known_devices SET mfa_trusted_until = NULL WHERE user_id = ?')
    .bind(userId);
}

export interface KnownDevice {
  hash: string;
  label: string | null;
  firstSeenAt: number;
  lastSeenAt: number;
  trustedUntil: number | null;
}

export async function listDevices(db: D1Database, userId: string): Promise<KnownDevice[]> {
  const { results } = await db
    .prepare(
      `SELECT device_hash, label, first_seen_at, last_seen_at, mfa_trusted_until
       FROM known_devices WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT 50`,
    )
    .bind(userId)
    .all<{
      device_hash: string;
      label: string | null;
      first_seen_at: number;
      last_seen_at: number;
      mfa_trusted_until: number | null;
    }>();
  return results.map((r) => ({
    hash: r.device_hash,
    label: r.label,
    firstSeenAt: r.first_seen_at,
    lastSeenAt: r.last_seen_at,
    trustedUntil: r.mfa_trusted_until,
  }));
}

/** Forgets one browser (its next sign-in is new again), or all of them. */
export async function forgetDevices(
  db: D1Database,
  userId: string,
  hash: string | null,
): Promise<number> {
  const result = hash
    ? await db
        .prepare('DELETE FROM known_devices WHERE user_id = ? AND device_hash = ?')
        .bind(userId, hash)
        .run()
    : await db.prepare('DELETE FROM known_devices WHERE user_id = ?').bind(userId).run();
  return result.meta.changes;
}

/** Browsers not seen for a year are forgotten (daily). */
export async function pruneDevices(db: D1Database, now: number): Promise<void> {
  await db
    .prepare('DELETE FROM known_devices WHERE last_seen_at < ?')
    .bind(now - 400 * 86_400)
    .run();
}
