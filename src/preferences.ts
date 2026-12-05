import { isLocale, type Locale } from './i18n';

/**
 * The account's language, shared by every 2earl app (DESIGN §4.31). login keeps it on the account;
 * apps read it at sign-in (the `locale` claim, `profile` scope) and on each page through the
 * `accountLocale` RPC, and save a change through `setAccountLocale`, so a language chosen in one
 * app is the language of all of them.
 */

/** The account's saved language, or null when it has none (or the account isn't active). */
export async function accountLocale(db: D1Database, userId: string): Promise<Locale | null> {
  const row = await db
    .prepare("SELECT locale FROM users WHERE id = ? AND status = 'active'")
    .bind(userId)
    .first<{ locale: string | null }>();
  return row && isLocale(row.locale) ? row.locale : null;
}

/** Saves the account's language. False for an unknown language or an unknown account. */
export async function saveAccountLocale(
  db: D1Database,
  now: number,
  userId: string,
  locale: string,
): Promise<boolean> {
  if (!isLocale(locale)) return false;
  // `updated_at` is the OpenID Connect claim: the profile (now with `locale`) changed.
  const result = await db
    .prepare(
      'UPDATE users SET locale = ?1, updated_at = ?2 WHERE id = ?3 AND (locale IS NULL OR locale <> ?1)',
    )
    .bind(locale, now, userId)
    .run();
  if (result.meta.changes > 0) return true;
  const exists = await db.prepare('SELECT 1 FROM users WHERE id = ?').bind(userId).first();
  return exists !== null;
}
