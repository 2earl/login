/**
 * Mail delivery health (DESIGN §4.55). Every send is counted per day (UTC), as taken or refused
 * by the provider, with the last refusal's code. Staff see the last week on /admin and in the
 * platform API; a day with failures shows as an alert. Kept 90 days.
 */

const DAY = 24 * 60 * 60;
const KEEP_DAYS = 90;

export async function recordMail(
  db: D1Database,
  now: number,
  ok: boolean,
  error: string | null = null,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO mail_stats (day, sent, failed, last_error, last_failed_at)
       VALUES (?1, ?2, ?3, ?4, ?5)
       ON CONFLICT (day) DO UPDATE SET
         sent = sent + excluded.sent,
         failed = failed + excluded.failed,
         last_error = COALESCE(excluded.last_error, mail_stats.last_error),
         last_failed_at = COALESCE(excluded.last_failed_at, mail_stats.last_failed_at)`,
    )
    .bind(
      Math.floor(now / DAY),
      ok ? 1 : 0,
      ok ? 0 : 1,
      ok ? null : (error ?? 'unknown').slice(0, 80),
      ok ? null : now,
    )
    .run();
}

export interface MailHealth {
  /** The last 7 days, today included. */
  sent: number;
  failed: number;
  /** Failures today and yesterday: what makes it an alert. */
  recentFailures: number;
  lastError: string | null;
  lastFailedAt: number | null;
  days: { day: string; sent: number; failed: number }[];
}

export async function mailHealth(db: D1Database, now: number): Promise<MailHealth> {
  const today = Math.floor(now / DAY);
  const { results } = await db
    .prepare(
      `SELECT day, sent, failed, last_error, last_failed_at FROM mail_stats
       WHERE day > ? ORDER BY day DESC`,
    )
    .bind(today - 7)
    .all<{
      day: number;
      sent: number;
      failed: number;
      last_error: string | null;
      last_failed_at: number | null;
    }>();
  const last = results.find((r) => r.last_failed_at !== null);
  return {
    sent: results.reduce((n, r) => n + r.sent, 0),
    failed: results.reduce((n, r) => n + r.failed, 0),
    recentFailures: results.filter((r) => r.day >= today - 1).reduce((n, r) => n + r.failed, 0),
    lastError: last?.last_error ?? null,
    lastFailedAt: last?.last_failed_at ?? null,
    days: results.map((r) => ({
      day: new Date(r.day * DAY * 1000).toISOString().slice(0, 10),
      sent: r.sent,
      failed: r.failed,
    })),
  };
}

export async function pruneMailStats(db: D1Database, now: number): Promise<void> {
  await db
    .prepare('DELETE FROM mail_stats WHERE day < ?')
    .bind(Math.floor(now / DAY) - KEEP_DAYS)
    .run();
}
