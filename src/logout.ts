import { audit } from './audit';
import { setting } from './config';
import { dispatchBackchannelLogout, logoutEverywhere, sessionSid } from './backchannel-logout';
import { SESSION_COOKIE, clearCookie, clientIp, workerCtx, type AppContext } from './http';
import { deleteSession, type Session } from './sessions';

/**
 * Signing out (DESIGN §4.11, "One sign-out screen"). Every app and login itself send people to the
 * same screen, which offers:
 *
 * | Choice | Ends |
 * |---|---|
 * | `app` | Nothing here: the app already ended its own session. Shown only when an app asked. |
 * | `browser` | This browser's 2earl session, and every app's session from it (back-channel, `sid`). |
 * | `everywhere` | Every 2earl session of the account, on every browser and device, and every app's sessions (back-channel, no `sid`). |
 *
 * "Everywhere" ends sessions, not app access: apps people connected themselves (assistants, the
 * CLI) keep their tokens and are managed under Connected apps.
 */
export type LogoutScope = 'app' | 'browser' | 'everywhere';

export function logoutScope(value: unknown, fallback: LogoutScope): LogoutScope {
  // `sign_out` and `stay` are the earlier screen's values, for a form cached before this one.
  if (value === 'sign_out') return 'browser';
  if (value === 'stay') return 'app';
  return value === 'app' || value === 'browser' || value === 'everywhere' ? value : fallback;
}

/** Ends the session(s) the scope names, tells the apps, and clears this browser's cookie. */
export async function signOut(
  c: AppContext,
  deps: { now: () => number; fetch: typeof fetch },
  session: Session,
  scope: Exclude<LogoutScope, 'app'>,
  via: 'login' | 'oidc',
): Promise<number> {
  const now = deps.now();
  const userId = session.user.id;
  let ended = 1;
  if (scope === 'everywhere') {
    const result = await c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?')
      .bind(userId)
      .run();
    ended = Math.max(1, result.meta.changes);
  } else {
    await deleteSession(c.env.DB, session.idHash);
  }
  await audit(c.env.DB, now, 'logout', {
    actorUserId: userId,
    ipPrefix: clientIp(c),
    detail: { ...(via === 'oidc' ? { via } : {}), scope, sessions: ended },
  });
  workerCtx(c).waitUntil(
    scope === 'everywhere'
      ? logoutEverywhere(c.env, deps.fetch, now, userId)
      : dispatchBackchannelLogout(c.env, deps.fetch, {
          now,
          userId,
          sid: sessionSid(session.idHash),
        }).catch(() => 0),
  );
  clearCookie(c, SESSION_COOKIE);
  return ended;
}

/** The account's other active sessions, for the screen ("and 2 other devices"). */
export async function otherSessionCount(
  db: D1Database,
  now: number,
  session: Session,
): Promise<number> {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS n FROM sessions
       WHERE user_id = ? AND id_hash <> ? AND expires_at > ? AND last_seen_at > ?`,
    )
    .bind(session.user.id, session.idHash, now, now - setting('sessions.idle_hours'))
    .first<{ n: number }>();
  return row?.n ?? 0;
}
