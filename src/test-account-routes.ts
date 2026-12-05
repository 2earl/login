import type { Hono } from 'hono';
import type { Deps } from './app';
import { audit } from './audit';
import { clientIp, isSameOrigin, underRateLimit, type AppContext, type AppEnv } from './http';
import { MESSAGES, messagePage, testSignInPage } from './pages';
import { safeReturnTo } from './return-to';
import { signInRefusal, startSession } from './sign-in';
import { checkTestPassword } from './test-accounts';
import { isUserActive } from './users';

/**
 * Sign-in for app reviewers' test accounts (DESIGN §4.42): `/login/test`, a username and a
 * password. Rate-limited per network address like every sign-in, and locked per account after
 * ten wrong passwords in a row.
 */
export function registerTestAccountRoutes(app: Hono<AppEnv>, deps: Deps): void {
  const returnOf = (raw: unknown) => (typeof raw === 'string' && raw ? safeReturnTo(raw) : null);

  app.get('/login/test', (c) => {
    const returnTo = returnOf(c.req.query('return_to'));
    const reauth = c.req.query('reauth') === '1';
    if (c.get('session') && !reauth) return c.redirect(safeReturnTo(returnTo), 303);
    return c.html(testSignInPage({ returnTo, reauth }));
  });

  app.post('/login/test', async (c: AppContext) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'password'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    const now = deps.now();
    const ip = clientIp(c);
    const form = await c.req.raw.formData();
    const returnTo = returnOf(form.get('return_to'));
    const reauth = form.get('reauth') === '1';
    const session = c.get('session');
    if (session && !reauth) return c.redirect(safeReturnTo(returnTo), 303);
    const username =
      typeof form.get('username') === 'string' ? (form.get('username') as string) : '';
    const password =
      typeof form.get('password') === 'string' ? (form.get('password') as string) : '';
    const again = (error: string, status: 400 | 403 | 429) =>
      c.html(testSignInPage({ returnTo, reauth, username: username.slice(0, 80), error }), status);

    const result = await checkTestPassword(c.env.DB, c.env.SESSION_PEPPER, now, username, password);
    if (!result.ok) {
      await audit(c.env.DB, now, 'login.failed', {
        actorUserId: result.userId,
        ipPrefix: ip,
        detail: { method: 'password', reason: result.reason },
      });
      return result.reason === 'locked'
        ? again(
            'This test account is locked for 15 minutes after too many wrong passwords. Try again later.',
            429,
          )
        : again('That username and password don’t match a test account.', 400);
    }
    // Confirming it's you is for the account already signed in, not a switch to another.
    if (session && result.userId !== session.user.id) {
      return again('Sign in with the test account you’re already using.', 403);
    }
    if (!(await isUserActive(c.env.DB, result.userId))) {
      await audit(c.env.DB, now, 'login.denied', {
        actorUserId: result.userId,
        ipPrefix: ip,
        detail: { reason: 'user_suspended', method: 'password' },
      });
      return again('This test account is suspended.', 403);
    }
    const refusal = await signInRefusal(c, result.userId, 'password');
    if (refusal) return c.html(messagePage(refusal), 403);
    return startSession(c, now, result.userId, returnTo, { method: 'password' });
  });
}
