import type { Hono } from 'hono';
import type { Deps } from './app';
import { audit } from './audit';
import { logoutEverywhere } from './backchannel-logout';
import { captchaFor, captchaPassed, verifyCaptcha, type CaptchaForm } from './captcha';
import { setting } from './config';
import { normaliseEmail } from './directory';
import { sendCode } from './email-routes';
import { clientIp, isSameOrigin, underRateLimit, type AppContext, type AppEnv } from './http';
import { instance } from './instance';
import { changeCheck } from './mfa-routes';
import { MESSAGES, messagePage, withReturn } from './pages';
import {
  accountPasswordPage,
  forgotPasswordPage,
  passwordSignInPage,
  signUpPage,
} from './password-pages';
import {
  checkPassword,
  checkPolicy,
  hashPassword,
  passwordState,
  removePassword,
  setPasswordStatement,
  verifyPassword,
  type PolicyFailure,
} from './passwords';
import { safeReturnTo } from './return-to';
import { ssoOrgForEmail } from './saml';
import { MFA_CSP, captchaHtml } from './security-headers';
import { signupMode } from './settings';
import { notifyLater, signInRefusal, startSession } from './sign-in';
import { isMethodOn } from './sign-in-methods';
import { untrustAllStatement } from './known-devices';
import { temporaryForEmail, touchTemporaryUser } from './temporary-users';
import { isUserActive, listIdentities } from './users';

/**
 * Email and password (DESIGN §4.46): `/login/password`, `/signup`, `/login/password/forgot`,
 * and the account's own password on `/account/security/password`.
 *
 * - Sign-up and reset never touch an account before the address is proven: the password waits,
 *   hashed, with an email code (src/email-routes.ts finishes both).
 * - Every answer is the same whether or not the address has an account or a password.
 * - Each form asks for a captcha when the owner switched it on (src/captcha.ts).
 */

export const POLICY_MESSAGE: Record<PolicyFailure, string> = {
  too_short: 'That password is too short.',
  too_long: 'That password is too long: at most 128 characters.',
  personal: 'Choose a password that isn’t your address or the name of this service.',
  breached:
    'That password appears in known data breaches, so attackers try it first. Choose another one.',
};

const CAPTCHA_MESSAGE = 'Confirm you’re a person, then try again.';

export function registerPasswordRoutes(app: Hono<AppEnv>, deps: Deps): void {
  const returnOf = (raw: unknown) => (typeof raw === 'string' && raw ? safeReturnTo(raw) : null);
  const text = (form: FormData, key: string, max: number) => {
    const value = form.get(key);
    return typeof value === 'string' ? value.slice(0, max) : '';
  };
  /** Pages with a captcha get its CSP; others get MFA_CSP for the password visibility toggle. */
  const html = (c: AppContext, body: string, captcha: string | null, status = 200) =>
    captcha
      ? captchaHtml(body, status)
      : new Response(body, {
          status,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Security-Policy': MFA_CSP,
          },
        });
  const captchaOk = async (c: AppContext, form: CaptchaForm, data: FormData) =>
    captchaPassed(await verifyCaptcha(c.env, deps.fetch, form, data, from(c)));
  /** The network and time, for the adaptive captcha (DESIGN §4.54). */
  const from = (c: AppContext) => ({ ip: clientIp(c), now: deps.now() });
  const minLength = () => setting('password.min_length');

  // ---- Sign in -------------------------------------------------------------------------------

  app.get('/login/password', async (c) => {
    if (!(await isMethodOn(c.env, 'password'))) {
      return c.html(messagePage(MESSAGES.methodOff), 403);
    }
    const returnTo = returnOf(c.req.query('return_to'));
    const reauth = c.req.query('reauth') === '1';
    const session = c.get('session');
    if (session && !reauth) return c.redirect(safeReturnTo(returnTo), 303);
    const captcha = await captchaFor(c.env, 'password_signin', from(c));
    return html(
      c,
      passwordSignInPage({
        returnTo,
        reauth,
        captcha,
        signup: (await signupMode(c.env)) === 'open',
        ...(reauth && session?.user.primaryEmail ? { email: session.user.primaryEmail } : {}),
      }),
      captcha,
    );
  });

  app.post('/login/password', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'password'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    if (!(await isMethodOn(c.env, 'password'))) {
      return c.html(messagePage(MESSAGES.methodOff), 403);
    }
    const now = deps.now();
    const ip = clientIp(c);
    const form = await c.req.raw.formData();
    const returnTo = returnOf(form.get('return_to'));
    const reauth = form.get('reauth') === '1';
    const session = c.get('session');
    if (session && !reauth) return c.redirect(safeReturnTo(returnTo), 303);
    const typed = text(form, 'email', 254);
    const password = text(form, 'password', 512);
    // Asked again after this attempt: a failure just logged may be the one that makes the network
    // busy enough to be asked (DESIGN §4.54).
    const again = async (error: string, status: 400 | 403 | 429) => {
      const captcha = await captchaFor(c.env, 'password_signin', from(c));
      return html(
        c,
        passwordSignInPage({
          returnTo,
          reauth,
          captcha,
          email: typed,
          error,
          signup: (await signupMode(c.env)) === 'open',
        }),
        captcha,
        status,
      );
    };
    const email = normaliseEmail(typed);
    // A temporary user may be exempt from the captcha (automated reviews, DESIGN §4.47).
    const temporary = email ? await temporaryForEmail(c.env.DB, email) : null;
    if (!temporary?.captchaExempt && !(await captchaOk(c, 'password_signin', form))) {
      return again(CAPTCHA_MESSAGE, 400);
    }
    if (!email) return again('Enter an email address like name@example.com.', 400);
    // An address of an organization with single sign-on signs in there (DESIGN §4.25).
    if (!reauth && (await ssoOrgForEmail(c.env.DB, email))) {
      return c.redirect(
        withReturn('/login/sso', returnTo, `email=${encodeURIComponent(email)}`),
        303,
      );
    }
    const result = await checkPassword(c.env, now, email, password);
    if (!result.ok) {
      await audit(c.env.DB, now, 'login.failed', {
        actorUserId: result.userId,
        ipPrefix: ip,
        detail: { method: 'password', reason: result.reason },
      });
      return result.reason === 'locked'
        ? again(
            'Too many wrong passwords: this password is locked for a while. Sign in another way, or reset it.',
            429,
          )
        : again('That email address and password don’t match.', 400);
    }
    if (session && result.userId !== session.user.id) {
      return again('Sign in with the account you’re already using.', 403);
    }
    if (!(await isUserActive(c.env.DB, result.userId))) {
      await audit(c.env.DB, now, 'login.denied', {
        actorUserId: result.userId,
        ipPrefix: ip,
        detail: { reason: 'user_suspended', method: 'password' },
      });
      return c.html(messagePage(MESSAGES.accountSuspended), 403);
    }
    const refusal = await signInRefusal(c, result.userId, 'password');
    if (refusal) {
      await audit(c.env.DB, now, 'login.denied', {
        actorUserId: result.userId,
        ipPrefix: ip,
        detail: { reason: 'policy', method: 'password' },
      });
      return c.html(messagePage(refusal), 403);
    }
    if (temporary) {
      const expired = await c.env.DB.prepare(
        'SELECT 1 AS x FROM temporary_users WHERE user_id = ? AND expires_at <= ?',
      )
        .bind(result.userId, now)
        .first();
      if (expired) return again('This temporary account has expired.', 403);
      await touchTemporaryUser(c.env.DB, now, result.userId);
    }
    // Staff asked for a new password: it is set first, then on to where the person was going.
    const next = result.mustChange
      ? `/account/security/password?must_change=1&return_to=${encodeURIComponent(safeReturnTo(returnTo))}`
      : returnTo;
    return startSession(c, now, result.userId, next, { method: 'password' });
  });

  // ---- Sign up -------------------------------------------------------------------------------

  const signUpView = async (
    c: AppContext,
    params: { returnTo: string | null; email?: string; name?: string; error?: string },
    status = 200,
  ) => {
    const captcha = await captchaFor(c.env, 'signup');
    const links = instance(c.env).links;
    return html(
      c,
      signUpPage({
        ...params,
        captcha,
        minLength: minLength(),
        terms: links.terms,
        privacy: links.privacy,
        invite: (await signupMode(c.env)) === 'invite',
      }),
      captcha,
      status,
    );
  };

  app.get('/signup', async (c) => {
    if (!(await isMethodOn(c.env, 'password'))) {
      return c.html(messagePage(MESSAGES.methodOff), 403);
    }
    if (c.get('session')) return c.redirect('/account', 303);
    return signUpView(c, { returnTo: returnOf(c.req.query('return_to')) });
  });

  app.post('/signup', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'email'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    if (!(await isMethodOn(c.env, 'password'))) {
      return c.html(messagePage(MESSAGES.methodOff), 403);
    }
    if (c.get('session')) return c.redirect('/account', 303);
    const form = await c.req.raw.formData();
    const returnTo = returnOf(form.get('return_to'));
    const typed = text(form, 'email', 254);
    const name = text(form, 'name', 80).trim();
    const password = text(form, 'password', 512);
    const again = (error: string, status = 400) =>
      signUpView(c, { returnTo, email: typed, name, error }, status);
    if (!(await captchaOk(c, 'signup', form))) return again(CAPTCHA_MESSAGE);
    const email = normaliseEmail(typed);
    if (!email) return again('Enter an email address like name@example.com.');
    // Addresses of an organization with single sign-on get their accounts from it.
    if (await ssoOrgForEmail(c.env.DB, email)) {
      return c.redirect(
        withReturn('/login/sso', returnTo, `email=${encodeURIComponent(email)}`),
        303,
      );
    }
    const policy = await checkPolicy(
      password,
      { email, brand: instance(c.env).brandName },
      deps.fetch,
    );
    if (policy) return again(POLICY_MESSAGE[policy]);
    // Whether the address has an account, or may sign up, is decided once the code is confirmed
    // (src/email-routes.ts): the answer here is the same for every address.
    return sendCode(c, deps.now(), {
      email,
      purpose: 'sign_up',
      returnTo,
      pendingHash: await hashPassword(c.env, password),
      pendingName: name || null,
    });
  });

  // ---- Forgotten password --------------------------------------------------------------------

  const forgotView = async (
    c: AppContext,
    params: { returnTo: string | null; email?: string; error?: string },
    status = 200,
  ) => {
    const captcha = await captchaFor(c.env, 'forgot');
    return html(
      c,
      forgotPasswordPage({ ...params, captcha, minLength: minLength() }),
      captcha,
      status,
    );
  };

  app.get('/login/password/forgot', async (c) => {
    if (!(await isMethodOn(c.env, 'password'))) {
      return c.html(messagePage(MESSAGES.methodOff), 403);
    }
    return forgotView(c, { returnTo: returnOf(c.req.query('return_to')) });
  });

  app.post('/login/password/forgot', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'email'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    if (!(await isMethodOn(c.env, 'password'))) {
      return c.html(messagePage(MESSAGES.methodOff), 403);
    }
    const form = await c.req.raw.formData();
    const returnTo = returnOf(form.get('return_to'));
    const typed = text(form, 'email', 254);
    const password = text(form, 'password', 512);
    const again = (error: string) => forgotView(c, { returnTo, email: typed, error }, 400);
    if (!(await captchaOk(c, 'forgot', form))) return again(CAPTCHA_MESSAGE);
    const email = normaliseEmail(typed);
    if (!email) return again('Enter an email address like name@example.com.');
    const policy = await checkPolicy(
      password,
      { email, brand: instance(c.env).brandName },
      deps.fetch,
    );
    if (policy) return again(POLICY_MESSAGE[policy]);
    // The same for every address; the code only does something for an account that has it.
    return sendCode(c, deps.now(), {
      email,
      purpose: 'reset_password',
      returnTo,
      pendingHash: await hashPassword(c.env, password),
    });
  });

  // ---- The account's password ----------------------------------------------------------------

  const accountView = async (
    c: AppContext,
    userId: string,
    extra: { error?: string; mustChange?: boolean; returnTo?: string | null } = {},
    status = 200,
  ) => {
    const state = await passwordState(c.env.DB, userId);
    // Never the last way in: without another method or a passkey, the password stays.
    const others = (await listIdentities(c.env, userId)).length;
    const session = c.get('session');
    return html(
      c,
      accountPasswordPage({
        has: state.set,
        canRemove: others > 0 || session?.hasPasskey === true,
        minLength: minLength(),
        mustChange: extra.mustChange ?? state.mustChange,
        temporary: session?.temporary === true,
        returnTo: extra.returnTo ?? null,
        ...(extra.error ? { error: extra.error } : {}),
      }),
      null,
      status,
    );
  };

  app.get('/account/security/password', async (c) => {
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=/account/security/password', 303);
    if (!(await isMethodOn(c.env, 'password'))) {
      return c.html(messagePage(MESSAGES.methodOff), 403);
    }
    const mustChange = (await passwordState(c.env.DB, session.user.id)).mustChange;
    // A change needs a recent proof it's you, like any sign-in method; not when staff asked for it
    // at this very sign-in.
    if (!mustChange) {
      const redirect = changeCheck(session, deps.now(), '/account/security/password');
      if (redirect) return c.redirect(redirect, 303);
    }
    return accountView(c, session.user.id, {
      mustChange,
      returnTo: returnOf(c.req.query('return_to')),
    });
  });

  app.post('/account/security/password', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'password'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=/account/security/password', 303);
    if (!(await isMethodOn(c.env, 'password'))) {
      return c.html(messagePage(MESSAGES.methodOff), 403);
    }
    const now = deps.now();
    const userId = session.user.id;
    const state = await passwordState(c.env.DB, userId);
    if (!state.mustChange) {
      const redirect = changeCheck(session, now, '/account/security/password');
      if (redirect) return c.redirect(redirect, 303);
    }
    const form = await c.req.raw.formData();
    const action = form.get('action');

    if (action === 'remove') {
      const others = (await listIdentities(c.env, userId)).length;
      if (!state.set) return c.redirect('/account/security', 303);
      if (session.temporary || (others === 0 && !session.hasPasskey)) {
        return accountView(
          c,
          userId,
          { error: 'The password is your only way in: it stays.' },
          409,
        );
      }
      await removePassword(c.env.DB, userId);
      await audit(c.env.DB, now, 'password.removed', {
        actorUserId: userId,
        ipPrefix: clientIp(c),
      });
      notifyLater(c, userId, { kind: 'method_removed', method: 'your email and password' });
      return c.redirect('/account/security?done=password_removed', 303);
    }

    const password = text(form, 'password', 512);
    if (state.set && !state.mustChange) {
      const row = await c.env.DB.prepare('SELECT hash FROM password_credentials WHERE user_id = ?')
        .bind(userId)
        .first<{ hash: string }>();
      if (!row || !(await verifyPassword(c.env, row.hash, text(form, 'current', 512)))) {
        await audit(c.env.DB, now, 'login.failed', {
          actorUserId: userId,
          ipPrefix: clientIp(c),
          detail: { method: 'password', reason: 'wrong_current' },
        });
        return accountView(c, userId, { error: 'Your current password isn’t right.' }, 400);
      }
    }
    const policy = await checkPolicy(
      password,
      { email: session.user.primaryEmail, brand: instance(c.env).brandName },
      deps.fetch,
    );
    if (policy) return accountView(c, userId, { error: POLICY_MESSAGE[policy] }, 400);
    const hash = await hashPassword(c.env, password);
    await c.env.DB.batch([
      setPasswordStatement(c.env.DB, now, userId, hash),
      // Every other session ends: whoever knew the old password is out.
      c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?').bind(
        userId,
        session.idHash,
      ),
      // And no browser skips the second factor (DESIGN §4.50).
      untrustAllStatement(c.env.DB, userId),
    ]);
    await audit(c.env.DB, now, state.set ? 'password.changed' : 'password.set', {
      actorUserId: userId,
      ipPrefix: clientIp(c),
    });
    if (state.set) await logoutEverywhere(c.env, deps.fetch, now, userId);
    notifyLater(
      c,
      userId,
      state.set
        ? { kind: 'password_changed' }
        : { kind: 'method_added', method: 'your email and a password' },
    );
    const back = returnOf(form.get('return_to'));
    return c.redirect(
      state.mustChange && back
        ? back
        : `/account/security?done=${state.set ? 'password_changed' : 'password_set'}`,
      303,
    );
  });
}
