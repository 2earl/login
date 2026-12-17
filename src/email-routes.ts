import type { Hono } from 'hono';
import type { Deps } from './app';
import { audit } from './audit';
import { normaliseEmail } from './directory';
import {
  EMAIL_CODE_COOKIE,
  checkEmailCode,
  checkEmailLink,
  createEmailCode,
  discardEmailCode,
  pendingEmailCode,
  sendLimit,
  type CodeCheck,
  type EmailCodeRow,
} from './email-codes';
import {
  clearCookie,
  clientIp,
  isSameOrigin,
  readCookie,
  setCookie,
  underRateLimit,
  type AppContext,
  type AppEnv,
} from './http';
import { codeMail, sendMail, type CodePurpose } from './mail';
import { mfaHtml } from './mfa-routes';
import {
  MESSAGES,
  emailCodePage,
  emailLinkPage,
  messagePage,
  signInPage,
  welcomePage,
  type Message,
} from './pages';
import { safeReturnTo } from './return-to';
import { signupMode } from './settings';
import { finishDeletion, notifyLater, signInRefusal, startSession } from './sign-in';
import { adoptNewAccount } from './managed';
import { ssoOrgForEmail } from './saml';
import { enabledMethods, isMethodOn } from './sign-in-methods';
import {
  accountWithEmail,
  addEmailIdentity,
  createEmailUser,
  emailInvited,
  isUserActive,
  setDisplayName,
  touchEmailIdentity,
  userForEmail,
} from './users';
import { setting } from './config';
import { logoutEverywhere } from './backchannel-logout';
import { untrustAllStatement } from './known-devices';
import { captchaFor, captchaPassed, verifyCaptcha } from './captcha';
import { instance } from './instance';
import { accountForPassword, passwordState, setPasswordStatement } from './passwords';
import { captchaHtml } from './security-headers';

/**
 * Sign-in with a code sent by email (DESIGN §4.9), and everything else a code confirms: deleting
 * an account that signs in that way, and adding an address to an account.
 */

/** Creates a code, emails it, and sends the browser to the page where it's typed. */
export async function sendCode(
  c: AppContext,
  now: number,
  input: {
    email: string;
    purpose: CodePurpose;
    userId?: string | null;
    returnTo?: string | null;
    /** sign_up, reset_password: the new password's hash, applied once the code is confirmed. */
    pendingHash?: string | null;
    pendingName?: string | null;
  },
  page: { resent?: boolean } = {},
): Promise<Response> {
  const ip = clientIp(c);
  const limit = await sendLimit(c.env.DB, now, input.email, ip);
  if (limit) {
    await audit(c.env.DB, now, 'login.code_refused', {
      actorUserId: input.userId ?? null,
      ipPrefix: ip,
      detail: { limit },
    });
    return c.html(messagePage(MESSAGES.tooManyCodes, 'No code sent'), 429);
  }
  const code = await createEmailCode(c.env.DB, c.env.SESSION_PEPPER, now, {
    ...input,
    ipPrefix: ip,
  });
  const mail = codeMail(
    input.purpose,
    code.code,
    `${c.env.ISSUER}/login/email/link?token=${encodeURIComponent(code.linkToken)}`,
  );
  if (!(await sendMail(c.env, input.email, mail))) {
    await discardEmailCode(c.env.DB, c.env.SESSION_PEPPER, code.cookieValue);
    return c.html(messagePage(MESSAGES.emailNotSent, 'No code sent'), 502);
  }
  await audit(c.env.DB, now, 'login.code_sent', {
    actorUserId: input.userId ?? null,
    ipPrefix: ip,
    detail: { purpose: input.purpose },
  });
  setCookie(c, EMAIL_CODE_COOKIE, code.cookieValue, setting('signin.email_code_minutes'));
  return c.redirect(page.resent ? '/login/email/code?resent=1' : '/login/email/code', 303);
}

export function registerEmailRoutes(app: Hono<AppEnv>, deps: Deps): void {
  const cookieOf = (c: AppContext) => readCookie(c.req.header('Cookie'), EMAIL_CODE_COOKIE);

  app.post('/login/email', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'email'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    const form = await c.req.raw.formData();
    const rawReturn = form.get('return_to');
    const returnTo = typeof rawReturn === 'string' && rawReturn ? safeReturnTo(rawReturn) : null;
    const session = c.get('session');
    if (session && form.get('reauth') !== '1') return c.redirect(safeReturnTo(returnTo), 303);
    const typed = typeof form.get('email') === 'string' ? (form.get('email') as string) : '';
    // A captcha before a code is emailed (DESIGN §4.46); not to confirm it's you when signed in.
    if (!session) {
      const from = { ip: clientIp(c), now: deps.now() };
      const captcha = await verifyCaptcha(c.env, deps.fetch, 'email_code', form, from);
      if (!captchaPassed(captcha)) {
        const siteKey = await captchaFor(c.env, 'email_code', from);
        const html = signInPage({
          returnTo,
          mode: await signupMode(c.env),
          methods: await enabledMethods(c.env),
          error: 'Confirm you’re a person, then try again.',
          email: typed.slice(0, 254),
          captcha: siteKey,
        });
        return siteKey ? captchaHtml(html, 400) : mfaHtml(html, 400);
      }
    }
    const email = normaliseEmail(typed);
    if (!email) {
      return mfaHtml(
        signInPage({
          returnTo,
          mode: await signupMode(c.env),
          methods: await enabledMethods(c.env),
          error: 'Enter an email address like name@example.com.',
          email: typed.slice(0, 254),
        }),
        400,
      );
    }
    // An address at a verified domain of an organization with single sign-on goes straight to
    // its identity provider (DESIGN §4.25, §4.36): the form is posted on to /login/sso, which
    // starts it. `code=1` (offered on the single sign-on pages) asks for a code instead.
    if (form.get('code') !== '1' && (await ssoOrgForEmail(c.env.DB, email))) {
      return c.redirect('/login/sso', 307);
    }
    if (!(await isMethodOn(c.env, 'email'))) {
      return mfaHtml(
        signInPage({
          returnTo,
          mode: await signupMode(c.env),
          methods: await enabledMethods(c.env),
          error: 'Signing in with a code by email is turned off for now. Choose another way.',
          email: typed.slice(0, 254),
        }),
        403,
      );
    }
    // The same answer whether or not the address has an account: nothing is revealed here.
    return sendCode(c, deps.now(), { email, purpose: 'sign_in', returnTo });
  });

  app.get('/login/email/code', async (c) => {
    const pending = await pendingEmailCode(c.env.DB, c.env.SESSION_PEPPER, deps.now(), cookieOf(c));
    if (!pending) return c.html(messagePage(MESSAGES.codeExpired), 400);
    return c.html(
      emailCodePage({
        email: pending.email,
        purpose: pending.purpose,
        returnTo: pending.returnTo,
        resent: c.req.query('resent') === '1',
      }),
    );
  });

  app.post('/login/email/resend', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'email'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    const now = deps.now();
    const cookie = cookieOf(c);
    const pending = await pendingEmailCode(c.env.DB, c.env.SESSION_PEPPER, now, cookie);
    if (!pending) return c.html(messagePage(MESSAGES.codeExpired), 400);
    // The earlier code stops working: one live code per browser.
    if (cookie) await discardEmailCode(c.env.DB, c.env.SESSION_PEPPER, cookie);
    return sendCode(
      c,
      now,
      {
        email: pending.email,
        purpose: pending.purpose,
        userId: pending.userId,
        returnTo: pending.returnTo,
        pendingHash: pending.pendingHash,
        pendingName: pending.pendingName,
      },
      { resent: true },
    );
  });

  app.post('/login/email/code', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'email-code'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    const now = deps.now();
    const cookie = cookieOf(c);
    const pending = await pendingEmailCode(c.env.DB, c.env.SESSION_PEPPER, now, cookie);
    const form = await c.req.raw.formData();
    const typed = typeof form.get('code') === 'string' ? (form.get('code') as string) : '';
    const result = await checkEmailCode(c.env.DB, c.env.SESSION_PEPPER, now, cookie, typed);
    if (!result.ok && result.reason === 'wrong' && pending) {
      await audit(c.env.DB, now, 'login.code_failed', {
        actorUserId: pending.userId,
        ipPrefix: clientIp(c),
      });
      return c.html(
        emailCodePage({
          email: pending.email,
          purpose: pending.purpose,
          returnTo: pending.returnTo,
          error: `That code isn’t right. ${String(result.triesLeft)} ${result.triesLeft === 1 ? 'try' : 'tries'} left.`,
        }),
        400,
      );
    }
    return complete(c, now, result);
  });

  // The link from the email. Mail scanners open links, so opening it only shows a button.
  app.get('/login/email/link', async (c) => {
    const token = c.req.query('token') ?? '';
    const pending = await pendingEmailCode(c.env.DB, c.env.SESSION_PEPPER, deps.now(), cookieOf(c));
    if (!pending) return c.html(messagePage(MESSAGES.linkOtherBrowser, 'Not signed in'), 400);
    return c.html(emailLinkPage(token, pending.purpose, pending.email));
  });

  app.post('/login/email/link', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'email-code'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    const now = deps.now();
    const form = await c.req.raw.formData();
    const token = typeof form.get('token') === 'string' ? (form.get('token') as string) : '';
    return complete(
      c,
      now,
      await checkEmailLink(c.env.DB, c.env.SESSION_PEPPER, now, cookieOf(c), token),
    );
  });

  /** What a confirmed code does, by why it was sent. */
  async function complete(c: AppContext, now: number, result: CodeCheck): Promise<Response> {
    clearCookie(c, EMAIL_CODE_COOKIE);
    const ip = clientIp(c);
    if (!result.ok) {
      await audit(c.env.DB, now, 'login.failed', {
        ipPrefix: ip,
        detail: { reason: 'code_expired' },
      });
      return c.html(messagePage(MESSAGES.codeExpired), 400);
    }
    const row = result.row;
    if (row.purpose === 'delete_account') return completeDeletion(c, now, row);
    if (row.purpose === 'link_email') return completeLink(c, now, row);
    if (row.purpose === 'sign_up') return completeSignUp(c, now, row);
    if (row.purpose === 'reset_password') return completeReset(c, now, row);

    let userId = await userForEmail(c.env.DB, row.email);
    let created = false;
    if (!userId) {
      // No joining by address (THREAT_MODEL B3): an address a Google account already uses
      // stays that account's.
      if (await accountWithEmail(c.env.DB, row.email)) {
        await audit(c.env.DB, now, 'login.denied', {
          ipPrefix: ip,
          detail: { reason: 'google_has_account' },
        });
        return c.html(messagePage(MESSAGES.googleHasAccount), 409);
      }
      if ((await signupMode(c.env)) === 'invite' && !(await emailInvited(c.env.DB, row.email))) {
        await audit(c.env.DB, now, 'login.denied', {
          ipPrefix: ip,
          detail: { reason: 'not_allowlisted' },
        });
        return c.html(messagePage(MESSAGES.notInvited), 403);
      }
      userId = await createEmailUser(c.env.DB, now, row.email);
      created = true;
      await audit(c.env.DB, now, 'user.created', { actorUserId: userId, ipPrefix: ip });
      await adoptNewAccount(c.env.DB, now, userId, row.email);
    } else {
      await touchEmailIdentity(c.env.DB, now, row.email);
    }
    if (!(await isUserActive(c.env.DB, userId))) {
      await audit(c.env.DB, now, 'login.denied', {
        ipPrefix: ip,
        detail: { reason: 'user_suspended' },
      });
      return c.html(messagePage(MESSAGES.notInvited), 403);
    }
    const refusal = await signInRefusal(c, userId, 'email');
    if (refusal) {
      await audit(c.env.DB, now, 'login.denied', {
        actorUserId: userId,
        ipPrefix: ip,
        detail: { reason: 'sso_required', method: 'email' },
      });
      return c.html(messagePage(refusal), 403);
    }
    return startSession(c, now, userId, row.returnTo, { welcome: created, method: 'email' });
  }

  async function completeDeletion(c: AppContext, now: number, row: EmailCodeRow) {
    const ip = clientIp(c);
    const stop = async (
      reason: string,
      message: Message = MESSAGES.deletionNotConfirmed,
      status: 400 | 403 | 500 = 400,
    ) => {
      await audit(c.env.DB, now, 'account.deletion_stopped', {
        actorUserId: row.userId,
        ipPrefix: ip,
        detail: { reason },
      });
      return c.html(messagePage(message, 'Deletion stopped'), status);
    };
    const session = c.get('session');
    if (!session || session.user.id !== row.userId) return stop('session_changed');
    if ((await userForEmail(c.env.DB, row.email)) !== session.user.id) {
      return stop('different_account', MESSAGES.deletionWrongAccount, 403);
    }
    return finishDeletion(c, now, session.user.id, stop);
  }

  async function completeLink(c: AppContext, now: number, row: EmailCodeRow) {
    const session = c.get('session');
    if (!session || session.user.id !== row.userId) {
      return c.html(messagePage(MESSAGES.linkNotConfirmed, 'Nothing changed'), 400);
    }
    const other = await accountWithEmail(c.env.DB, row.email, session.user.id);
    if (other) return c.html(messagePage(MESSAGES.emailTaken, 'Nothing changed'), 409);
    if ((await userForEmail(c.env.DB, row.email)) === null) {
      await addEmailIdentity(c.env.DB, now, session.user.id, row.email);
      await audit(c.env.DB, now, 'identity.added', {
        actorUserId: session.user.id,
        ipPrefix: clientIp(c),
        detail: { provider: 'email' },
      });
      notifyLater(c, session.user.id, {
        kind: 'method_added',
        method: `codes sent to ${row.email}`,
      });
    }
    return c.redirect('/account?added=email', 303);
  }

  /**
   * Sign-up with a password (DESIGN §4.46), once the address is proven: the account, its email
   * method, its password and the terms it accepted, in one batch.
   */
  async function completeSignUp(c: AppContext, now: number, row: EmailCodeRow) {
    const ip = clientIp(c);
    if (!row.pendingHash) return c.html(messagePage(MESSAGES.codeExpired), 400);
    // An address that already has an account isn't given a second one (THREAT_MODEL B3).
    if (await accountWithEmail(c.env.DB, row.email)) {
      await audit(c.env.DB, now, 'login.denied', {
        ipPrefix: ip,
        detail: { reason: 'has_account' },
      });
      return c.html(messagePage(MESSAGES.alreadyHasAccount), 409);
    }
    if ((await signupMode(c.env)) === 'invite' && !(await emailInvited(c.env.DB, row.email))) {
      await audit(c.env.DB, now, 'login.denied', {
        ipPrefix: ip,
        detail: { reason: 'not_allowlisted' },
      });
      return c.html(messagePage(MESSAGES.notInvited), 403);
    }
    const userId = await createEmailUser(c.env.DB, now, row.email);
    const terms = instance(c.env).links.terms;
    await c.env.DB.batch([
      setPasswordStatement(c.env.DB, now, userId, row.pendingHash),
      c.env.DB.prepare(
        `INSERT INTO terms_acceptances (user_id, version, accepted_at) VALUES (?, ?, ?)
         ON CONFLICT DO NOTHING`,
      ).bind(userId, terms || 'none', now),
    ]);
    if (row.pendingName) await setDisplayName(c.env.DB, now, userId, row.pendingName);
    await audit(c.env.DB, now, 'user.created', {
      actorUserId: userId,
      ipPrefix: ip,
      detail: { method: 'password' },
    });
    await adoptNewAccount(c.env.DB, now, userId, row.email);
    const refusal = await signInRefusal(c, userId, 'password');
    if (refusal) return c.html(messagePage(refusal), 403);
    return startSession(c, now, userId, row.returnTo, { welcome: true, method: 'password' });
  }

  /**
   * A new password through a code to the address (DESIGN §4.46). Only for an account that has a
   * password already: an account that signs in another way doesn't get one this way (B3).
   */
  async function completeReset(c: AppContext, now: number, row: EmailCodeRow) {
    const ip = clientIp(c);
    const userId = await accountForPassword(c.env.DB, row.email);
    if (!row.pendingHash || !userId || !(await passwordState(c.env.DB, userId)).set) {
      await audit(c.env.DB, now, 'login.denied', {
        ipPrefix: ip,
        detail: { reason: 'no_password' },
      });
      return c.html(messagePage(MESSAGES.noPassword), 404);
    }
    await c.env.DB.batch([
      setPasswordStatement(c.env.DB, now, userId, row.pendingHash),
      // Whoever knew the old password is signed out everywhere, and no browser is remembered.
      c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId),
      untrustAllStatement(c.env.DB, userId),
    ]);
    await logoutEverywhere(c.env, deps.fetch, now, userId);
    await audit(c.env.DB, now, 'password.reset', { actorUserId: userId, ipPrefix: ip });
    notifyLater(c, userId, { kind: 'password_changed' });
    if (!(await isUserActive(c.env.DB, userId))) {
      return c.html(messagePage(MESSAGES.accountSuspended), 403);
    }
    const refusal = await signInRefusal(c, userId, 'password');
    if (refusal) return c.html(messagePage(refusal), 403);
    return startSession(c, now, userId, row.returnTo, { method: 'password' });
  }

  // ---- After sign-up -------------------------------------------------------------------------

  app.get('/welcome', (c) => {
    const session = c.get('session');
    if (!session) return c.redirect('/login', 303);
    const rawReturn = c.req.query('return_to');
    return c.html(
      welcomePage({
        email: session.user.primaryEmail,
        name: session.user.displayName,
        returnTo: rawReturn ? safeReturnTo(rawReturn) : null,
      }),
    );
  });

  app.post('/welcome', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    const session = c.get('session');
    if (!session) return c.redirect('/login', 303);
    const form = await c.req.raw.formData();
    const name = form.get('name');
    if (typeof name === 'string' && name.trim()) {
      await setDisplayName(c.env.DB, deps.now(), session.user.id, name);
    }
    const rawReturn = form.get('return_to');
    return c.redirect(safeReturnTo(typeof rawReturn === 'string' ? rawReturn : null), 303);
  });
}
