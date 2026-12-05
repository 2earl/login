import { captchaWidget } from './captcha';
import { icon } from './icons';
import { escapeHtml, page, returnField, withReturn } from './pages';

/**
 * Pages for email and password (DESIGN §4.46): sign in, sign up, forgotten password, and the
 * account's password. Each answer is the same whether or not an account exists.
 */

function authCard(title: string, lede: string | null, body: string, foot = ''): string {
  return (
    '<div class="auth-card">' +
    '<div class="auth-head">' +
    `<div class="auth-icon">${icon('key', 'icon')}</div>` +
    `<h1>${escapeHtml(title)}</h1>` +
    (lede ? `<p class="lede">${escapeHtml(lede)}</p>` : '') +
    '</div>' +
    `<div class="auth-body">${body}</div>` +
    (foot ? `<div class="auth-foot">${foot}</div>` : '') +
    '</div>'
  );
}

const alert = (error: string | undefined, id: string) =>
  error ? `<p class="warning auth-alert" role="alert" id="${id}">${escapeHtml(error)}</p>` : '';

const invalid = (error: string | undefined, id: string) =>
  error ? ` aria-invalid="true" aria-describedby="${id}"` : '';

export function passwordSignInPage(params: {
  returnTo: string | null;
  email?: string;
  error?: string;
  reauth?: boolean;
  /** The site key when the form asks for a captcha. */
  captcha?: string | null;
  /** Whether people may create an account here. */
  signup?: boolean;
}): string {
  return page(
    params.reauth ? 'Confirm it’s you' : 'Sign in with a password',
    authCard(
      params.reauth ? 'Confirm it’s you' : 'Sign in with a password',
      null,
      alert(params.error, 'pw-error') +
        '<form method="post" action="/login/password" class="email-form">' +
        returnField(params.returnTo) +
        (params.reauth ? '<input type="hidden" name="reauth" value="1">' : '') +
        '<label class="field"><span>Email address</span>' +
        `<input name="email" type="email" autocomplete="username" inputmode="email" required maxlength="254" value="${escapeHtml(params.email ?? '')}"${invalid(params.error, 'pw-error')}></label>` +
        '<label class="field"><span>Password</span>' +
        `<input name="password" type="password" autocomplete="current-password" required maxlength="512"${invalid(params.error, 'pw-error')}></label>` +
        captchaWidget(params.captcha ?? null, 'password_signin') +
        '<button class="button primary wide" type="submit">Sign in</button>' +
        '</form>' +
        `<p class="note"><a href="${escapeHtml(withReturn('/login/password/forgot', params.returnTo))}">Forgot your password?</a></p>` +
        (params.signup && !params.reauth
          ? `<p class="note">No account yet? <a href="${escapeHtml(withReturn('/signup', params.returnTo))}">Create one</a></p>`
          : ''),
      `<a href="${escapeHtml(withReturn('/login', params.returnTo, params.reauth ? 'reauth=1' : ''))}">Other ways to sign in</a>`,
    ),
    { captchaScript: Boolean(params.captcha) },
  );
}

export function signUpPage(params: {
  returnTo: string | null;
  email?: string;
  name?: string;
  error?: string;
  captcha?: string | null;
  minLength: number;
  terms: string;
  privacy: string;
  invite: boolean;
}): string {
  const legal =
    params.terms || params.privacy
      ? '<p class="fine">By creating an account, you agree to the ' +
        (params.terms ? `<a href="${escapeHtml(params.terms)}">Terms of service</a>` : 'terms') +
        (params.privacy
          ? ` and acknowledge the <a href="${escapeHtml(params.privacy)}">Privacy policy</a>`
          : '') +
        '.</p>'
      : '';
  return page(
    'Create an account',
    authCard(
      'Create an account',
      'We’ll email you a code to confirm the address.',
      alert(params.error, 'signup-error') +
        '<form method="post" action="/signup" class="email-form">' +
        returnField(params.returnTo) +
        '<label class="field"><span>Name</span>' +
        `<input name="name" type="text" autocomplete="name" maxlength="80" value="${escapeHtml(params.name ?? '')}"></label>` +
        '<label class="field"><span>Email address</span>' +
        `<input name="email" type="email" autocomplete="email" inputmode="email" required maxlength="254" value="${escapeHtml(params.email ?? '')}"${invalid(params.error, 'signup-error')}></label>` +
        '<label class="field"><span>Password</span>' +
        `<input name="password" type="password" autocomplete="new-password" required minlength="${String(params.minLength)}" maxlength="128" aria-describedby="pw-hint"${params.error ? ' aria-invalid="true"' : ''}>` +
        `<span class="hint" id="pw-hint">At least ${String(params.minLength)} characters. A few unrelated words make a good one.</span></label>` +
        captchaWidget(params.captcha ?? null, 'signup') +
        (params.invite
          ? '<p class="note">Sign-up is by invitation for now: use the address you were invited with.</p>'
          : '') +
        '<button class="button primary wide" type="submit">Create account</button>' +
        '</form>' +
        legal,
      `<a href="${escapeHtml(withReturn('/login', params.returnTo))}">I already have an account</a>`,
    ),
    { captchaScript: Boolean(params.captcha) },
  );
}

export function forgotPasswordPage(params: {
  returnTo: string | null;
  email?: string;
  error?: string;
  captcha?: string | null;
  minLength: number;
}): string {
  return page(
    'Reset your password',
    authCard(
      'Reset your password',
      'Choose a new password; we’ll email a code to confirm it’s you.',
      alert(params.error, 'forgot-error') +
        '<form method="post" action="/login/password/forgot" class="email-form">' +
        returnField(params.returnTo) +
        '<label class="field"><span>Email address</span>' +
        `<input name="email" type="email" autocomplete="username" inputmode="email" required maxlength="254" value="${escapeHtml(params.email ?? '')}"></label>` +
        '<label class="field"><span>New password</span>' +
        `<input name="password" type="password" autocomplete="new-password" required minlength="${String(params.minLength)}" maxlength="128"${invalid(params.error, 'forgot-error')}>` +
        `<span class="hint">At least ${String(params.minLength)} characters.</span></label>` +
        captchaWidget(params.captcha ?? null, 'forgot') +
        '<button class="button primary wide" type="submit">Email me a code</button>' +
        '</form>' +
        '<p class="note">Setting a new password signs you out on every device.</p>',
      `<a href="${escapeHtml(withReturn('/login', params.returnTo))}">Back to sign-in</a>`,
    ),
    { captchaScript: Boolean(params.captcha) },
  );
}

/** /account/security/password: set, change or remove the account's password. */
export function accountPasswordPage(params: {
  has: boolean;
  canRemove: boolean;
  minLength: number;
  mustChange?: boolean;
  error?: string;
  temporary?: boolean;
  returnTo?: string | null;
}): string {
  const title = params.has ? 'Change your password' : 'Add a password';
  return page(
    title,
    `<h1>${escapeHtml(title)}</h1>` +
      (params.mustChange
        ? '<p class="warning" role="status">Choose a new password to continue.</p>'
        : '') +
      `<p class="lede">${params.has ? 'Your new password replaces the old one and signs you out on your other devices.' : 'Then you can sign in with your email address and this password, as well as the ways you have now.'}</p>` +
      alert(params.error, 'pw-error') +
      '<form method="post" action="/account/security/password" class="stack-form">' +
      '<input type="hidden" name="action" value="set">' +
      returnField(params.returnTo ?? null) +
      (params.has
        ? '<label class="field"><span>Current password</span>' +
          '<input name="current" type="password" autocomplete="current-password" required maxlength="512"></label>'
        : '') +
      '<label class="field"><span>New password</span>' +
      `<input name="password" type="password" autocomplete="new-password" required minlength="${String(params.minLength)}" maxlength="128"${invalid(params.error, 'pw-error')}>` +
      `<span class="hint">At least ${String(params.minLength)} characters. A few unrelated words make a good one.</span></label>` +
      `<button class="button primary" type="submit">${params.has ? 'Change password' : 'Add password'}</button>` +
      '</form>' +
      (params.has && params.canRemove && !params.temporary
        ? '<details class="confirm-delete"><summary>Remove the password…</summary>' +
          '<form method="post" action="/account/security/password">' +
          '<input type="hidden" name="action" value="remove">' +
          '<p class="section-text">You then sign in only the other ways your account has.</p>' +
          '<button class="button danger small" type="submit">Remove password</button></form></details>'
        : '') +
      '<p class="note"><a href="/account/security">Back to security</a></p>',
  );
}
