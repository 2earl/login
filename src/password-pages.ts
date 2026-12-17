import { captchaWidget } from './captcha';
import { icon } from './icons';
import { escapeHtml, page, pageHead, returnField, withReturn } from './pages';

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

function passwordField(opts: {
  id: string;
  name: string;
  label: string;
  autocomplete: 'current-password' | 'new-password';
  minLength?: number;
  maxLength: number;
  describedBy?: string;
  errorId?: string;
  hint?: string;
}): string {
  const described = [opts.describedBy, opts.errorId].filter(Boolean).join(' ');
  return (
    '<div class="field">' +
    `<label for="${opts.id}">${escapeHtml(opts.label)}</label>` +
    '<div class="pw-wrap">' +
    `<input id="${opts.id}" name="${opts.name}" type="password" autocomplete="${opts.autocomplete}" required` +
    (opts.minLength ? ` minlength="${String(opts.minLength)}"` : '') +
    ` maxlength="${String(opts.maxLength)}"` +
    (opts.errorId ? ' aria-invalid="true"' : '') +
    (described ? ` aria-describedby="${described}"` : '') +
    '>' +
    `<button class="pw-toggle" type="button" data-password-toggle="${opts.id}" aria-pressed="false" aria-label="Show password" hidden>Show</button>` +
    '</div>' +
    (opts.hint
      ? `<span class="hint"${opts.describedBy ? ` id="${opts.describedBy}"` : ''}>${escapeHtml(opts.hint)}</span>`
      : '') +
    '</div>'
  );
}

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
  const lockedEmail = params.reauth && params.email;
  const emailField = lockedEmail
    ? `<input type="hidden" name="email" value="${escapeHtml(params.email ?? '')}">` +
      `<p class="section-text">Confirming password for <strong translate="no">${escapeHtml(params.email ?? '')}</strong>.</p>`
    : '<label class="field"><span>Email address</span>' +
      `<input name="email" type="email" autocomplete="username" inputmode="email" spellcheck="false" required maxlength="254" value="${escapeHtml(params.email ?? '')}"${invalid(params.error, 'pw-error')}></label>`;
  const footLinks = params.reauth
    ? `<div class="auth-foot-links"><a href="${escapeHtml(withReturn('/login', params.returnTo, 'reauth=1'))}">Other ways to sign in</a><a href="${escapeHtml(params.returnTo ?? '/account/security')}">Cancel</a></div>`
    : `<a href="${escapeHtml(withReturn('/login', params.returnTo))}">Other ways to sign in</a>`;
  return page(
    params.reauth ? 'Confirm it’s you' : 'Sign in with a password',
    authCard(
      params.reauth ? 'Confirm it’s you' : 'Sign in with a password',
      null,
      alert(params.error, 'pw-error') +
        '<form method="post" action="/login/password" class="email-form">' +
        returnField(params.returnTo) +
        (params.reauth ? '<input type="hidden" name="reauth" value="1">' : '') +
        emailField +
        passwordField({
          id: 'pw-current',
          name: 'password',
          label: 'Password',
          autocomplete: 'current-password',
          maxLength: 512,
          ...(params.error ? { errorId: 'pw-error' } : {}),
        }) +
        captchaWidget(params.captcha ?? null, 'password_signin') +
        '<button class="button primary wide" type="submit">Sign in</button>' +
        '</form>' +
        `<p class="note"><a href="${escapeHtml(withReturn('/login/password/forgot', params.returnTo))}">Forgot your password?</a></p>` +
        (params.signup && !params.reauth
          ? `<p class="note">No account yet? <a href="${escapeHtml(withReturn('/signup', params.returnTo))}">Create one</a></p>`
          : ''),
      footLinks,
    ),
    { passkeyScript: true, captchaScript: Boolean(params.captcha) },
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
        '<label class="field"><span>Name <span class="optional">optional</span></span>' +
        `<input name="name" type="text" autocomplete="name" maxlength="80" value="${escapeHtml(params.name ?? '')}"></label>` +
        '<label class="field"><span>Email address</span>' +
        `<input name="email" type="email" autocomplete="email" inputmode="email" spellcheck="false" required maxlength="254" value="${escapeHtml(params.email ?? '')}"${invalid(params.error, 'signup-error')}></label>` +
        passwordField({
          id: 'signup-password',
          name: 'password',
          label: 'Password',
          autocomplete: 'new-password',
          minLength: params.minLength,
          maxLength: 128,
          describedBy: 'pw-hint',
          ...(params.error ? { errorId: 'signup-error' } : {}),
          hint: `At least ${String(params.minLength)} characters. A few unrelated words make a good one.`,
        }) +
        captchaWidget(params.captcha ?? null, 'signup') +
        (params.invite
          ? '<p class="note">Sign-up is by invitation for now: use the address you were invited with.</p>'
          : '') +
        '<button class="button primary wide" type="submit">Create account</button>' +
        '</form>' +
        legal,
      `<a href="${escapeHtml(withReturn('/login', params.returnTo))}">I already have an account</a>`,
    ),
    { passkeyScript: true, captchaScript: Boolean(params.captcha) },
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
        `<input name="email" type="email" autocomplete="username" inputmode="email" spellcheck="false" required maxlength="254" value="${escapeHtml(params.email ?? '')}"></label>` +
        passwordField({
          id: 'forgot-password',
          name: 'password',
          label: 'New password',
          autocomplete: 'new-password',
          minLength: params.minLength,
          maxLength: 128,
          describedBy: 'forgot-pw-hint',
          ...(params.error ? { errorId: 'forgot-error' } : {}),
          hint: `At least ${String(params.minLength)} characters.`,
        }) +
        captchaWidget(params.captcha ?? null, 'forgot') +
        '<button class="button primary wide" type="submit">Email me a code</button>' +
        '</form>' +
        '<p class="note">Setting a new password signs you out on every device.</p>',
      `<div class="auth-foot-links"><a href="${escapeHtml(withReturn('/login/password', params.returnTo))}">Back to password sign-in</a><a href="${escapeHtml(withReturn('/login', params.returnTo))}">Other ways to sign in</a></div>`,
    ),
    { passkeyScript: true, captchaScript: Boolean(params.captcha) },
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
    pageHead(
      title,
      params.has
        ? 'Your new password replaces the old one and signs you out on your other devices.'
        : 'Then you can sign in with your email address and this password, as well as the ways you have now.',
    ) +
      (params.mustChange
        ? '<p class="warning" role="status">Choose a new password to continue.</p>'
        : '') +
      alert(params.error, 'pw-error') +
      '<section class="card"><div class="card-body">' +
      '<form method="post" action="/account/security/password" class="stack-form">' +
      '<input type="hidden" name="action" value="set">' +
      returnField(params.returnTo ?? null) +
      (params.has && !params.mustChange
        ? passwordField({
            id: 'acct-pw-current',
            name: 'current',
            label: 'Current password',
            autocomplete: 'current-password',
            maxLength: 512,
          })
        : '') +
      passwordField({
        id: 'acct-pw-new',
        name: 'password',
        label: 'New password',
        autocomplete: 'new-password',
        minLength: params.minLength,
        maxLength: 128,
        describedBy: 'acct-pw-hint',
        ...(params.error ? { errorId: 'pw-error' } : {}),
        hint: `At least ${String(params.minLength)} characters. A few unrelated words make a good one.`,
      }) +
      '<div class="consent-actions">' +
      `<button class="button primary" type="submit">${params.has ? 'Change password' : 'Add password'}</button>` +
      '<a class="button secondary" href="/account/security">Cancel</a>' +
      '</div></form></div></section>' +
      (params.has && params.canRemove && !params.temporary
        ? '<section class="card danger-zone"><div class="card-body">' +
          '<details class="confirm-delete"><summary>Remove the password…</summary>' +
          '<form method="post" action="/account/security/password">' +
          '<input type="hidden" name="action" value="remove">' +
          '<p class="section-text">You then sign in only the other ways your account has.</p>' +
          '<button class="button danger small" type="submit">Remove password</button></form></details>' +
          '</div></section>'
        : ''),
    { passkeyScript: true },
  );
}
