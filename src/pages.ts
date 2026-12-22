/**
 * Server-rendered HTML. Every dynamic value goes through `escapeHtml`. No inline scripts; the
 * second-factor pages load /passkey.js (with MFA_CSP).
 * Styles, font and icon are static assets in /public; the mark is inline markup.
 */

import { currentAppBrand } from './app-brand';
import { clientIconPath, serviceIconPath } from './app-icons';
import { groupApps } from './app-groups';
import { ASSET_URLS } from './assets.generated';
import type { SignupMode } from './settings';
import type { CodePurpose } from './mail';
import { TURNSTILE_SCRIPT, captchaWidget } from './captcha';
import type { KnownDevice } from './known-devices';
import type { DeviceSession } from './sessions';
import type { Identity } from './users';
import {
  ADMIN_NAV,
  NAV,
  adminNavFor,
  guideHref,
  isShellPath,
  navFor,
  shellContext,
  type AdminNavKey,
  type ShellContext,
} from './shell';
import { STAFF_LABEL, staffCan, type StaffRole } from './staff';
import { languageSwitcher } from './i18n';
import { icon, type IconName } from './icons';
import { PROVIDER_NAMES, type PasskeyProvider } from './passkey-providers';
import { orgRows, organizationsSection, type SetupOffer } from './org-pages';
import type { OrgSummary, OwnershipPlan } from './orgs';

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Legal links and the language switcher (DESIGN §4.31), under every page. */
const legalLinks = () =>
  '<footer class="legal">' +
  `<a href="${currentAppBrand()?.site ?? 'https://2earl.com'}">How 2earl works</a>` +
  '<a href="https://2earl.com/privacy">Privacy</a>' +
  '<a href="https://2earl.com/terms">Terms</a>' +
  '<a href="https://2earl.com/imprint">Imprint</a>' +
  languageSwitcher() +
  '</footer>';

/** Google's "G" mark, as required next to "Continue with Google" by its branding guidelines. */
const GOOGLE_G =
  '<svg viewBox="0 0 48 48" aria-hidden="true" focusable="false">' +
  '<path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/>' +
  '<path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/>' +
  '<path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/>' +
  '<path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/>' +
  '</svg>';

/** The 2earl mark (the same geometry as public/favicon.svg), or the product's (§4.59). */
const mark = () =>
  '<svg viewBox="0 0 100 100" aria-hidden="true" focusable="false">' +
  '<path fill="#F15A24" d="M0 0 50 50V100L0 50Z"/>' +
  '<path fill="#F7931E" d="M100 0 50 50V100L100 50Z"/>' +
  '<path fill="#ED1C24" d="M0 50 50 100H15A15 15 0 0 1 0 85Z"/>' +
  '<path fill="#FBB03B" d="M100 50V85A15 15 0 0 1 85 100H50Z"/>' +
  (currentAppBrand()?.markExtra ?? '') +
  '</svg>';

export function page(
  title: string,
  main: string,
  options: {
    passkeyScript?: boolean;
    /** Cloudflare Turnstile's script, for a form that asks (DESIGN §4.46). */
    captchaScript?: boolean;
    /** Wider content column (admin tables). */
    wide?: boolean;
    /** Label next to the logo. */
    section?: string;
    /** The sign-in page: the brand panel beside the form on wide screens. */
    hero?: boolean;
  } = {},
): string {
  const head =
    '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<meta name="color-scheme" content="light dark">' +
    `<title>${escapeHtml(title)} · 2earl</title>` +
    `<link rel="icon" href="${ASSET_URLS.favicon}" type="image/svg+xml">` +
    `<link rel="preload" href="${ASSET_URLS.font}" as="font" type="font/woff2" crossorigin>` +
    `<link rel="stylesheet" href="${ASSET_URLS.appCss}">` +
    (options.passkeyScript ? `<script type="module" src="${ASSET_URLS.passkeyJs}"></script>` : '') +
    (options.captchaScript ? `<script src="${TURNSTILE_SCRIPT}" async defer></script>` : '') +
    '</head>';
  const shell = shellContext();
  if (shell && isShellPath(shell.path)) return head + appShell(shell, main) + '</html>';
  if (options.hero) {
    return (
      head +
      '<body class="hero-body"><div class="hero">' +
      '<aside class="hero-panel" aria-hidden="true">' +
      `<div class="hero-mark">${mark()}</div>` +
      '<p class="hero-line">One account for every 2earl service.</p>' +
      '<p class="hero-sub">Sign in once. Decide which apps may act for you, and take it back at any time.</p>' +
      '</aside>' +
      '<div class="hero-main">' +
      `<header class="site"><a class="brand" href="/">${mark()}<span class="brand-name">2earl</span><span class="brand-sub">${escapeHtml(options.section ?? 'Account')}</span></a></header>` +
      `<main class="main">${main}</main>` +
      legalLinks() +
      '</div></div></body></html>'
    );
  }
  return (
    head +
    `<body><div class="page${options.wide ? ' page-wide' : ''}">` +
    `<header class="site"><a class="brand" href="/">${mark()}<span class="brand-name">2earl</span><span class="brand-sub">${escapeHtml(options.section ?? 'Account')}</span></a></header>` +
    `<main class="main${options.wide ? ' main-wide' : ''}">${main}</main>` +
    legalLinks() +
    '</div></body></html>'
  );
}

/**
 * The signed-in app (2EARL_THEME "Dashboard layout"): a rail with the brand and the sections, and
 * beside it a sticky top bar (where you are, the account menu), the page and the footer. Below
 * 64rem the rail folds into one menu under the top bar (a `details`, no script).
 */
function appShell(shell: ShellContext, main: string): string {
  const { viewer, path } = shell;
  const active = navFor(path);
  const inAdmin = active === 'admin' && viewer.staff !== null;
  const orgs = viewer.orgs ?? [];
  const orgMatch = /^\/orgs\/([^/]+)/.exec(path);
  const currentOrgId =
    orgMatch && orgMatch[1] !== 'new' && orgMatch[1] !== 'setup' ? orgMatch[1] : null;
  const currentOrg = currentOrgId ? (orgs.find((o) => o.id === currentOrgId) ?? null) : null;
  const links = inAdmin ? adminLinks(path, viewer.staff ?? 'support') : accountLinks(active);
  const switcher = !inAdmin && orgs.length > 0 ? orgSwitcher(orgs, currentOrg) : '';
  const here = inAdmin
    ? (ADMIN_NAV.find((item) => item.key === adminNavFor(path))?.label ?? 'Overview')
    : (NAV.find((item) => item.key === active)?.label ?? 'Overview');
  const area = inAdmin ? 'Admin' : 'Account';
  const home = inAdmin ? '/admin' : '/account';
  const crumbTrail =
    active === 'overview' && !inAdmin
      ? ''
      : currentOrg
        ? `<span class="crumb-sep" aria-hidden="true">/</span><a href="/account/orgs">${escapeHtml(here)}</a>` +
          `<span class="crumb-sep" aria-hidden="true">/</span><span aria-current="page" translate="no">${escapeHtml(currentOrg.name)}</span>`
        : `<span class="crumb-sep" aria-hidden="true">/</span><span aria-current="page">${escapeHtml(here)}</span>`;
  // The other side of the app: staff move between their account and the admin area.
  const other = inAdmin
    ? `<a class="rail-switch" href="/account">${icon('arrowLeft')}<span>Your account</span></a>`
    : viewer.staff !== null
      ? `<a class="rail-switch" href="/admin">${icon('admin')}<span>Admin</span></a>`
      : '';
  const who = viewer.name ?? viewer.email ?? 'Your account';
  const named = (viewer.name ?? viewer.email) ? ' translate="no"' : '';
  const brand = `<a class="brand" href="${home}">${mark()}<span class="brand-name">2earl</span><span class="brand-sub">${area}</span></a>`;
  return (
    '<body class="app-body"><a class="skip-link" href="#main">Skip to content</a><div class="dash">' +
    `<aside class="rail">${brand}${switcher}` +
    `<nav class="side-nav" aria-label="${area}">${links}</nav>` +
    `<div class="rail-foot">${other}${inAdmin && viewer.staff ? `<p class="nav-role">You are <strong>${escapeHtml(STAFF_LABEL[viewer.staff])}</strong></p>` : ''}</div>` +
    '</aside>' +
    '<div class="dash-main">' +
    '<header class="topbar">' +
    `<div class="topbar-brand">${brand}</div>` +
    `<nav class="crumbs" aria-label="Breadcrumb"><a href="${home}">${area}</a>${crumbTrail}</nav>` +
    (path.endsWith('/guide')
      ? ''
      : `<a class="topbar-help" href="${guideHref(path)}" aria-label="Guide">${icon('help')}<span>Guide</span></a>`) +
    '<details class="account-menu">' +
    `<summary aria-label="Account menu"><span class="avatar" aria-hidden="true">${escapeHtml(initial(viewer.name, viewer.email))}</span><span class="account-menu-name"${named}>${escapeHtml(who)}</span></summary>` +
    '<div class="account-menu-panel">' +
    `<p class="account-menu-who"><strong${named}>${escapeHtml(who)}</strong>${viewer.email && viewer.name ? `<span translate="no">${escapeHtml(viewer.email)}</span>` : ''}</p>` +
    `<a href="/account">${icon('user')}<span>Your account</span></a>` +
    `<a href="/account/security">${icon('shield')}<span>Sign-in &amp; security</span></a>` +
    (viewer.staff !== null ? `<a href="/admin">${icon('admin')}<span>Admin</span></a>` : '') +
    `<a href="/logout">${icon('signOut')}<span>Sign out</span></a>` +
    '</div></details>' +
    '</header>' +
    `<details class="nav-mobile"><summary>${currentOrg ? `<span translate="no">${escapeHtml(currentOrg.name)}</span>` : escapeHtml(here)}</summary>` +
    `<nav class="nav-mobile-links" aria-label="${area}">${switcher}${links}${other}</nav></details>` +
    `<main class="app-main${inAdmin ? ' app-main-wide' : ''}" id="main">${main}</main>` +
    legalLinks() +
    '</div></div></body>'
  );
}

/** The signed-in account's navigation: grouped by small-caps section labels (2EARL_THEME). */
function accountLinks(active: ReturnType<typeof navFor>): string {
  let group = '';
  let html = '';
  for (const item of NAV) {
    if (item.staffOnly) continue;
    if (item.group !== group) {
      group = item.group;
      if (group) html += `<p class="nav-group">${escapeHtml(group)}</p>`;
    }
    html += `<a class="nav-link" href="${item.href}"${item.key === active ? ' aria-current="page"' : ''}>${icon(item.icon)}<span>${escapeHtml(item.label)}</span></a>`;
  }
  return html;
}

/** Zero-script organization switcher in the rail and mobile drawer (2EARL_THEME "Dashboard layout"). */
function orgSwitcher(
  orgs: NonNullable<ShellContext['viewer']['orgs']>,
  current: NonNullable<ShellContext['viewer']['orgs']>[number] | null,
): string {
  const trigger = current
    ? `<span class="avatar avatar-xs avatar-square" aria-hidden="true">${escapeHtml(initial(current.name, null))}</span>` +
      `<span class="rail-org-name" translate="no">${escapeHtml(current.name)}</span>`
    : `${icon('building')}<span class="rail-org-name">Switch organization</span>`;
  const items = orgs
    .map(
      (o) =>
        `<a class="rail-org-item" href="/orgs/${escapeHtml(o.id)}"${current?.id === o.id ? ' aria-current="page"' : ''}>` +
        `<span class="avatar avatar-xs avatar-square" aria-hidden="true">${escapeHtml(initial(o.name, null))}</span>` +
        `<span class="rail-org-label" translate="no">${escapeHtml(o.name)}</span></a>`,
    )
    .join('');
  return (
    '<details class="rail-orgs">' +
    `<summary aria-label="Switch organization">${trigger}${icon('chevron')}</summary>` +
    `<div class="rail-orgs-panel">${items}<a class="rail-org-all" href="/account/orgs">All organizations</a></div>` +
    '</details>'
  );
}

/** The admin area's navigation: grouped, only what the viewer's staff role opens (§4.29). */
function adminLinks(path: string, role: StaffRole): string {
  const current = adminNavFor(path);
  const allowed: Record<AdminNavKey, (r: StaffRole) => boolean> = {
    overview: staffCan.view,
    users: staffCan.view,
    team: staffCan.manageStaff,
    orgs: staffCan.view,
    invitations: staffCan.manageSignUp,
    signin: staffCan.manageSignUp,
    apps: staffCan.manageApps,
    services: staffCan.manageStaff,
    settings: staffCan.manageStaff,
    deletions: staffCan.view,
    temporary: staffCan.view,
    apikeys: staffCan.manageStaff,
    guide: staffCan.view,
    log: staffCan.view,
  };
  let group = '';
  let html = '';
  for (const item of ADMIN_NAV) {
    if (!allowed[item.key](role)) continue;
    if (item.group !== group) {
      group = item.group;
      if (group) html += `<p class="nav-group">${escapeHtml(group)}</p>`;
    }
    html += `<a class="nav-link" href="${item.href}"${item.key === current ? ' aria-current="page"' : ''}>${icon(item.icon)}<span>${escapeHtml(item.label)}</span></a>`;
  }
  return html;
}

/** Hidden return_to, so each way of signing in comes back to where the user was going. */
export function returnField(returnTo: string | null): string {
  return returnTo ? `<input type="hidden" name="return_to" value="${escapeHtml(returnTo)}">` : '';
}

export function withReturn(path: string, returnTo: string | null, extra = ''): string {
  const query = [returnTo ? `return_to=${encodeURIComponent(returnTo)}` : '', extra]
    .filter(Boolean)
    .join('&');
  return query ? `${path}?${query}` : path;
}

/**
 * Sign in or sign up (DESIGN §4.9): with Google, or with a code sent by email. `reauth` asks a
 * signed-in user to prove it's them again, with the methods their account has.
 */
export function signInPage(
  params: {
    returnTo?: string | null;
    mode?: SignupMode;
    reauth?: {
      google: boolean;
      email: string | null;
      passkey?: boolean;
      /** The account has a password (DESIGN §4.46). */
      password?: boolean;
    } | null;
    error?: string;
    email?: string;
    /** The sign-in methods that are on (DESIGN §4.36); all when not given. */
    methods?: ReadonlySet<string>;
    /** The site key when sending a code asks for a captcha (DESIGN §4.46). */
    captcha?: string | null;
  } = {},
): string {
  const returnTo = params.returnTo ?? null;
  const reauth = params.reauth ?? null;
  const on = (id: string) => !params.methods || params.methods.has(id);
  const google = (!reauth || reauth.google) && on('google');
  const fixedEmail = reauth?.email ?? null;
  const showEmail = (!reauth || fixedEmail !== null) && on('email');
  const emailForm = showEmail
    ? '<form method="post" action="/login/email" class="email-form" novalidate>' +
      returnField(returnTo) +
      (reauth ? '<input type="hidden" name="reauth" value="1">' : '') +
      (fixedEmail
        ? `<input type="hidden" name="email" value="${escapeHtml(fixedEmail)}">` +
          `<p class="section-text">We’ll send a code to <strong>${escapeHtml(fixedEmail)}</strong>.</p>`
        : '<label class="field"><span>Email address</span>' +
          `<input name="email" type="email" autocomplete="email webauthn" inputmode="email" spellcheck="false" required maxlength="254" value="${escapeHtml(params.email ?? '')}"${params.error ? ' aria-invalid="true" aria-describedby="email-error"' : ''}></label>` +
          (params.error
            ? `<p class="field-error" id="email-error">${escapeHtml(params.error)}</p>`
            : '')) +
      (reauth ? '' : captchaWidget(params.captcha ?? null, 'email_code')) +
      `<button class="button primary wide" type="submit">${fixedEmail ? 'Send me a code' : 'Continue with email'}</button>` +
      '</form>'
    : '';
  const googleButton = google
    ? `<a class="gsi" href="${escapeHtml(withReturn('/login/google', returnTo, reauth ? 'reauth=1' : ''))}">${GOOGLE_G}<span>Continue with Google</span></a>`
    : '';
  // A passkey signs in with one step (DESIGN §4.10). Without JavaScript the button stays hidden.
  const passkey = (!reauth || reauth.passkey === true) && on('passkey');
  // Email and password (DESIGN §4.46): its own page, so a code stays one step away.
  const passwordOn = on('password') && params.methods !== undefined;
  const passwordLink =
    passwordOn && (!reauth || reauth.password === true)
      ? `<a class="button secondary wide" href="${escapeHtml(withReturn('/login/password', returnTo, reauth ? 'reauth=1' : ''))}">${reauth ? 'Enter your password' : 'Sign in with a password'}</a>`
      : '';
  const signupLink =
    passwordOn && !reauth && params.mode === 'open'
      ? `<p class="note">No account yet? <a href="${escapeHtml(withReturn('/signup', returnTo))}">Create one with a password</a></p>`
      : '';
  const none = !google && !showEmail && !passkey && !passwordLink;
  const passkeyButton = passkey
    ? `<button class="button secondary wide passkey-button" type="button" hidden data-passkey="sign-in" data-status="passkey-status" data-return-to="${escapeHtml(returnTo ?? '')}"${reauth ? ' data-reauth="1"' : ''}>Sign in with a passkey</button>` +
      '<p class="passkey-status" id="passkey-status" role="status" aria-live="polite"></p>'
    : '';
  const altMethods =
    passwordLink || passkeyButton
      ? (emailForm ? '<p class="or" role="separator"><span>or</span></p>' : '') +
        `<div class="alt-methods">${passwordLink}${passkeyButton}</div>`
      : '';
  const invite = params.mode === 'invite';
  const showTopError = Boolean(params.error && (!showEmail || fixedEmail !== null));
  return page(
    reauth ? 'Confirm it’s you' : 'Sign in',
    '<div class="auth-card">' +
      '<div class="auth-head">' +
      `<div class="auth-icon">${icon('shield', 'icon')}</div>` +
      (reauth
        ? '<h1>Confirm it’s you</h1>' +
          '<p class="lede">Sign in again to continue.</p>' +
          (fixedEmail
            ? `<p class="auth-account"><span class="avatar avatar-xs" aria-hidden="true">${escapeHtml(initial(null, fixedEmail))}</span><span translate="no">${escapeHtml(fixedEmail)}</span></p>`
            : '')
        : '<h1>Sign in</h1>') +
      '</div>' +
      '<div class="auth-body">' +
      (showTopError
        ? `<p class="warning auth-alert" role="alert">${escapeHtml(params.error ?? '')}</p>`
        : '') +
      (none
        ? '<p class="warning" role="status">None of the ways you can sign in is available right now. Sign in with your organization below, or write to us through the contact form on 2earl.com.</p>'
        : '') +
      googleButton +
      (googleButton && emailForm ? '<p class="or" role="separator"><span>or</span></p>' : '') +
      emailForm +
      altMethods +
      signupLink +
      (reauth
        ? ''
        : invite
          ? '<p class="note">Sign-up is by invitation for now. Use the Google account or the address you were invited with.</p>'
          : '') +
      (reauth
        ? ''
        : '<p class="fine">By continuing, you agree to the ' +
          '<a href="https://2earl.com/terms">Terms of service</a> and acknowledge the ' +
          '<a href="https://2earl.com/privacy">Privacy policy</a>.</p>') +
      '</div>' +
      (reauth
        ? `<div class="auth-foot"><a href="${escapeHtml(returnTo ?? '/account/security')}">Cancel</a></div>`
        : `<div class="auth-foot"><a href="${escapeHtml(withReturn('/login/sso', returnTo))}">Sign in with your organization (SSO)</a></div>`) +
      '</div>',
    { passkeyScript: passkey, captchaScript: Boolean(params.captcha) && !reauth && showEmail },
  );
}

/** "Check your email": the code field, and what to do if it doesn't arrive. */
export function emailCodePage(params: {
  email: string;
  purpose: CodePurpose;
  returnTo?: string | null;
  error?: string;
  resent?: boolean;
}): string {
  const title =
    params.purpose === 'delete_account'
      ? 'Confirm deleting your account'
      : params.purpose === 'link_email' || params.purpose === 'sign_up'
        ? 'Confirm your address'
        : params.purpose === 'reset_password'
          ? 'Reset your password'
          : 'Check your email';
  const label =
    params.purpose === 'link_email'
      ? 'Add this address'
      : params.purpose === 'sign_up'
        ? 'Create my account'
        : params.purpose === 'reset_password'
          ? 'Set my new password'
          : 'Continue';
  const iconName: IconName =
    params.purpose === 'delete_account'
      ? 'trash'
      : params.purpose === 'reset_password'
        ? 'key'
        : 'mail';
  const button =
    params.purpose === 'delete_account'
      ? '<button class="button danger wide" type="submit">Delete my account</button>'
      : `<button class="button primary wide" type="submit">${label}</button>`;
  const backLink =
    params.purpose === 'link_email'
      ? '<a href="/account/security">Back to security</a>'
      : params.purpose === 'delete_account'
        ? '<a href="/account/data">Cancel</a>'
        : params.purpose === 'reset_password'
          ? `<a href="${escapeHtml(withReturn('/login/password/forgot', params.returnTo ?? null))}">Use a different address</a>`
          : params.purpose === 'sign_up'
            ? `<a href="${escapeHtml(withReturn('/signup', params.returnTo ?? null))}">Use a different address</a>`
            : `<a href="${escapeHtml(withReturn('/login', params.returnTo ?? null))}">Use a different address, or Google</a>`;
  return page(
    title,
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon(iconName)}</span>` +
      `<h1>${escapeHtml(title)}</h1>` +
      `<p class="lede">We sent a 6-digit code to <strong>${escapeHtml(params.email)}</strong>. It works for 10 minutes.</p>` +
      '</header>' +
      '<div class="auth-body">' +
      (params.resent
        ? '<p class="notice" role="status">We sent a new code. Earlier ones no longer work.</p>'
        : '') +
      '<form method="post" action="/login/email/code" class="code-form mfa-code-form">' +
      '<label class="field"><span>Code</span>' +
      `<input name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" placeholder="000 000" required autofocus${params.error ? ' aria-invalid="true" aria-describedby="code-error"' : ''}></label>` +
      (params.error
        ? `<p class="field-error" id="code-error">${escapeHtml(params.error)}</p>`
        : '') +
      button +
      '</form>' +
      '<div class="resend-row">' +
      '<p class="note">Didn’t get it? Check your spam folder — codes can take a minute.</p>' +
      '<form method="post" action="/login/email/resend"><button class="button secondary small" type="submit">Send a new code</button></form>' +
      '</div>' +
      '</div>' +
      `<footer class="auth-foot">${backLink}</footer>` +
      '</section>',
  );
}

/** The link from the email opens this; the button does the sign-in (scanners only open links). */
export function emailLinkPage(token: string, purpose: string, email?: string | null): string {
  const label =
    purpose === 'delete_account'
      ? 'Delete my account'
      : purpose === 'link_email'
        ? 'Add this address'
        : purpose === 'sign_up'
          ? 'Create my account'
          : purpose === 'reset_password'
            ? 'Set my new password'
            : 'Continue to 2earl';
  return page(
    'Continue',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon(purpose === 'delete_account' ? 'trash' : 'mail')}</span>` +
      '<h1>One more step</h1>' +
      '<p class="lede">Continue in this browser.</p>' +
      (email
        ? `<p class="auth-account"><span class="avatar avatar-xs" aria-hidden="true">${escapeHtml(initial(null, email))}</span><span translate="no">${escapeHtml(email)}</span></p>`
        : '') +
      '</header>' +
      '<div class="auth-body">' +
      '<form method="post" action="/login/email/link">' +
      `<input type="hidden" name="token" value="${escapeHtml(token)}">` +
      `<button class="button ${purpose === 'delete_account' ? 'danger' : 'primary'} wide" type="submit">${escapeHtml(label)}</button>` +
      '</form>' +
      '</div></section>',
  );
}

/** First stop after a new account is created: a name, and a nudge towards a passkey. */
export function welcomePage(params: {
  email: string | null;
  name?: string | null;
  returnTo: string | null;
}): string {
  const securityHref =
    params.returnTo && params.returnTo !== '/account' && params.returnTo !== '/'
      ? `/account/security?return_to=${encodeURIComponent(params.returnTo)}`
      : '/account/security';
  return page(
    'Welcome',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('checkCircle')}</span>` +
      '<h1>Your account is ready</h1>' +
      `<p class="lede">You signed up as <strong translate="no">${escapeHtml(params.email ?? '')}</strong>.</p>` +
      '</header>' +
      '<div class="auth-body">' +
      '<form method="post" action="/welcome" class="code-form">' +
      returnField(params.returnTo) +
      (params.name
        ? ''
        : '<label class="field"><span>Your name <span class="optional">optional, shown on your account and to people you share with</span></span>' +
          '<input name="name" type="text" autocomplete="name" maxlength="80" autofocus></label>') +
      '<button class="button primary wide" type="submit">Continue</button>' +
      '</form>' +
      '<div class="welcome-protect" aria-labelledby="protect-heading">' +
      '<h2 id="protect-heading">Protect your account</h2>' +
      '<p class="section-text">Add a passkey or an authenticator app as a second factor. Then nobody can use your account with your email alone.</p>' +
      `<a class="button secondary wide" href="${escapeHtml(securityHref)}">Add a second factor</a>` +
      '</div>' +
      '</div></section>',
  );
}

/** Changing the name shown on the account. */
export function namePage(name: string | null): string {
  return page(
    'Your name',
    pageHead(
      'Your name',
      'Shown to apps you allow and to organizations you join. Leave it empty to show only your address.',
    ) +
      '<section class="card"><div class="card-body">' +
      '<form method="post" action="/account/name" class="stack-form">' +
      '<label class="field"><span>Name</span>' +
      `<input name="name" type="text" autocomplete="name" maxlength="80" autofocus value="${escapeHtml(name ?? '')}"></label>` +
      '<div class="consent-actions"><button class="button primary" type="submit">Save name</button>' +
      '<a class="button secondary" href="/account">Cancel</a></div>' +
      '</form></div></section>',
  );
}

/** Adding an address as a way to sign in. */
export function addEmailPage(params: { error?: string; email?: string }): string {
  return page(
    'Add an email address',
    pageHead(
      'Sign in with an email address',
      'We send a code to the address to check it’s yours. After that, you can sign in with a code sent there.',
    ) +
      '<section class="card"><div class="card-body">' +
      '<form method="post" action="/account/methods/email" class="stack-form" novalidate>' +
      '<label class="field"><span>Email address</span>' +
      `<input name="email" type="email" autocomplete="email" inputmode="email" spellcheck="false" required autofocus maxlength="254" value="${escapeHtml(params.email ?? '')}"${params.error ? ' aria-invalid="true" aria-describedby="email-error"' : ''}></label>` +
      (params.error
        ? `<p class="field-error" id="email-error">${escapeHtml(params.error)}</p>`
        : '') +
      '<div class="consent-actions"><button class="button primary" type="submit">Send a code</button>' +
      '<a class="button secondary" href="/account/security">Cancel</a></div>' +
      '</form></div></section>',
  );
}

function methodsList(methods: Identity[]): string {
  const removable = methods.length > 1;
  return (
    '<ul class="methods">' +
    methods
      .map(
        (m) =>
          '<li>' +
          `<span class="method-icon">${m.provider === 'google' ? GOOGLE_G : icon('mail')}</span>` +
          `<span class="method-name">${m.provider === 'google' ? 'Google' : 'Email code'}</span>` +
          `<span class="method-what">${escapeHtml(m.email ?? '')}</span>` +
          (m.locked
            ? '<span class="method-lock">Managed by your organization</span>'
            : removable && !m.isOwner
              ? '<form method="post" action="/account/methods/remove">' +
                `<input type="hidden" name="identity" value="${escapeHtml(m.id)}">` +
                '<button class="link-button danger" type="submit">Remove</button></form>'
              : '') +
          '</li>',
      )
      .join('') +
    '</ul>'
  );
}

export function formatDate(unixSeconds: number): string {
  return new Intl.DateTimeFormat('en-GB', { dateStyle: 'long', timeZone: 'UTC' }).format(
    new Date(unixSeconds * 1000),
  );
}

function initial(name: string | null, email: string | null): string {
  const source = (name ?? email ?? '?').trim();
  const first = Array.from(source)[0] ?? '?';
  return first.toLocaleUpperCase('en');
}

/**
 * An app's or a service's icon (DESIGN §4.56), served by login from `/icons/…`; a letter when it
 * has none. Decorative: the name is always written next to it.
 */
export function appIcon(src: string, size: 'sm' | 'lg' = 'sm', extra = ''): string {
  const px = size === 'lg' ? 48 : 36;
  return `<img class="app-icon app-icon-${size}${extra ? ` ${extra}` : ''}" src="${escapeHtml(src)}" alt="" width="${String(px)}" height="${String(px)}" loading="lazy" decoding="async">`;
}

export interface ConnectedApp {
  grantId: string;
  /** For its icon (DESIGN §4.56). */
  clientId: string;
  name: string;
  /** Host of the app's Client ID Metadata Document URL, when it has one. */
  domain: string | null;
  scopes: string[];
  allowedAt: number;
}

function connectedApps(grants: ConnectedApp[]): string {
  const apps = groupApps(grants);
  if (apps.length === 0) {
    return emptyState(
      'apps',
      'No apps are connected',
      'When you allow an app to act for you, it appears here and you can disconnect it at any time.',
    );
  }
  return (
    '<ul class="apps">' +
    apps
      .map(
        (app) =>
          '<li class="app">' +
          appIcon(clientIconPath(app.clientId)) +
          '<div class="app-main">' +
          `<p class="app-name">${escapeHtml(app.name)}</p>` +
          `<p class="app-meta">${app.domain ? `${escapeHtml(app.domain)} · ` : ''}${
            app.grantIds.length > 1 &&
            formatDate(app.firstAllowedAt) !== formatDate(app.lastAllowedAt)
              ? `First allowed ${formatDate(app.firstAllowedAt)} · Last allowed ${formatDate(app.lastAllowedAt)}`
              : `Allowed on ${formatDate(app.lastAllowedAt)}`
          }</p>` +
          (app.scopes.length > 0
            ? `<ul class="app-scopes">${app.scopes.map((s) => `<li>${escapeHtml(s)}</li>`).join('')}</ul>`
            : '') +
          '</div>' +
          '<form method="post" action="/account/apps/disconnect">' +
          app.grantIds
            .map((id) => `<input type="hidden" name="grant" value="${escapeHtml(id)}">`)
            .join('') +
          `<button class="button secondary small" type="submit" aria-label="Disconnect ${escapeHtml(app.name)}">Disconnect</button>` +
          '</form>' +
          '</li>',
      )
      .join('') +
    '</ul>'
  );
}

/** Nothing here yet: what would be here, and how it gets here. */
export function emptyState(iconName: IconName, title: string, text: string, action = ''): string {
  return (
    `<div class="empty-state"><span class="empty-icon">${icon(iconName)}</span>` +
    `<p class="empty-title">${escapeHtml(title)}</p><p class="empty-text">${escapeHtml(text)}</p>${action}</div>`
  );
}

/** A page heading with its one-line explanation. */
export function pageHead(title: string, lede?: string): string {
  return (
    `<header class="page-head"><h1>${escapeHtml(title)}</h1>` +
    (lede ? `<p class="lede">${escapeHtml(lede)}</p>` : '') +
    '</header>'
  );
}

function noticeHtml(notice?: string | null): string {
  return notice ? `<p class="notice" role="status">${escapeHtml(notice)}</p>` : '';
}

/** One tile of the overview: what it is, how it stands; the whole tile leads to where it's changed. */
function glanceTile(
  iconName: IconName,
  label: string,
  value: string,
  href: string,
  action: string,
  options: { note?: string; tone?: 'alert' | 'good' | 'muted' | 'default' } = {},
): string {
  const tone = options.tone ?? 'default';
  const tileClass = tone === 'alert' ? ' tile-alert' : tone === 'good' ? ' tile-good-card' : '';
  const valueClass =
    tone === 'alert'
      ? ' glance-alert'
      : tone === 'good'
        ? ' tile-good'
        : tone === 'muted'
          ? ' tile-muted'
          : '';
  return (
    '<li class="tile glance-row">' +
    `<a class="tile-link${tileClass}" href="${href}">` +
    `<span class="tile-head"><span class="tile-icon">${icon(iconName)}</span>` +
    `<span class="tile-label">${escapeHtml(label)}</span></span>` +
    `<span class="tile-value${valueClass}">${value}</span>` +
    (options.note ? `<span class="tile-note">${escapeHtml(options.note)}</span>` : '') +
    `<span class="tile-action">${escapeHtml(action)}${icon('chevron')}</span>` +
    '</a></li>'
  );
}

/** One recommendation of the security checkup: what to do, why, and where. */
interface Advice {
  tone: 'alert' | 'wait' | 'info';
  title: string;
  why: string;
  href: string;
  action: string;
}

/**
 * The security checkup (after Google's): the account's state in one word and the things worth
 * doing, most important first. When there is nothing to do it says so and shows what is in place.
 */
function securityCheckup(advice: Advice[], done: string[]): string {
  const worst = advice.some((a) => a.tone === 'alert')
    ? 'alert'
    : advice.some((a) => a.tone === 'wait')
      ? 'wait'
      : 'good';
  const title =
    worst === 'alert'
      ? 'Your account needs a second factor'
      : advice.length === 0
        ? 'Your account is well protected'
        : advice.length === 1
          ? 'One thing would make your account safer'
          : `${String(advice.length)} things would make your account safer`;
  return (
    `<section class="card checkup checkup-${worst}" aria-labelledby="checkup-heading">` +
    '<div class="checkup-head">' +
    `<span class="checkup-mark">${icon(worst === 'good' ? 'shieldCheck' : 'shieldAlert')}</span>` +
    `<div><h2 id="checkup-heading">${escapeHtml(title)}</h2>` +
    '<p class="section-text">Security checkup: what protects your 2earl account, and what’s left to do.</p></div>' +
    '</div>' +
    (advice.length
      ? `<ul class="advice">${advice
          .map(
            (a) =>
              `<li class="advice-row advice-${a.tone}">` +
              `<span class="advice-icon">${icon(a.tone === 'info' ? 'alertCircle' : 'shieldAlert')}</span>` +
              `<span class="advice-text"><strong>${escapeHtml(a.title)}</strong><span>${escapeHtml(a.why)}</span></span>` +
              `<a class="button ${a.tone === 'alert' ? 'primary' : 'secondary'} small" href="${a.href}">${escapeHtml(a.action)}</a>` +
              '</li>',
          )
          .join('')}</ul>`
      : '') +
    (done.length
      ? `<ul class="done-list">${done.map((d) => `<li>${icon('checkCircle')}<span>${escapeHtml(d)}</span></li>`).join('')}</ul>`
      : '') +
    '</section>'
  );
}

/** The account overview: who you are, how safe the account is, and where things live. */
export function accountPage(params: {
  email: string | null;
  name: string | null;
  memberSince: number;
  apps: ConnectedApp[];
  factors: { kind: 'webauthn' | 'totp' }[];
  notice?: string;
  /** The owner sees a link to /admin. */
  isOwner?: boolean;
  methods?: Identity[];
  orgs?: OrgSummary[];
  /** The organization that manages the account (DESIGN §4.18). */
  managedBy?: string | null;
  /** Browsers signed in, this one included. */
  devices?: number;
  /** Unused recovery codes. */
  recoveryRemaining?: number;
  /** Whether this viewer may create organizations. */
  canCreateOrgs?: boolean;
  /** Whether the account has a password set. */
  hasPassword?: boolean;
}): string {
  const heading = params.name ?? 'Your account';
  const methods = params.methods ?? [];
  const orgs = params.orgs ?? [];
  const devices = params.devices ?? 1;
  const passkeys = params.factors.filter((f) => f.kind === 'webauthn').length;
  const hasTotp = params.factors.some((f) => f.kind === 'totp');
  const hasFactor = params.factors.length > 0;
  const secondFactorDetail = !hasFactor
    ? 'Not set up'
    : [
        passkeys > 0 ? `${String(passkeys)} ${passkeys === 1 ? 'passkey' : 'passkeys'}` : null,
        hasTotp ? 'Authenticator app' : null,
      ]
        .filter(Boolean)
        .join(' · ');
  const methodNames = [
    ...methods.map((m) => (m.provider === 'google' ? 'Google' : 'email code')),
    ...(params.hasPassword ? ['password'] : []),
  ];

  const advice: Advice[] = [];
  const done: string[] = [];
  if (!hasFactor) {
    advice.push({
      tone: 'alert',
      title: 'Add a second factor',
      why: 'Someone who gets into your Google account or email could get into 2earl. A passkey stops them.',
      href: '/account/security',
      action: 'Turn on',
    });
  } else {
    done.push('Second factor on');
    if (passkeys === 0) {
      advice.push({
        tone: 'wait',
        title: 'Add a passkey',
        why: 'It can’t be phished, and it signs you in in one step.',
        href: '/account/security',
        action: 'Add a passkey',
      });
    } else {
      done.push('Passkey added');
    }
    const left = params.recoveryRemaining;
    if (left !== undefined && left <= 3) {
      advice.push({
        tone: 'wait',
        title: left === 0 ? 'No recovery codes left' : 'Few recovery codes left',
        why: 'They get you in if you lose your passkey or phone. Create a new set and keep it safe.',
        href: '/account/security#recovery-heading',
        action: 'Create new codes',
      });
    } else if (left !== undefined) {
      done.push('Recovery codes ready');
    }
  }
  if (devices > 1) {
    advice.push({
      tone: 'info',
      title:
        devices === 2
          ? 'Signed in on another device'
          : `Signed in on ${String(devices - 1)} other devices`,
      why: 'Check that you know each one, and sign out the ones you don’t use.',
      href: '/account/sessions',
      action: 'Review',
    });
  }
  if (methods.length === 1 && !methods[0]?.locked && !params.hasPassword && passkeys === 0) {
    advice.push({
      tone: 'info',
      title: 'Add a second way to sign in',
      why: 'If you lose access to it, another way keeps your account reachable.',
      href: '/account/security',
      action: 'Add one',
    });
  }

  const orgList = orgs.length
    ? '<section class="card" aria-labelledby="orgs-heading">' +
      '<header class="card-head"><div><h2 id="orgs-heading">Your organizations <span class="count">' +
      String(orgs.length) +
      '</span></h2></div><a class="card-link" href="/account/orgs">All organizations</a></header>' +
      `<ul class="people card-list">${orgRows(orgs, 5)}</ul></section>`
    : '';

  return page(
    'Your account',
    noticeHtml(params.notice) +
      '<header class="identity">' +
      `<div class="badge" aria-hidden="true">${escapeHtml(initial(params.name, params.email))}</div>` +
      `<div class="identity-main"><h1>${escapeHtml(heading)}</h1><p class="identity-email" translate="no">${escapeHtml(params.email ?? '')}</p>` +
      `<p class="identity-meta">Member since ${formatDate(params.memberSince)}` +
      (methodNames.length ? ` · Signs in with ${escapeHtml(methodNames.join(' and '))}` : '') +
      '</p>' +
      (params.managedBy
        ? `<p class="identity-meta">Managed by “${escapeHtml(params.managedBy)}”: it can require its single sign-on, and deactivate or delete this account.</p>`
        : '') +
      '</div>' +
      `<a class="button secondary small" href="/account/name">${params.name ? 'Change name' : 'Add your name'}</a>` +
      '</header>' +
      securityCheckup(advice, done) +
      '<section aria-labelledby="glance-heading">' +
      '<h2 id="glance-heading" class="visually-hidden">At a glance</h2>' +
      '<ul class="tiles">' +
      glanceTile(
        hasFactor ? 'shieldCheck' : 'shieldAlert',
        'Second factor',
        hasFactor ? 'On' : 'Off',
        '/account/security',
        hasFactor ? 'Manage' : 'Turn on',
        { note: secondFactorDetail, tone: hasFactor ? 'good' : 'alert' },
      ) +
      glanceTile('monitor', 'Devices', String(devices), '/account/sessions', 'Review', {
        note: devices === 1 ? 'This device only' : 'Browsers signed in',
      }) +
      glanceTile('apps', 'Connected apps', String(params.apps.length), '/account/apps', 'Review', {
        note:
          params.apps.length === 0
            ? 'None connected'
            : params.apps.length === 1
              ? 'Active app'
              : 'Active apps',
        tone: params.apps.length === 0 ? 'muted' : 'default',
      }) +
      glanceTile(
        'building',
        'Organizations',
        String(orgs.length),
        '/account/orgs',
        orgs.length === 0 ? (params.canCreateOrgs ? 'Create one' : 'View') : 'Manage',
        {
          note: orgs.length === 0 ? 'None yet' : orgs.length === 1 ? 'Workspace' : 'Workspaces',
          tone: orgs.length === 0 ? 'muted' : 'default',
        },
      ) +
      '</ul>' +
      '</section>' +
      orgList,
  );
}

/** The apps the account allowed to act for it. */
export function appsPage(params: { apps: ConnectedApp[]; notice?: string | null }): string {
  return page(
    'Connected apps',
    noticeHtml(params.notice) +
      pageHead(
        'Connected apps',
        'Apps you allowed to act for you. Disconnecting one ends its access within about a minute.',
      ) +
      `<section class="card"><div class="card-body">${connectedApps(params.apps)}</div></section>`,
  );
}

/** The organizations the account belongs to. */
export function orgsPage(params: {
  orgs: OrgSummary[];
  notice?: string | null;
  canCreate?: boolean;
  setup?: SetupOffer[];
}): string {
  return page(
    'Organizations',
    noticeHtml(params.notice) +
      pageHead(
        'Organizations',
        'Teams you belong to. Everyone keeps their own account; an organization shows who belongs to it and with which role.',
      ) +
      organizationsSection(params.orgs, {
        canCreate: params.canCreate ?? false,
        setup: params.setup ?? [],
      }),
  );
}

/** Download a copy, or delete the account. */
export function dataPage(params: { managedBy?: string | null } = {}): string {
  return page(
    'Your data',
    pageHead('Your data', 'Everything your account holds is yours to take with you or to delete.') +
      '<section class="card" aria-labelledby="export-heading">' +
      `<header class="card-head"><span class="card-icon">${icon('download')}</span><div><h2 id="export-heading">Download a copy</h2>` +
      '<p class="section-text">One JSON file with your profile, sign-in methods, devices, connected apps, organizations and security events, and what 2earl services hold about you.</p></div></header>' +
      '<footer class="card-foot"><a class="button secondary" href="/account/export" download>Download your data</a></footer>' +
      '</section>' +
      '<section class="card danger-zone" aria-labelledby="delete-heading">' +
      `<header class="card-head"><span class="card-icon">${icon('trash')}</span><div><h2 id="delete-heading">Delete your account</h2>` +
      (params.managedBy
        ? `<p class="section-text">This account is managed by “${escapeHtml(params.managedBy)}”. Ask an owner there to delete it.</p></div></header>`
        : '<p class="section-text">Your account and everything it holds are deleted, here and in every 2earl service. You’ll confirm it on the next page.</p></div></header>' +
          '<footer class="card-foot"><a class="button danger-outline" href="/account/delete">Delete account…</a></footer>') +
      '</section>',
  );
}

const METHOD_LABEL: Record<string, string> = {
  google: 'Google',
  email: 'an email code',
  password: 'a password',
  passkey: 'a passkey',
  saml: 'your organization’s sign-in (SSO)',
  oidc: 'your organization’s sign-in (SSO)',
};

/** "5 minutes ago", "3 days ago": for when a device was last used. */
export function ago(now: number, then: number): string {
  const seconds = Math.max(0, now - then);
  if (seconds < 120) return 'Active now';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `Active ${String(minutes)} minutes ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `Active ${String(hours)} hour${hours === 1 ? '' : 's'} ago`;
  const days = Math.floor(hours / 24);
  return `Active ${String(days)} day${days === 1 ? '' : 's'} ago`;
}

/** Signed-in devices (DESIGN §7): what each is, when it was used, and a way to sign it out. */
export function sessionsPage(params: {
  sessions: DeviceSession[];
  now: number;
  notice?: string | null;
}): string {
  const others = params.sessions.filter((s) => !s.current);
  const mobile = (device: string | null) => /iPhone|iPad|Android|Mobile/i.test(device ?? '');
  const items = params.sessions
    .map(
      (s) =>
        '<li class="app device-row">' +
        `<span class="row-icon">${icon(mobile(s.device) ? 'phone' : 'monitor')}</span>` +
        '<div class="app-main">' +
        `<p class="app-name">${escapeHtml(s.device ?? 'Unknown device')}${s.current ? ' <span class="chip chip-good">This device</span>' : ''}</p>` +
        `<p class="app-meta">${escapeHtml(ago(params.now, s.lastSeenAt))} · Signed in ${formatDate(s.createdAt)}${s.method ? ` with ${escapeHtml(METHOD_LABEL[s.method] ?? s.method)}` : ''}</p>` +
        '</div>' +
        (s.current
          ? ''
          : '<form method="post" action="/account/sessions/end">' +
            `<input type="hidden" name="session" value="${escapeHtml(s.ref)}">` +
            '<button class="button secondary small" type="submit">Sign out</button></form>') +
        '</li>',
    )
    .join('');
  return page(
    'Signed-in devices',
    (params.notice ? `<p class="notice" role="status">${escapeHtml(params.notice)}</p>` : '') +
      pageHead(
        'Signed-in devices',
        'Every browser where your 2earl account is signed in. If you don’t recognise one, sign it out, then check how you sign in and add a second factor.',
      ) +
      '<section class="card" aria-labelledby="devices-heading">' +
      `<header class="card-head"><span class="card-icon">${icon('monitor')}</span><div><h2 id="devices-heading">Devices <span class="count">${String(params.sessions.length)}</span></h2></div>` +
      (others.length > 0
        ? '<form method="post" action="/account/sessions/end-others">' +
          '<button class="button danger small" type="submit">Sign out all other devices</button></form>'
        : '') +
      '</header>' +
      `<div class="card-body"><ul class="apps">${items}</ul></div>` +
      (others.length === 0
        ? '<footer class="card-foot"><p class="note">This is the only device signed in.</p></footer>'
        : '') +
      '</section>' +
      '<p class="fine">Signing out a device doesn’t disconnect apps: they keep their access until you disconnect them under <a href="/account/apps">Connected apps</a>.</p>',
  );
}

/** Device sign-in (DESIGN §4.13): the person enters the code their device shows. */
export function devicePage(params: {
  userCode: string;
  error?: string;
  account?: string | null;
}): string {
  return page(
    'Sign in on a device',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('monitor')}</span>` +
      '<h1>Sign in on a device</h1>' +
      '<p class="lede">Enter the code your device shows, for example the 2earl command-line tool in your terminal.</p>' +
      (params.account
        ? `<p class="auth-account"><span class="avatar avatar-xs" aria-hidden="true">${escapeHtml(initial(null, params.account))}</span><span translate="no">${escapeHtml(params.account)}</span></p>`
        : '') +
      '</header>' +
      '<div class="auth-body">' +
      '<form method="post" action="/device" class="stack-form mfa-code-form">' +
      '<label class="field"><span>Code</span>' +
      `<input name="user_code" type="text" required autofocus maxlength="20" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" placeholder="BCDF-GHJK" value="${escapeHtml(params.userCode)}"${params.error ? ' aria-invalid="true" aria-describedby="device-error"' : ''}></label>` +
      (params.error
        ? `<p class="field-error" id="device-error">${escapeHtml(params.error)}</p>`
        : '') +
      '<button class="button primary wide" type="submit">Continue</button></form>' +
      '<p class="warning auth-alert">Only continue if you started this yourself, on a device in front of you. 2earl never asks you for this code by email, chat or phone.</p>' +
      '</div>' +
      (params.account
        ? '<footer class="auth-foot">' +
          '<form method="post" action="/logout" class="auth-signout"><span>Wrong account?</span><button class="link-button" type="submit">Sign out</button></form>' +
          '</footer>'
        : '') +
      '</section>',
  );
}

export function deviceDonePage(result: 'approved' | 'denied' | 'expired'): string {
  const texts: Record<typeof result, [string, string, IconName]> = {
    approved: [
      'Your device is signed in',
      'Go back to your device: it continues on its own in a few seconds. You can close this page.',
      'checkCircle',
    ],
    denied: [
      'Nothing was approved',
      'Your device stays signed out. You can close this page.',
      'shieldAlert',
    ],
    expired: [
      'This request has expired',
      'Start again on your device to get a new code.',
      'alertCircle',
    ],
  };
  const text = texts[result];
  return page(
    text[0],
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon(text[2])}</span>` +
      `<h1>${text[0]}</h1><p class="lede">${text[1]}</p>` +
      '</header>' +
      '<div class="auth-body">' +
      '<a class="button primary wide" href="/account">Go to your account</a>' +
      '</div></section>',
  );
}

/**
 * The one sign-out screen (DESIGN §4.11), for login itself and for every app: only the app that
 * asked, every 2earl app in this browser, or everywhere. `query` is the app's RP-Initiated Logout
 * request when an app sent the person here; without it, login's own sign-out.
 */
export function signOutPage(params: {
  appName: string | null;
  /** The app's logout request (RP-Initiated Logout), or null for login's own sign-out. */
  query: string | null;
  /** The account's other active sessions (other browsers and devices). */
  others: number;
  account: string | null;
}): string {
  const fromApp = params.query !== null;
  const app = params.appName ? escapeHtml(params.appName) : null;
  const choice = (value: string, title: string, text: string, checked = false) =>
    `<label class="confirm signout-choice"><input type="radio" name="decision" value="${value}"${checked ? ' checked' : ''}>` +
    `<span><strong>${title}</strong><span class="hint">${text}</span></span></label>`;
  const elsewhere =
    params.others === 0
      ? 'Every browser and device where you’re signed in to 2earl, and every 2earl app there.'
      : params.others === 1
        ? 'This browser and 1 other browser or device, and every 2earl app on them.'
        : `This browser and ${String(params.others)} other browsers or devices, and every 2earl app on them.`;
  const choices =
    (fromApp
      ? choice(
          'app',
          app ? `Only ${app}` : 'Only this app',
          'You stay signed in to 2earl and to its other apps in this browser.',
        )
      : '') +
    choice(
      'browser',
      'All 2earl apps in this browser',
      'Signs you out of 2earl and of every 2earl app you use in this browser.',
      true,
    ) +
    choice('everywhere', 'Everywhere', elsewhere);
  const lede = fromApp
    ? app
      ? `You signed out of ${app}. Do you want to sign out of more?`
      : 'You signed out of an app. Do you want to sign out of more?'
    : 'Choose where to sign out.';
  return page(
    'Sign out',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('signOut')}</span>` +
      '<h1>Sign out</h1>' +
      `<p class="lede">${lede}</p>` +
      (params.account
        ? `<p class="auth-account"><span class="avatar avatar-xs" aria-hidden="true">${escapeHtml(initial(null, params.account))}</span><span translate="no">${escapeHtml(params.account)}</span></p>`
        : '') +
      '</header>' +
      '<div class="auth-body">' +
      `<form method="post" action="${fromApp ? '/oidc/logout' : '/logout'}">` +
      (fromApp
        ? `<input type="hidden" name="query" value="${escapeHtml(params.query ?? '')}">`
        : '') +
      `<fieldset class="choices"><legend class="visually-hidden">Sign out of</legend>${choices}</fieldset>` +
      '<p class="hint">Apps you connected yourself, such as assistants and the command line, keep their access. Manage them under Connected apps.</p>' +
      '<div class="consent-actions">' +
      '<button class="button primary" type="submit">Sign out</button>' +
      (fromApp ? '' : '<a class="button secondary" href="/account">Cancel</a>') +
      '</div></form>' +
      '</div></section>',
  );
}

export function signedOutPage(): string {
  return page(
    'Signed out',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('signOut')}</span>` +
      '<h1>You’re signed out</h1>' +
      '<p class="lede">Your 2earl account is signed out in this browser.</p>' +
      '</header>' +
      '<div class="auth-body">' +
      '<a class="button primary wide" href="/">Sign in again</a>' +
      '</div></section>',
  );
}

/** Everything the consent page shows comes from the library's validated description. */
export interface ConsentView {
  handle: string;
  /** The scopes offered on this page, signed and bound to the handle (app.ts offeredScopesMac). */
  offeredMac: string;
  /** OpenID Connect `nonce`, carried to the approval and bound to the handle (app.ts nonceMac). */
  nonce?: { value: string; mac: string } | null;
  /** The organization the app asks to act for, bound to the handle (app.ts orgMac). */
  organization?: { value: string; name: string; mac: string } | null;
  clientName: string;
  /** For the app's icon (DESIGN §4.56). */
  clientId: string;
  /** The service the access is for, for its icon; null for login's own (OpenID Connect). */
  serviceId: string | null;
  /** The account that is allowing it (shown so someone signed in as the wrong person notices). */
  account?: string | null;
  /** Verified domain of a CIMD client; absent for a pre-registered or self-registered client. */
  clientDomain: string | null;
  /** Owner-marked as trusted (trusted_clients table). */
  trusted: boolean;
  redirectHost: string;
  redirectIsLoopback: boolean;
  resource: string;
  /** Requested scopes this server can grant, with their labels. */
  scopes: { scope: string; label: string }[];
  /** Requested scopes this server does not grant. */
  unavailable: string[];
}

export function consentPage(view: ConsentView): string {
  const name = escapeHtml(view.clientName);
  const origin = view.clientDomain
    ? `<p class="consent-origin"><span>Published by <strong translate="no">${escapeHtml(view.clientDomain)}</strong></span>${
        view.trusted
          ? ` <span class="chip chip-good">${icon('check')}<span>Verified by 2earl</span></span>`
          : ''
      }</p>`
    : `<p class="consent-origin consent-unverified">${icon('alertCircle')}<span>This app named itself. 2earl has not verified who runs it.</span></p>`;
  const loopback = view.redirectIsLoopback
    ? `<div class="consent-callout" role="note">${icon('alertCircle')}<p>Access will be sent to an app on your own computer. Continue only if you just started signing in from that app.</p></div>`
    : '';
  const scopes =
    view.scopes.length > 0
      ? '<fieldset class="scopes"><legend>It will be able to</legend><div class="scope-list">' +
        view.scopes
          .map(({ scope, label }) =>
            // Signing in is what an OpenID Connect app is for: `openid` can't be unticked.
            scope === 'openid'
              ? '<label class="scope scope-required"><input type="checkbox" checked disabled><input type="hidden" name="scope" value="openid">' +
                `<span class="scope-text">${escapeHtml(label)}</span><span class="chip chip-muted">Required</span></label>`
              : `<label class="scope"><input type="checkbox" name="scope" value="${escapeHtml(scope)}" checked>` +
                `<span class="scope-text">${escapeHtml(label)}</span></label>`,
          )
          .join('') +
        '</div></fieldset>'
      : '<p class="consent-empty">It is asking only to know that you have a 2earl account.</p>';
  const unavailable =
    view.unavailable.length > 0
      ? `<p class="note">It also asked for permissions 2earl doesn’t grant: ${view.unavailable
          .map((s) => `<code>${escapeHtml(s)}</code>`)
          .join(', ')}. They will not be given.</p>`
      : '';

  return page(
    `Allow ${view.clientName}?`,
    '<section class="auth-card consent-card" aria-labelledby="consent-heading">' +
      '<header class="auth-head consent-head">' +
      '<div class="consent-pair" aria-hidden="true">' +
      appIcon(clientIconPath(view.clientId), 'lg', 'consent-app') +
      `<span class="consent-link">${icon('link')}</span>` +
      `<span class="consent-mark">${mark()}</span>` +
      '</div>' +
      `<h1 id="consent-heading">Allow <span class="client">${name}</span> to use your 2earl account?</h1>` +
      origin +
      '</header>' +
      (view.account
        ? '<div class="consent-account">' +
          `<span class="avatar avatar-xs" aria-hidden="true">${escapeHtml(initial(null, view.account))}</span>` +
          `<span class="consent-account-who">Signed in as <strong translate="no">${escapeHtml(view.account)}</strong></span>` +
          '<form method="post" action="/logout"><button class="link-button" type="submit">Not you? Sign out</button></form>' +
          '</div>'
        : '') +
      '<form method="post" action="/authorize" class="consent-form">' +
      `<input type="hidden" name="handle" value="${escapeHtml(view.handle)}">` +
      `<input type="hidden" name="offered" value="${escapeHtml(view.scopes.map((s) => s.scope).join(' '))}">` +
      `<input type="hidden" name="offered_mac" value="${escapeHtml(view.offeredMac)}">` +
      (view.nonce
        ? `<input type="hidden" name="nonce" value="${escapeHtml(view.nonce.value)}">` +
          `<input type="hidden" name="nonce_mac" value="${escapeHtml(view.nonce.mac)}">`
        : '') +
      (view.organization
        ? `<input type="hidden" name="organization" value="${escapeHtml(view.organization.value)}">` +
          `<input type="hidden" name="organization_mac" value="${escapeHtml(view.organization.mac)}">`
        : '') +
      '<div class="auth-body">' +
      '<dl class="consent-summary">' +
      `<div class="consent-fact"><dt>Sends access to</dt><dd><code translate="no">${escapeHtml(view.redirectHost)}</code></dd></div>` +
      `<div class="consent-fact"><dt>For</dt><dd>${view.serviceId ? `<span class="consent-service">${appIcon(serviceIconPath(view.serviceId), 'sm', 'app-icon-xs')}<span>${escapeHtml(view.resource)}</span></span>` : escapeHtml(view.resource)}</dd></div>` +
      (view.organization
        ? `<div class="consent-fact"><dt>On behalf of</dt><dd><span translate="no">${escapeHtml(view.organization.name)}</span>, your organization</dd></div>`
        : '') +
      '</dl>' +
      loopback +
      scopes +
      unavailable +
      '<label class="remember"><input type="checkbox" name="remember" value="on"><span>Don’t ask again for this app for 30 days</span></label>' +
      '</div>' +
      '<footer class="auth-foot consent-footer">' +
      '<div class="consent-actions">' +
      '<button class="button primary" type="submit" name="decision" value="approve">Allow</button>' +
      '<button class="button secondary" type="submit" name="decision" value="deny">Deny</button>' +
      '</div>' +
      '</footer>' +
      '</form>' +
      '</section>' +
      '<p class="auth-caption">You can disconnect this app at any time in your account.</p>',
  );
}

export function deleteAccountPage(params: {
  email: string | null;
  appCount: number;
  invited: boolean;
  /** How the user can confirm: the account's methods. Defaults to Google. */
  confirmWith?: { google: boolean; email: string | null };
  /** Organizations the account alone owns (DESIGN §4.14). */
  organizations?: OwnershipPlan;
}): string {
  const confirmWith = params.confirmWith ?? { google: true, email: null };
  const orgs = params.organizations ?? { passed: [], deleted: [] };
  const apps =
    params.appCount === 0
      ? 'Connected apps: none right now'
      : `Access for your ${params.appCount === 1 ? 'connected app' : `${String(params.appCount)} connected apps`}`;
  return page(
    'Delete your account',
    pageHead(
      'Delete your 2earl account',
      `Your account is deleted as soon as you confirm ${confirmWith.google ? 'with Google' : 'with a code we email you'}. It can’t be restored.`,
    ) +
      '<section class="card"><div class="card-body">' +
      '<div class="ledger">' +
      '<section aria-labelledby="deleted-heading">' +
      '<h2 id="deleted-heading">Deleted now</h2>' +
      '<ul>' +
      `<li>Your name and email address${params.email ? ` (${escapeHtml(params.email)})` : ''}, and how you sign in</li>` +
      `<li>${escapeHtml(apps)}</li>` +
      '<li>Every signed-in browser, including this one</li>' +
      orgs.deleted
        .map((o) => `<li>The organization “${escapeHtml(o.name)}”, which has no other members</li>`)
        .join('') +
      orgs.passed
        .map(
          (o) =>
            `<li>Your ownership of “${escapeHtml(o.name)}”: ${escapeHtml(o.toLabel ?? 'the next member')} becomes its owner</li>`,
        )
        .join('') +
      (params.invited
        ? '<li>Your invitation. While sign-up is closed, signing in again needs a new one</li>'
        : '') +
      '</ul>' +
      '</section>' +
      '<section aria-labelledby="kept-heading">' +
      '<h2 id="kept-heading">Kept for a limited time</h2>' +
      '<ul>' +
      '<li>Security log entries, for up to 90 days, no longer linked to your name or email</li>' +
      '<li>Database backups, for up to 30 days, used only to recover from failures</li>' +
      '</ul>' +
      '</section>' +
      '</div>' +
      '<p class="note">Want a copy first? <a href="/account/export" download>Download your data</a>.</p>' +
      '<form method="post" action="/account/delete" class="delete-form">' +
      '<label class="confirm"><input type="checkbox" name="confirm" value="on" required>' +
      '<span>I understand my account and connected apps can’t be restored.</span></label>' +
      '<div class="consent-actions">' +
      (confirmWith.google
        ? '<button class="button danger" type="submit" name="method" value="google">Confirm with Google</button>'
        : '') +
      (confirmWith.email
        ? `<button class="button ${confirmWith.google ? 'secondary' : 'danger'}" type="submit" name="method" value="email">Confirm with an email code</button>`
        : '') +
      '<a class="button secondary" href="/account/data">Keep account</a>' +
      '</div>' +
      '</form>' +
      (confirmWith.google
        ? '<p class="fine">Google will ask you to choose your account. Choose the one you sign in to 2earl with.</p>'
        : '') +
      '</div></section>',
  );
}

export function accountDeletedPage(): string {
  return page(
    'Account deleted',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('checkCircle')}</span>` +
      '<h1>Your account is deleted</h1>' +
      '<p class="lede">Your 2earl account and its sessions are gone, and connected apps no longer have access.</p>' +
      '</header>' +
      '<div class="auth-body">' +
      '<p class="note">If you signed in with Google, Google still lists 2earl among the apps you signed in to. You can remove it in your Google Account under Security → Your connections to third-party apps &amp; services.</p>' +
      '<a class="button secondary wide" href="https://2earl.com">Go to 2earl.com</a>' +
      '</div></section>',
  );
}

// ---- Second factor (DESIGN §4.7) ---------------------------------------------------------------

export interface FactorView {
  id: string;
  kind: 'webauthn' | 'totp';
  label: string;
  createdAt: number;
  lastUsedAt: number | null;
  provider?: PasskeyProvider | null;
}

function factorRow(factor: FactorView, locked = false): string {
  const used = factor.lastUsedAt ? ` · Last used ${formatDate(factor.lastUsedAt)}` : '';
  // Under its own heading, the authenticator app needs no name of its own.
  const name = factor.kind === 'totp' ? 'Turned on' : factor.label;
  // Where the passkey lives, unless its name already says so.
  const where =
    factor.provider && factor.provider !== 'other' && PROVIDER_NAMES[factor.provider] !== name
      ? `${PROVIDER_NAMES[factor.provider]} · `
      : '';
  return (
    '<li class="app">' +
    '<div class="app-main">' +
    `<p class="app-name">${escapeHtml(name)}</p>` +
    `<p class="app-meta">${where}Added ${formatDate(factor.createdAt)}${used}</p>` +
    '</div>' +
    (locked
      ? '<span class="chip chip-muted">Required</span>'
      : '<form method="post" action="/account/security/factors/remove">' +
        `<input type="hidden" name="factor" value="${escapeHtml(factor.id)}">` +
        `<button class="button secondary small" type="submit" aria-label="Remove ${escapeHtml(factor.label)}">Remove</button>` +
        '</form>') +
    '</li>'
  );
}

export interface SecurityEvent {
  at: number;
  event: string;
  ipPrefix: string | null;
  method: string | null;
  client: string | null;
}

const SECURITY_EVENT: Record<string, (e: SecurityEvent) => string> = {
  'login.succeeded': (e) =>
    e.method && METHOD_LABEL[e.method]
      ? `Signed in with ${METHOD_LABEL[e.method] ?? ''}`
      : 'Signed in',
  'identity.added': () => 'Added a way to sign in',
  'identity.removed': () => 'Removed a way to sign in',
  'mfa.enrolled': () => 'Added a second factor',
  'mfa.removed': () => 'Removed a second factor',
  'mfa.recovery_codes_created': () => 'Created new recovery codes',
  'mfa.recovery_code_used': () => 'Used a recovery code',
  'mfa.locked': () => 'Second factor locked after too many wrong codes',
  'consent.approved': (e) => (e.client ? `Allowed ${e.client}` : 'Allowed an app'),
  'grant.revoked': (e) => (e.client ? `Disconnected ${e.client}` : 'Disconnected an app'),
  'device.approved': () => 'Signed in a device with a code',
  'session.ended': () => 'Signed out a device',
  logout: () => 'Signed out',
  'account.exported': () => 'Downloaded your data',
};

/** The events a person reviews to spot something they didn't do. */
export const SECURITY_EVENTS = Object.keys(SECURITY_EVENT);

function recentActivity(events: SecurityEvent[]): string {
  const rows = events
    .map((e) => {
      const what = SECURITY_EVENT[e.event]?.(e) ?? e.event;
      const where = e.ipPrefix ? ` · from ${e.ipPrefix.replace(/\.0\/24$|::\/48$/, '…')}` : '';
      return (
        '<li class="activity-row">' +
        `<time datetime="${new Date(e.at * 1000).toISOString()}">${escapeHtml(formatDateTime(e.at))}</time>` +
        `<p><span>${escapeHtml(what)}</span><span class="activity-where">${escapeHtml(where)}</span></p>` +
        '</li>'
      );
    })
    .join('');
  return (
    '<section class="card" aria-labelledby="activity-heading">' +
    `<header class="card-head"><span class="card-icon">${icon('activity')}</span><div><h2 id="activity-heading">Recent activity</h2>` +
    '<p class="section-text">The last 30 days. If you see something you didn’t do, sign out the device under <a href="/account/sessions">Devices</a>, then add a second factor.</p></div></header>' +
    `<div class="card-body">${rows ? `<ol class="activity">${rows}</ol>` : '<p class="empty">Nothing yet.</p>'}</div>` +
    '</section>'
  );
}

/** "13 Nov 2026, 06:07 UTC". */
export function formatDateTime(unixSeconds: number): string {
  return `${new Intl.DateTimeFormat('en-GB', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'UTC',
  }).format(new Date(unixSeconds * 1000))} UTC`;
}

export function securityPage(params: {
  factors: FactorView[];
  /** How the account signs in (not shown while a first factor must be added). */
  methods?: Identity[];
  /** Email and password (DESIGN §4.46): null when that way in is off. */
  password?: { set: boolean } | null;
  hasGoogle?: boolean;
  /** The account's recent security events, newest first. */
  activity?: SecurityEvent[];
  /** Browsers the account has signed in from (DESIGN §4.50), and which one this is. */
  browsers?: { list: KnownDevice[]; current: string | null; now: number };
  recoveryRemaining: number;
  mfaRequired: boolean;
  /** The account can't be used until a factor is added (MFA_REQUIRED, an organization's rules). */
  mustEnrol: boolean;
  /** Why, in words. */
  enrolReason?: string;
  /** Where to continue after the first factor is set up. */
  next: string;
  notice?: string;
  error?: string;
}): string {
  const next = escapeHtml(params.next);
  const passkeys = params.factors.filter((f) => f.kind === 'webauthn');
  const totp = params.factors.find((f) => f.kind === 'totp');
  const hasFactor = params.factors.length > 0;
  const lastFactorLocked = params.mfaRequired && params.factors.length === 1;

  const passkeyList = `<ul class="apps">${passkeys.map((f) => factorRow(f, lastFactorLocked)).join('')}</ul>`;

  const chip = (text: string, tone: 'good' | 'wait' | 'alert' | 'muted') =>
    `<span class="chip chip-${tone}">${escapeHtml(text)}</span>`;
  const head = (iconName: IconName, id: string, title: string, status: string, text?: string) =>
    `<header class="card-head"><span class="card-icon">${icon(iconName)}</span><div><h2 id="${id}">${title}</h2>` +
    (text ? `<p class="section-text">${text}</p>` : '') +
    `</div>${status}</header>`;

  return page(
    'Security',
    (params.mustEnrol
      ? `<p class="warning" role="status">${escapeHtml(params.enrolReason ?? '2earl requires a second factor. Add one to continue to your account.')}</p>`
      : '') +
      (params.notice ? `<p class="notice" role="status">${escapeHtml(params.notice)}</p>` : '') +
      (params.error ? `<p class="warning" role="alert">${escapeHtml(params.error)}</p>` : '') +
      (params.methods && !params.mustEnrol
        ? pageHead(
            'Sign-in & security',
            'How you get into your account, and what stops anyone else from doing so.',
          ) +
          '<section class="card" aria-labelledby="methods-heading">' +
          head(
            'key',
            'methods-heading',
            'How you sign in',
            chip(
              `${String(params.methods.length)} ${params.methods.length === 1 ? 'way' : 'ways'}`,
              'muted',
            ),
          ) +
          `<div class="card-body">${methodsList(params.methods)}` +
          (params.password?.set
            ? '<p class="section-text">You can also sign in with your email address and your password.</p>'
            : '') +
          '</div>' +
          '<footer class="card-foot">' +
          (params.methods.some((m) => m.provider === 'google')
            ? ''
            : '<form method="post" action="/account/methods/google"><button class="button secondary small" type="submit">Add Google</button></form>') +
          '<a class="button secondary small" href="/account/methods/email">Add an email address</a>' +
          (params.password
            ? `<a class="button secondary small" href="/account/security/password">${params.password.set ? 'Change password' : 'Add a password'}</a>`
            : '') +
          '</footer>' +
          '</section>' +
          '<h2 class="group-title">Second factor ' +
          (hasFactor ? chip('On', 'good') : chip('Off', 'alert')) +
          '</h2>'
        : '<h1>Second factor</h1>') +
      '<p class="lede">After signing in with Google or an email code, you confirm it’s you with something only you have. ' +
      'Someone who gets into your Google account or email still can’t get into 2earl.</p>' +
      '<section class="card" aria-labelledby="passkeys-heading">' +
      head(
        'passkey',
        'passkeys-heading',
        'Passkeys <span class="tag">Recommended</span>',
        passkeys.length
          ? chip(`${String(passkeys.length)} added`, 'good')
          : chip('None yet', 'muted'),
        'Your fingerprint, face, screen lock or a security key. Passkeys only work on login.2earl.com, so they can’t be phished. A passkey also signs you in on its own, in one step.',
      ) +
      `<div class="card-body">${passkeys.length > 0 ? passkeyList : ''}` +
      '<div class="add-passkey">' +
      '<label class="field"><span>Name (optional)</span>' +
      '<input id="passkey-label" type="text" maxlength="60" autocomplete="off" placeholder="e.g. MacBook, YubiKey"></label>' +
      `<button class="button primary" type="button" data-passkey="register" data-status="passkey-status" data-label="passkey-label" data-next="${next}" hidden>Add a passkey</button>` +
      // The browser chooses where a passkey is saved; the list says where each one went.
      '<p class="note passkey-note">Your browser chooses where it’s saved: iCloud Keychain in Safari, usually Google Password Manager in Chrome. The list shows where each passkey is.</p>' +
      '<noscript><p class="note">Adding a passkey needs JavaScript.</p></noscript>' +
      '<p class="field-status" id="passkey-status" role="alert"></p>' +
      '</div></div>' +
      '</section>' +
      '<section class="card" aria-labelledby="totp-heading">' +
      head(
        'phone',
        'totp-heading',
        'Authenticator app',
        totp ? chip('On', 'good') : chip('Off', 'muted'),
        totp
          ? undefined
          : 'Six-digit codes from an app such as Google Authenticator, Microsoft Authenticator, 1Password or Aegis.',
      ) +
      (totp
        ? `<div class="card-body"><ul class="apps">${factorRow(totp, lastFactorLocked)}</ul></div>`
        : `<footer class="card-foot"><a class="button secondary small" href="/account/security/totp?return_to=${encodeURIComponent(params.next)}">Set up an authenticator app</a></footer>`) +
      '</section>' +
      '<section class="card" aria-labelledby="recovery-heading">' +
      head(
        'lifebuoy',
        'recovery-heading',
        'Recovery codes',
        hasFactor
          ? chip(
              `${String(params.recoveryRemaining)} of 10 left`,
              params.recoveryRemaining > 3 ? 'good' : 'wait',
            )
          : '',
        hasFactor
          ? `${String(params.recoveryRemaining)} of 10 unused. Use one if you can’t use your passkey or app. Creating new codes replaces the old ones.`
          : 'Created when you add your first passkey or app.',
      ) +
      (hasFactor
        ? '<footer class="card-foot"><details class="confirm-delete inline-confirm"><summary>Create new codes…</summary>' +
          '<form method="post" action="/account/security/recovery-codes">' +
          '<p class="section-text">Your current recovery codes will stop working immediately.</p>' +
          '<button class="button secondary small" type="submit">Create new codes</button></form></details></footer>'
        : '') +
      '</section>' +
      (lastFactorLocked
        ? '<p class="fine">2earl requires a second factor, so your only one can’t be removed. Add another first.</p>'
        : '') +
      '<p class="fine">Adding or removing a factor asks for your second factor again if you last used it more than 5 minutes ago.</p>' +
      (params.browsers && params.browsers.list.length > 0 ? browsersCard(params.browsers) : '') +
      (params.activity ? recentActivity(params.activity) : '') +
      (params.mustEnrol
        ? '<div class="actions"><form method="post" action="/logout"><button class="button secondary" type="submit">Sign out</button></form></div>'
        : params.methods
          ? ''
          : '<div class="actions"><a class="button secondary" href="/account">Back to your account</a></div>'),
    { passkeyScript: true },
  );
}

/**
 * Browsers the account signed in from (DESIGN §4.50): a new one is emailed about; one can be
 * remembered for the second factor. Forgetting one makes its next sign-in new again.
 */
function browsersCard(b: { list: KnownDevice[]; current: string | null; now: number }): string {
  const items = b.list
    .map((d) => {
      const trusted = d.trustedUntil !== null && d.trustedUntil > b.now;
      return (
        '<li class="app">' +
        `<div class="app-main"><p class="app-name">${escapeHtml(d.label ?? 'A browser')}` +
        (d.hash === b.current ? ' <span class="chip chip-good">This browser</span>' : '') +
        (trusted ? ' <span class="chip chip-wait">Skips the second factor</span>' : '') +
        '</p>' +
        `<p class="app-meta">${
          trusted && d.trustedUntil
            ? `Last signed in ${formatDateTime(d.lastSeenAt)} · first ${formatDateTime(d.firstSeenAt)} · remembered until ${formatDateTime(d.trustedUntil)}`
            : `Last signed in ${formatDateTime(d.lastSeenAt)} · first ${formatDateTime(d.firstSeenAt)}`
        }</p></div>` +
        '<form method="post" action="/account/browsers/forget">' +
        `<input type="hidden" name="device" value="${escapeHtml(d.hash)}">` +
        '<button class="button secondary small" type="submit">Forget</button></form>' +
        '</li>'
      );
    })
    .join('');
  return (
    '<section class="card" aria-labelledby="browsers-heading">' +
    `<header class="card-head"><span class="card-icon">${icon('monitor')}</span><div><h2 id="browsers-heading">Browsers you signed in from <span class="count">${String(b.list.length)}</span></h2>` +
    '<p class="card-sub">We email you when a new one signs in.</p></div>' +
    '<form method="post" action="/account/browsers/forget"><input type="hidden" name="device" value="all">' +
    '<button class="button secondary small" type="submit">Forget all</button></form></header>' +
    `<div class="card-body"><ul class="apps">${items}</ul></div></section>`
  );
}

/** Groups a base32 secret in fours, as authenticator apps display them. */
function groupSecret(secret: string): string {
  return secret.replace(/(.{4})(?=.)/g, '$1 ');
}

export function totpSetupPage(params: {
  qrSvg: string;
  secret: string;
  next: string;
  error?: string;
}): string {
  return page(
    'Set up an authenticator app',
    '<section class="auth-card mfa-card" aria-labelledby="totp-setup-heading">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('phone')}</span>` +
      '<h1 id="totp-setup-heading">Set up an authenticator app</h1>' +
      '<p class="lede">Scan this code with your authenticator app. It adds 2earl and starts showing six-digit codes.</p>' +
      '</header>' +
      '<div class="auth-body">' +
      (params.error
        ? `<div class="message message-alert auth-alert" role="alert">${icon('alertCircle')}<span>${escapeHtml(params.error)}</span></div>`
        : '') +
      '<div class="qr-stage">' +
      // The QR code is generated on the server from the secret; it contains no user input.
      `<div class="qr" role="img" aria-label="QR code for your authenticator app">${params.qrSvg}</div>` +
      '</div>' +
      `<details class="mfa-recovery"><summary><span>Can’t scan it? Enter the key instead</span>${icon('chevron')}</summary>` +
      '<div class="mfa-recovery-body">' +
      `<div class="secret-box" id="totp-secret"><code class="secret">${escapeHtml(groupSecret(params.secret))}</code>` +
      '<button class="button secondary small" type="button" data-copy="totp-secret" hidden>Copy key</button></div>' +
      '<p class="note">Account: 2earl. Type: time-based. Six digits, every 30 seconds.</p>' +
      '</div></details>' +
      '<form method="post" action="/account/security/totp" class="code-form mfa-code-form">' +
      `<input type="hidden" name="next" value="${escapeHtml(params.next)}">` +
      '<label class="field"><span>Code from the app</span>' +
      '<input name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" placeholder="000 000" required autofocus></label>' +
      '<div class="consent-actions">' +
      '<button class="button primary" type="submit">Turn on</button>' +
      '<a class="button secondary" href="/account/security">Cancel</a>' +
      '</div></form>' +
      '</div></section>',
    { passkeyScript: true },
  );
}

export function recoveryCodesPage(params: { codes: string[]; next: string }): string {
  const text = `2earl recovery codes\n\nEach code works once.\n\n${params.codes.join('\n')}\n`;
  return page(
    'Save your recovery codes',
    '<section class="auth-card mfa-card" aria-labelledby="recovery-codes-heading">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('lifebuoy')}</span>` +
      '<h1 id="recovery-codes-heading">Save your recovery codes</h1>' +
      '<p class="lede">If you can’t use your passkey or app, each of these codes lets you in once. This is the only time they’re shown — save them before leaving or refreshing.</p>' +
      '</header>' +
      '<div class="auth-body">' +
      `<ul class="codes" id="recovery-codes-list">${params.codes.map((code) => `<li><code>${escapeHtml(code)}</code></li>`).join('')}</ul>` +
      '<div class="code-actions">' +
      '<button class="button secondary small" type="button" data-copy="recovery-codes-list" hidden>Copy all</button>' +
      `<a class="button secondary small" href="data:text/plain;charset=utf-8,${encodeURIComponent(text)}" download="2earl-recovery-codes.txt">Download .txt</a>` +
      '<button class="button secondary small" type="button" data-print hidden>Print</button>' +
      '</div>' +
      '<p class="note">Keep them in a password manager or somewhere safe.</p>' +
      '</div>' +
      '<footer class="auth-foot">' +
      `<a class="button primary wide" href="${escapeHtml(params.next)}">I’ve saved them</a>` +
      '</footer></section>',
    { passkeyScript: true },
  );
}

export function challengePage(params: {
  hasPasskey: boolean;
  hasTotp: boolean;
  account?: string | null;
  returnTo: string;
  stepUp: boolean;
  error?: string;
  lockedUntil?: number | null;
  /** Days a browser may be remembered for (DESIGN §4.50); 0 offers nothing. */
  rememberDays?: number;
}): string {
  const returnTo = escapeHtml(params.returnTo);
  const remember =
    params.rememberDays && params.rememberDays > 0
      ? `<label class="confirm"><input type="checkbox" name="remember" value="1"><span>Don’t ask again in this browser for ${String(params.rememberDays)} days</span></label>`
      : '';
  const locked = params.lockedUntil
    ? `<div class="message message-alert auth-alert" role="alert">${icon('alertCircle')}<span>Too many wrong codes. Try again after ${new Intl.DateTimeFormat('en-GB', { timeStyle: 'short', timeZone: 'UTC' }).format(new Date(params.lockedUntil * 1000))} UTC.</span></div>`
    : '';
  const disabled = params.lockedUntil ? ' disabled' : '';
  return page(
    'Confirm it’s you',
    '<section class="auth-card mfa-card" aria-labelledby="mfa-heading">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('shield')}</span>` +
      `<p class="step">${params.stepUp ? 'Before this change' : 'Second step'}</p>` +
      '<h1 id="mfa-heading">Confirm it’s you</h1>' +
      `<p class="lede">${
        params.stepUp
          ? 'This change needs your second factor, used in the last 5 minutes.'
          : 'Your account has a second factor. Use it to finish signing in.'
      }</p>` +
      (params.account
        ? `<p class="auth-account"><span class="avatar avatar-xs" aria-hidden="true">${escapeHtml(initial(null, params.account))}</span><span translate="no">${escapeHtml(params.account)}</span></p>`
        : '') +
      '</header>' +
      '<div class="auth-body">' +
      locked +
      (params.error
        ? `<div class="message message-alert auth-alert" role="alert">${icon('alertCircle')}<span>${escapeHtml(params.error)}</span></div>`
        : '') +
      // With a passkey, passkey.js asks for one as soon as the page opens (this device's own
      // kind first: Apple on a Mac, iPhone or iPad, Google elsewhere), and keeps the other ways
      // folded away until that fails or is cancelled. Not after a wrong code: the person chose
      // a code then. Without JavaScript everything stays shown.
      (params.hasPasskey
        ? '<div class="mfa-passkey">' +
          `<button class="button primary wide" type="button" data-passkey="authenticate" data-status="challenge-status" data-return-to="${returnTo}"${params.error || params.lockedUntil ? '' : ' data-auto="1"'} hidden${disabled}>${icon('passkey')}<span>Use a passkey</span></button>` +
          `<button class="button secondary wide" type="button" data-passkey="authenticate" data-prefer="any" data-status="challenge-status" data-return-to="${returnTo}" data-fallback hidden${disabled}>Use another passkey or a phone</button>` +
          '<noscript><p class="note">Passkeys need JavaScript. Use a code instead.</p></noscript>' +
          '<p class="field-status" id="challenge-status" role="alert"></p>' +
          '<button class="button secondary wide other-ways-toggle" type="button" data-show-other-ways hidden>Use another way</button>' +
          '</div>'
        : '') +
      '<div class="other-ways" data-other-ways>' +
      (params.hasPasskey && params.hasTotp
        ? '<p class="or" role="separator"><span>or</span></p>'
        : '') +
      (params.hasTotp
        ? '<form method="post" action="/mfa/totp" class="code-form mfa-code-form">' +
          `<input type="hidden" name="return_to" value="${returnTo}">` +
          '<label class="field"><span>Code from your authenticator app</span>' +
          `<input name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" placeholder="000 000" required${disabled}></label>` +
          remember +
          `<button class="button ${params.hasPasskey ? 'secondary' : 'primary'} wide" type="submit"${disabled}>Verify</button></form>`
        : '') +
      `<details class="mfa-recovery"><summary><span>Use a recovery code</span>${icon('chevron')}</summary>` +
      '<form method="post" action="/mfa/recovery" class="code-form mfa-recovery-body">' +
      `<input type="hidden" name="return_to" value="${returnTo}">` +
      '<label class="field"><span>Recovery code</span>' +
      `<input name="code" type="text" autocomplete="off" spellcheck="false" maxlength="20" placeholder="xxxx-xxxx" required${disabled}></label>` +
      remember +
      `<button class="button secondary wide" type="submit"${disabled}>Use code</button></form></details>` +
      '</div>' +
      '</div>' +
      '<footer class="auth-foot">' +
      (params.stepUp
        ? '<div class="auth-foot-links">' +
          '<a href="/account/security">Cancel</a>' +
          '<form method="post" action="/logout" class="auth-signout"><span>Wrong account?</span><button class="link-button" type="submit">Sign out</button></form>' +
          '</div>'
        : '<form method="post" action="/logout" class="auth-signout"><span>Wrong account?</span><button class="link-button" type="submit">Sign out</button></form>') +
      '</footer></section>',
    { passkeyScript: params.hasPasskey },
  );
}

export interface Message {
  title: string;
  body: string;
  action?: { href: string; label: string };
}

export function messagePage(message: Message, status = 'Sign-in stopped'): string {
  return page(
    message.title,
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon auth-icon-alert" aria-hidden="true">${icon('alertCircle')}</span>` +
      `<p class="step">${escapeHtml(status)}</p>` +
      `<h1>${escapeHtml(message.title)}</h1>` +
      `<p class="lede">${escapeHtml(message.body)}</p>` +
      '</header>' +
      (message.action
        ? `<div class="auth-body"><a class="button primary wide" href="${escapeHtml(message.action.href)}">${escapeHtml(message.action.label)}</a></div>`
        : '') +
      '</section>',
  );
}

export const MESSAGES = {
  accountSuspended: {
    title: 'This account can’t sign in',
    body: 'This account is suspended. If you think that’s a mistake, write to us through the contact form on 2earl.com.',
    action: { href: 'https://2earl.com', label: 'Go to 2earl.com' },
  },
  methodOff: {
    title: 'This way of signing in is turned off',
    body: '2earl has turned this way of signing in off for now. Choose another one on the sign-in page.',
    action: { href: '/login', label: 'Back to sign-in' },
  },
  tooManyAttempts: {
    title: 'Too many sign-in attempts',
    body: 'Sign-in is paused for this network for a minute. Wait, then try again.',
    action: { href: '/', label: 'Back to sign-in' },
  },
  signInFailed: {
    title: 'Sign-in didn’t complete',
    body: 'The sign-in link expired, was already used, or was cancelled. Start again to get a new one.',
    action: { href: '/login', label: 'Start again' },
  },
  authorizeInvalid: {
    title: 'This app’s request isn’t valid',
    body: 'The app sent an authorization request 2earl can’t accept, so nothing was shared. Return to the app and try connecting again; if it keeps happening, the app needs fixing.',
  },
  appUnverifiable: {
    title: 'This app couldn’t be checked',
    body: 'The app’s published details could not be loaded or are invalid, so nothing was shared. Try again later.',
  },
  consentExpired: {
    title: 'This approval page has expired',
    body: 'Approval pages work once, for ten minutes, in the browser that opened them. Return to the app and connect again.',
  },
  notInvited: {
    title: 'This account can’t sign in yet',
    body: 'Sign-up is by invitation for now. If you were invited, use the Google account or the address the invitation was for.',
    action: { href: '/login', label: 'Try another account' },
  },
  emailHasAccount: {
    title: 'This address already has an account',
    body: 'An account that signs in with an email code uses this address. Sign in with email, then add Google on your account page, so both work.',
    action: { href: '/login', label: 'Sign in with email' },
  },
  googleHasAccount: {
    title: 'This address already has an account',
    body: 'An account that signs in with Google uses this address. Continue with Google, then add email sign-in on your account page if you like.',
    action: { href: '/login/google', label: 'Continue with Google' },
  },
  temporaryAccount: {
    title: 'Not for a temporary account',
    body: 'This account was made for a while by staff. It signs in with its address and password only, and is deleted when it expires.',
    action: { href: '/account', label: 'Back to your account' },
  },
  testAccountsMoved: {
    title: 'Test accounts sign in with a password now',
    body: 'Test accounts became temporary users: sign in with the email address and password you were given.',
    action: { href: '/login/password', label: 'Sign in with a password' },
  },
  alreadyHasAccount: {
    title: 'You already have an account',
    body: 'An account already uses this address. Sign in with it the way you usually do; you can add a password on its Security page.',
    action: { href: '/login', label: 'Sign in' },
  },
  noPassword: {
    title: 'No password to reset',
    body: 'No account with this address signs in with a password. Sign in the way you usually do, or create an account.',
    action: { href: '/login', label: 'Back to sign-in' },
  },
  codeExpired: {
    title: 'That code no longer works',
    body: 'Codes work once, for 10 minutes, in the browser that asked for them, and stop after 5 wrong tries. Ask for a new one.',
    action: { href: '/login', label: 'Get a new code' },
  },
  linkOtherBrowser: {
    title: 'Open the link where you asked for it',
    body: 'For your safety, the link works only in the browser where you asked for the code. Go back to that browser and open the link there, or type the 6-digit code from the email.',
    action: { href: '/login', label: 'Start again here' },
  },
  tooManyCodes: {
    title: 'Too many codes for now',
    body: 'We’ve sent several codes recently, so we’re pausing for a while to protect the inbox. Use the newest code you got, or try again in an hour.',
    action: { href: '/login', label: 'Back to sign-in' },
  },
  emailNotSent: {
    title: 'We couldn’t send the email',
    body: 'Something went wrong on our side, and no code was sent. Try again in a minute, or continue with Google.',
    action: { href: '/login', label: 'Back to sign-in' },
  },
  googleTaken: {
    title: 'That Google account belongs to another 2earl account',
    body: 'A Google account can sign in to one 2earl account only. Nothing was changed.',
    action: { href: '/account', label: 'Back to your account' },
  },
  emailTaken: {
    title: 'That address belongs to another 2earl account',
    body: 'An address can sign in to one 2earl account only. Nothing was changed.',
    action: { href: '/account', label: 'Back to your account' },
  },
  linkNotConfirmed: {
    title: 'Nothing was added',
    body: 'The confirmation expired, was cancelled, or you signed out in between. Try again from your account page.',
    action: { href: '/account', label: 'Back to your account' },
  },
  deletionNotConfirmed: {
    title: 'Your account was not deleted',
    body: 'Google didn’t confirm it was you: the request expired, was cancelled, or you signed out in between. Nothing was deleted.',
    action: { href: '/account/delete', label: 'Try again' },
  },
  deletionWrongAccount: {
    title: 'Your account was not deleted',
    body: 'You chose a different Google account from the one you sign in to 2earl with. Nothing was deleted.',
    action: { href: '/account/delete', label: 'Try again' },
  },
  deletionFailed: {
    title: 'Deletion didn’t finish',
    body: 'Something went wrong on our side. Your apps may already be disconnected, but your account still exists. Try again in a minute.',
    action: { href: '/account/delete', label: 'Try again' },
  },
} satisfies Record<string, Message>;

/**
 * When something failed on our side (a database or network hiccup): a page, not a bare error,
 * with the reference that finds it in the logs.
 */
export function serverErrorPage(reference: string | null): string {
  const href = shellContext() ? '/account' : '/';
  return page(
    'Something went wrong',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon auth-icon-alert" aria-hidden="true">${icon('alertCircle')}</span>` +
      '<p class="step">Error on our side</p>' +
      '<h1>Something went wrong on our side</h1>' +
      '<p class="lede">Nothing you did caused this. Try again in a moment; if it keeps happening, write to us with the reference below.</p>' +
      '</header>' +
      '<div class="auth-body">' +
      `<a class="button primary wide" href="${href}">Try again</a>` +
      (reference ? `<p class="fine">Reference: <code>${escapeHtml(reference)}</code></p>` : '') +
      '</div></section>',
  );
}

export function notFoundPage(): string {
  const signedIn = Boolean(shellContext());
  return page(
    'Page not found',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('alertCircle')}</span>` +
      '<h1>There’s nothing at this address</h1>' +
      `<p class="lede">${signedIn ? 'Check the link, or go to your account.' : 'Check the link, or go back to sign in.'}</p>` +
      '</header>' +
      '<div class="auth-body">' +
      `<a class="button primary wide" href="${signedIn ? '/account' : '/'}">${signedIn ? 'Go to your account' : 'Go to sign-in'}</a>` +
      '</div></section>',
  );
}

/** Single sign-on (DESIGN §4.17): the work address decides which organization's IdP to use. */
export function ssoPage(params: {
  returnTo: string | null;
  email?: string;
  error?: string;
}): string {
  return page(
    'Single sign-on',
    '<section class="auth-card">' +
      '<header class="auth-head">' +
      `<span class="auth-icon" aria-hidden="true">${icon('building')}</span>` +
      '<h1>Sign in with your organization</h1>' +
      '<p class="lede">Enter your work email address and we’ll send you to your organization’s sign-in.</p>' +
      '</header>' +
      '<div class="auth-body">' +
      '<form method="post" action="/login/sso" class="email-form" novalidate>' +
      returnField(params.returnTo) +
      '<label class="field"><span>Work email address</span>' +
      `<input name="email" type="email" autocomplete="email" inputmode="email" spellcheck="false" required autofocus maxlength="254" value="${escapeHtml(params.email ?? '')}"${params.error ? ' aria-invalid="true" aria-describedby="sso-error"' : ''}></label>` +
      (params.error
        ? `<p class="field-error" id="sso-error">${escapeHtml(params.error)}</p>`
        : '') +
      '<button class="button primary wide" type="submit">Continue</button>' +
      // Someone whose organization's provider isn't working (an owner, say) can still ask for a
      // code; the organization's rules decide whether it lets them in.
      '<p class="note">Your organization’s sign-in isn’t working? <button class="link-button" type="submit" formaction="/login/email" formnovalidate name="code" value="1">Send me a code by email instead</button></p>' +
      '</form>' +
      '</div>' +
      `<footer class="auth-foot"><a href="${escapeHtml(withReturn('/login', params.returnTo))}">Sign in another way</a></footer>` +
      '</section>',
  );
}
