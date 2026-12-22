import { registerIconRoutes } from './app-icons';
import {
  AuthorizationError,
  CimdFetchError,
  authorizationErrorRedirect,
  type AuthRequest,
} from '@cloudflare/workers-oauth-provider';
import { Hono } from 'hono';
import type { JWTVerifyGetKey } from 'jose';
import { exportAccount } from './account';
import { logError, logResponse, rayId } from './request-log';
import { exportFromServices } from './service-exports';
import { registerOrgRoutes } from './org-routes';
import { isShellPath, withShell } from './shell';
import { registerScimRoutes } from './scim-routes';
import { registerSamlRoutes } from './saml-routes';
import { registerSamlIdpRoutes } from './saml-idp-routes';
import { registerRevocation } from './revocation';
import { registerDynamicClientRegistration } from './registration';
import { canonicalResourceParams, withCanonicalTokenResource } from './resource-compat';
import { sessionSid } from './backchannel-logout';
import { DpopError, dpopOf, verifyDpopProof, withDpop } from './dpop';
import { pushedRequestUrl, registerParRoute } from './par';
import { membershipsOf, ownershipPlan } from './orgs';
import { audit } from './audit';
import { registerAuthzen } from './authz/authzen';
import {
  CLIENT_CREDENTIALS,
  clientCredentialsResponse,
  TOKEN_EXCHANGE,
  serviceAccountCallback,
} from './service-accounts';
import { stsTokenExchangeResponse } from './sts';
import { clientScopePolicy, refusedScopes } from './authz/client-policy';
import { hmacHex, pkceChallenge, timingSafeEqual } from './crypto';
import { GoogleSignInError, buildGoogleAuthUrl, exchangeCode, verifyGoogleIdToken } from './google';
import { LOGIN_TX_TTL_SECONDS, consumeLoginTx, createLoginTx } from './login-tx';
import {
  isStepUpFresh,
  listFactors,
  listPasskeys,
  mfaGate,
  remainingRecoveryCodes,
  type MfaGate,
} from './mfa';
import { mfaHtml, registerMfaRoutes } from './mfa-routes';
import { registerAdminRoutes } from './admin';
import {
  DEFAULT_LOCALE,
  FLOW_LOCALE_COOKIE,
  FLOW_LOCALE_COOKIE_MAX_AGE,
  LOCALE_COOKIE,
  LOCALE_COOKIE_MAX_AGE,
  fromPreferences,
  isLocale,
  localizeHtml,
  pickLocale,
  uiLocalesOf,
  translate,
  withLocale,
} from './i18n';
import { isOwnerUser, staffCan, staffRoleOf } from './staff';
import { setupInvitationsFor } from './org-setup';
import { ACR_AAL2, resolveAuthorizationServer, type GrantProps } from './oauth';
import { pairwiseSubject, sectorFor } from './oidc';
import { registerOidcRoutes, withIdToken } from './oidc-routes';
import { registerIntrospection } from './introspection';
import { CLAIM_GRANT, claimTokenResponse, registerAgentRoutes } from './agent-registration';
import { DEVICE_GRANT, deviceTokenResponse, registerDeviceRoutes } from './device';
import { resolveScopeLabel, resolveServiceForResource } from './service-registry';
import { IDENTITY, catalogLoaded, scopesFor, type Service } from './services';
import {
  MESSAGES,
  accountDeletedPage,
  accountPage,
  appsPage,
  dataPage,
  orgsPage,
  consentPage,
  deleteAccountPage,
  messagePage,
  notFoundPage,
  serverErrorPage,
  signInPage,
  signOutPage,
  signedOutPage,
  type Message,
} from './pages';
import { logoutScope, otherSessionCount, signOut } from './logout';
import { saveAccountLocale } from './preferences';
import {
  LOGIN_TX_COOKIE,
  SESSION_COOKIE,
  clearCookie,
  clientIp,
  isSameOrigin,
  readCookie,
  setCookie,
  underRateLimit,
  workerCtx,
  type AppEnv,
  type AppContext,
} from './http';
import { safeReturnTo } from './return-to';
import { CONSENT_CSP, applySecurityHeaders, cspNonce, withScriptNonce } from './security-headers';
import { deleteSession, getSession, listSessions, type Session } from './sessions';
import { connectedApps } from './connected-apps';
import { enabledMethods, isMethodOn } from './sign-in-methods';
import { accountGuidePage } from './guide';
import { registerEmailRoutes, sendCode } from './email-routes';
import { registerMethodRoutes } from './method-routes';
import { registerManagedRoutes } from './managed-routes';
import { registerOrgApiRoutes } from './org-api';
import { registerPasskeyRoutes } from './passkey-routes';
import { registerPasswordRoutes } from './password-routes';
import { registerPlatformApiRoutes } from './platform-api';
import {
  APP_BRAND_COOKIE,
  APP_BRAND_COOKIE_MAX_AGE,
  brandText,
  flowClientId,
  pickAppBrand,
  withAppBrand,
} from './app-brand';
import { rebrand, rebranded, setInstanceEnv } from './instance';
import { passwordState } from './passwords';
import { captchaFor } from './captcha';
import { captchaHtml } from './security-headers';
import { signupMode } from './settings';
import {
  finishDeletion,
  managedDeletion,
  notifyLater,
  signInRefusal,
  startSession,
} from './sign-in';
import { adoptNewAccount, managerOf } from './managed';
import { networkAllowed } from './org-policy';
import { appAllowed } from './app-access';
import { teamOnlyBlocked } from './team-only';
import {
  accountWithEmail,
  addGoogleIdentity,
  allowlistMatch,
  isUserActive,
  listIdentities,
  pinAllowlistToSubject,
  upsertGoogleUser,
  userForGoogle,
} from './users';
import { ready } from './runtime';

/** A token response for a DPoP-bound access token says so (RFC 9449 §5). */
async function asDpopTokenType(response: Response): Promise<Response> {
  if (!response.ok) return response;
  const body = await response.json<Record<string, unknown>>();
  const headers = new Headers(response.headers);
  headers.delete('Content-Length');
  return new Response(JSON.stringify({ ...body, token_type: 'DPoP' }), {
    status: response.status,
    headers,
  });
}

/** External dependencies, injectable so tests can stand in for Google. */
export interface Deps {
  fetch: typeof fetch;
  googleJwks: JWTVerifyGetKey;
  /** Current time in Unix seconds. */
  now: () => number;
}

/** Paths a session may use before its second-factor gate is passed (DESIGN §4.7). */
function gateAllows(gate: Exclude<MfaGate, null>, path: string): boolean {
  const always = [
    '/mfa',
    '/logout',
    '/oidc/logout',
    '/userinfo',
    '/login',
    '/callback/google',
    '/healthz',
    '/account/deleted',
  ];
  if (always.includes(path) || path.startsWith('/mfa/') || path.startsWith('/login/')) return true;
  // SAML sign-in replies (DESIGN §4.17) start a new session, like /callback/google.
  if (path.startsWith('/saml/')) return true;
  if (path.startsWith('/oauth/') || path.startsWith('/.well-known/')) return true;
  if (gate === 'enrol') {
    // Enrolling, and the data-protection rights, stay available without a factor.
    return (
      path === '/account/security' ||
      path.startsWith('/account/security/') ||
      path === '/account/export' ||
      path === '/account/delete'
    );
  }
  return false;
}

/** Paths a session may use before choosing about a managed domain (DESIGN §4.18). */
function choiceAllows(path: string): boolean {
  const always = [
    '/account/managed',
    '/account/security',
    '/account/methods/email',
    '/account/methods/google',
    '/account/export',
    '/account/delete',
    '/account/deleted',
    '/logout',
    '/oidc/logout',
    '/login',
    '/callback/google',
    '/healthz',
    '/mfa',
  ];
  return (
    always.includes(path) ||
    path.startsWith('/account/security/') ||
    path.startsWith('/mfa/') ||
    path.startsWith('/login/') ||
    path.startsWith('/saml/') ||
    path.startsWith('/.well-known/') ||
    // App-to-server endpoints; authorizing a new app (/authorize, /device) waits for the choice.
    path.startsWith('/oauth/') ||
    path === '/userinfo'
  );
}

/**
 * The library grants whatever supported scopes the consent form submits. The page therefore
 * carries the scopes it offered, keyed to its single-use handle, and only those can be approved:
 * never more than the app asked for, never another service's.
 */
function offeredScopesMac(env: Env, handle: string, offered: readonly string[]): Promise<string> {
  return hmacHex(env.SESSION_PEPPER, `consent-offered:${handle}:${offered.join(' ')}`);
}

/**
 * OpenID Connect's own authorization errors (OIDC Core §3.1.2.6), for `prompt=none`. The
 * library's helper knows only OAuth's codes; this adds `iss` and `state` the same way.
 */
function oidcErrorRedirect(
  request: AuthRequest,
  code: 'login_required' | 'consent_required' | 'interaction_required',
): string {
  const url = new URL(request.redirectUri);
  url.searchParams.set('error', code);
  if (request.state) url.searchParams.set('state', request.state);
  if (request.issuer) url.searchParams.set('iss', request.issuer);
  return url.toString();
}

/**
 * The OpenID Connect `nonce` travels through the consent form like the offered scopes: bound to
 * the single-use handle, so a form can't swap in another value.
 */
function nonceMac(env: Env, handle: string, nonce: string): Promise<string> {
  return hmacHex(env.SESSION_PEPPER, `consent-nonce:${handle}:${nonce}`);
}

/** The organization a grant is for travels the same way (DESIGN §4.32). */
function orgMac(env: Env, handle: string, org: string): Promise<string> {
  return hmacHex(env.SESSION_PEPPER, `consent-org:${handle}:${org}`);
}

/** The name of an active organization the account is an active member of, or null. */
async function activeMembership(db: D1Database, orgId: string, userId: string) {
  return db
    .prepare(
      `SELECT o.name FROM org_members m
       JOIN organizations o ON o.id = m.org_id AND o.status = 'active'
       JOIN users u ON u.id = m.user_id AND u.status = 'active'
       WHERE m.org_id = ? AND m.user_id = ?`,
    )
    .bind(orgId, userId)
    .first<{ name: string }>();
}

/** Grant properties: the account, when, and for OpenID Connect what the ID token needs. */
async function grantProps(
  c: AppContext,
  now: number,
  session: Session,
  request: AuthRequest,
  scope: readonly string[],
  nonce: string | null,
  org: string | null = null,
): Promise<GrantProps> {
  const props: GrantProps = {
    uid: session.user.id,
    authTime: now,
    aal2At: session.aal === 'aal2' ? session.aal2At : null,
    signedInAt: session.createdAt,
    method: session.method,
    // The organization the app acts for (`organization` on /authorize, DESIGN §4.32).
    ...(org ? { org } : {}),
  };
  if (scope.includes('openid')) {
    props.oidc = {
      sub: await pairwiseSubject(
        c.env.DB,
        now,
        session.user.id,
        sectorFor(request.clientId, request.redirectUri),
      ),
      nonce,
      sid: sessionSid(session.idHash),
    };
  }
  return props;
}

/**
 * What a grant may hold: the service's scopes asked for, and `openid` when asked, so a service's
 * app gets an ID token beside its access token (DESIGN §4.57). `openid` alone is no grant.
 */
function grantable(service: Service, scope: readonly string[]): string[] {
  const own = scopesFor(service, scope);
  return scope.includes('openid') && !own.includes('openid') && own.length > 0
    ? ['openid', ...own]
    : own;
}

/** How a service reads on the consent page: what it is, then the host it lives on. */
function resourceLabel(service: Service, resource: string): string {
  return `${service.name} (${new URL(resource).host})`;
}

/**
 * Errors from /authorize (docs/consent-page.md in the library): redirect to the client only when
 * the library validated the client and its exact redirect URI; otherwise render locally.
 */
function authorizeError(c: AppContext, error: unknown): Response {
  if (error instanceof AuthorizationError && error.redirectTo) {
    return c.redirect(error.redirectTo, 302);
  }
  if (error instanceof AuthorizationError) {
    return c.html(messagePage(MESSAGES.authorizeInvalid, 'Connection stopped'), 400);
  }
  if (error instanceof CimdFetchError) {
    return c.html(messagePage(MESSAGES.appUnverifiable, 'Connection stopped'), 400);
  }
  throw error;
}

export function createApp(deps: Deps): Hono<AppEnv> {
  const app = new Hono<AppEnv>();

  app.use('*', async (c, next) => {
    const started = Date.now();
    await next();
    applySecurityHeaders(c.res.headers);
    // A nonce on every page, for the script Cloudflare's bot detection injects (see
    // withScriptNonce). Our own pages have no inline script.
    if ((c.res.headers.get('Content-Type') ?? '').startsWith('text/html')) {
      const csp = c.res.headers.get('Content-Security-Policy');
      if (csp) {
        c.res.headers.set(
          'Content-Security-Policy',
          withScriptNonce(csp, cspNonce(), new URL(c.req.url).origin),
        );
      }
    }
    // Refusals and failures go to Workers Logs, without paths or queries (DESIGN §9.4).
    // eslint-disable-next-line @typescript-eslint/no-unsafe-argument -- Hono types a '*' middleware's input as any
    logResponse(c, c.res.status, Date.now() - started);
  });

  // The service catalog (DESIGN §4.38), read again only when a service changed: everything a
  // request does with services, scopes and resources reads this copy.
  // So is the configuration (§4.39). If the database can't be asked, the copies this isolate
  // already has serve the request: a moment of stale catalog beats refusing every sign-in.
  app.use('*', async (c, next) => {
    try {
      setInstanceEnv(c.env);
      await ready(c.env.DB);
    } catch (error) {
      if (!catalogLoaded()) throw error;
    }
    await next();
  });

  // Resolve the session once per request. OAuth protocol endpoints never use it.
  app.use('*', async (c, next) => {
    if (
      c.req.path.startsWith('/oauth/') ||
      c.req.path.startsWith('/.well-known/') ||
      c.req.path === '/userinfo'
    ) {
      c.set('session', null);
      await next();
      return;
    }
    let session = await getSession(
      c.env.DB,
      c.env.SESSION_PEPPER,
      deps.now(),
      readCookie(c.req.header('Cookie'), SESSION_COOKIE),
    );
    // The managing organization's networks (DESIGN §4.19): elsewhere the session ends.
    const policy = session?.user.policy;
    if (session && policy && !networkAllowed(policy, c.req.header('CF-Connecting-IP') ?? null)) {
      await deleteSession(c.env.DB, session.idHash);
      session = null;
    }
    c.set('session', session);
    await next();
  });

  // Language (DESIGN §4.31): chosen with ?lang= (or OpenID Connect's ui_locales), remembered in
  // a cookie and on the account; otherwise the browser's. Pages are written in English and
  // translated here, after the route rendered them.
  app.use('*', async (c, next) => {
    const session = c.get('session');
    const chosen = c.req.query('lang');
    // The OAuth client's ui_locales: on /authorize itself, or inside /login's return_to.
    const requested = fromPreferences(
      c.req.query('ui_locales') ?? uiLocalesOf(c.req.query('return_to')),
    );
    const flow = readCookie(c.req.header('Cookie'), FLOW_LOCALE_COOKIE);
    const locale = pickLocale({
      query: chosen,
      uiLocales: requested,
      flow,
      cookie: readCookie(c.req.header('Cookie'), LOCALE_COOKIE),
      account: session?.user.locale,
      acceptLanguage: c.req.header('Accept-Language'),
    });
    c.set('locale', locale);
    // Emails go in the account's language: saved when chosen, or the first time it's known.
    if (
      session &&
      (session.user.locale === null || (isLocale(chosen) && chosen !== session.user.locale))
    ) {
      await saveAccountLocale(c.env.DB, deps.now(), session.user.id, locale);
      session.user.locale = locale;
    }
    // The product whose app sent the person here (DESIGN §4.59): its name on the sign-in pages and
    // emails. Not in the signed-in account, which is everyone's, nor where an authenticator app is
    // added, which lists the account under 2earl's name.
    const url = new URL(c.req.url);
    const clientId = flowClientId(url);
    const rememberedApp = readCookie(c.req.header('Cookie'), APP_BRAND_COOKIE) ?? null;
    const flowApp = pickAppBrand(clientId, rememberedApp);
    const inAccount = session !== null && isShellPath(c.req.path) && !mfaGate(c.env, session);
    const app = inAccount || c.req.path === '/account/security/totp' ? null : flowApp;
    await withLocale({ locale, url }, () => withAppBrand(app, () => next()));
    if (c.req.method === 'GET' && clientId) {
      if (flowApp) {
        // eslint-disable-next-line @typescript-eslint/no-unsafe-argument -- Hono types a '*' middleware's context as any
        setCookie(c, APP_BRAND_COOKIE, flowApp.id, APP_BRAND_COOKIE_MAX_AGE);
      } else if (rememberedApp) {
        // eslint-disable-next-line @typescript-eslint/no-unsafe-argument -- as above
        clearCookie(c, APP_BRAND_COOKIE);
      }
    }
    // After the route: a cookie set before it can be lost when the route builds its own response.
    // Signed in, the cookie follows the account, whose language another app may have changed.
    const remembered = readCookie(c.req.header('Cookie'), LOCALE_COOKIE);
    const saved = session?.user.locale;
    const keep = isLocale(chosen) ? chosen : isLocale(saved) && remembered !== saved ? saved : null;
    if (keep && c.req.method === 'GET') {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-argument -- Hono types a '*' middleware's context as any
      setCookie(c, LOCALE_COOKIE, keep, LOCALE_COOKIE_MAX_AGE);
    }
    // The client's ui_locales lasts for this sign-in; the user's own pick ends it.
    if (c.req.method === 'GET') {
      if (isLocale(chosen)) {
        // eslint-disable-next-line @typescript-eslint/no-unsafe-argument -- as above
        if (flow) clearCookie(c, FLOW_LOCALE_COOKIE);
      } else if (requested && requested !== flow) {
        // eslint-disable-next-line @typescript-eslint/no-unsafe-argument -- as above
        setCookie(c, FLOW_LOCALE_COOKIE, requested, FLOW_LOCALE_COOKIE_MAX_AGE);
      }
    }
    c.header('Content-Language', locale);
    c.header('Vary', 'Accept-Language, Cookie', { append: true });
    const type = c.res.headers.get('Content-Type') ?? '';
    if (locale === DEFAULT_LOCALE) {
      // Another company's instance (DESIGN §4.48): its name and links, in English too.
      if (type.startsWith('text/html') && (app || rebranded(c.env))) {
        const html = await c.res.text();
        const headers = new Headers(c.res.headers);
        headers.delete('Content-Length');
        c.res = new Response(brandText(rebrand(html, c.env), app), {
          status: c.res.status,
          headers,
        });
      }
      if (!app || !type.startsWith('application/json')) return;
    }
    // Messages written for people in JSON answers to our own pages (passkeys).
    if (type.startsWith('application/json') && !c.req.path.startsWith('/oauth/')) {
      const text = await c.res.clone().text();
      if (text.length > 4096 || !text.includes('"message"')) return;
      try {
        const data = JSON.parse(text) as Record<string, unknown>;
        if (typeof data.message !== 'string') return;
        data.message = brandText(translate(data.message, locale), app);
        const headers = new Headers(c.res.headers);
        headers.delete('Content-Length');
        c.res = new Response(JSON.stringify(data), { status: c.res.status, headers });
      } catch {
        // Not JSON after all: leave it.
      }
      return;
    }
    if (!type.startsWith('text/html')) return;
    const html = await c.res.text();
    const headers = new Headers(c.res.headers);
    headers.delete('Content-Length');
    c.res = new Response(brandText(rebrand(localizeHtml(html, locale), c.env), app), {
      status: c.res.status,
      headers,
    });
  });

  // Second factor: a session that must pass a challenge, or enrol first, can do nothing else.
  app.use('*', async (c, next) => {
    const session = c.get('session');
    const gate = session ? mfaGate(c.env, session) : null;
    if (!gate || gateAllows(gate, c.req.path)) {
      await next();
      return;
    }
    if (c.req.method !== 'GET') return c.json({ error: 'second_factor_required' }, 403);
    const url = new URL(c.req.url);
    const target = gate === 'challenge' ? '/mfa' : '/account/security';
    return c.redirect(`${target}?return_to=${encodeURIComponent(url.pathname + url.search)}`, 303);
  });

  // Accounts at a domain an organization now manages: the person chooses first (DESIGN §4.18).
  app.use('*', async (c, next) => {
    const session = c.get('session');
    if (!session?.user.mustChoose || choiceAllows(c.req.path)) {
      await next();
      return;
    }
    if (c.req.method !== 'GET') return c.json({ error: 'choice_required' }, 403);
    const url = new URL(c.req.url);
    return c.redirect(
      `/account/managed?return_to=${encodeURIComponent(url.pathname + url.search)}`,
      303,
    );
  });

  // The signed-in app shell (DESIGN §4.5): who is signed in, for the navigation on every account,
  // organization and admin page.
  app.use('*', async (c, next) => {
    const session = c.get('session');
    if (!session || !isShellPath(c.req.path) || mfaGate(c.env, session)) {
      await next();
      return;
    }
    const [staff, orgRows] = await Promise.all([
      staffRoleOf(c.env, session.user.id),
      c.env.DB.prepare(
        `SELECT o.id, o.name, CASE WHEN o.kind = 'internal' THEN o.internal_service ELSE NULL END AS team
         FROM org_members m JOIN organizations o ON o.id = m.org_id
         WHERE m.user_id = ?
         ORDER BY o.name COLLATE NOCASE, o.id
         LIMIT 20`,
      )
        .bind(session.user.id)
        .all<{ id: string; name: string; team: string | null }>(),
    ]);
    const viewer = {
      name: session.user.displayName,
      email: session.user.primaryEmail,
      staff,
      orgs: orgRows.results,
    };
    await withShell({ viewer, path: c.req.path }, () => next());
  });

  // Search engines: nothing here to index (DESIGN §4.31); 2earl.com is the public site. Crawling
  // stays allowed so crawlers can read `X-Robots-Tag: noindex` on every answer: a robots.txt
  // block hides that header, and a blocked address linked from elsewhere can still be indexed.
  app.get('/robots.txt', (c) =>
    c.text('User-agent: *\nAllow: /\n', 200, { 'Cache-Control': 'public, max-age=86400' }),
  );

  app.get('/', async (c) => {
    if (c.get('session')) return c.redirect('/account', 303);
    const captcha = await captchaFor(c.env, 'email_code', { ip: clientIp(c), now: deps.now() });
    const html = signInPage({
      mode: await signupMode(c.env),
      methods: await enabledMethods(c.env),
      captcha,
    });
    return captcha ? captchaHtml(html) : mfaHtml(html);
  });

  // Also reaches D1 and KV, so the uptime check (.github/workflows/uptime.yml) sees what users
  // would: a page needs both.
  app.get('/healthz', async (c) => {
    // Each in its own async function, so a binding that throws at once counts as down too.
    const [d1, kv] = await Promise.allSettled([
      (async () => c.env.DB.prepare('SELECT 1 AS ok').first())(),
      (async () => c.env.OAUTH_KV.get('healthz'))(),
    ]);
    const ok = d1.status === 'fulfilled' && kv.status === 'fulfilled';
    return c.json(
      {
        status: ok ? 'ok' : 'degraded',
        d1: d1.status === 'fulfilled',
        kv: kv.status === 'fulfilled',
      },
      ok ? 200 : 503,
      { 'Cache-Control': 'no-store' },
    );
  });

  // Sign in or sign up: Google, or a code by email (DESIGN §4.9). reauth=1: a signed-in user
  // proves it's them again, with the methods their account has.
  app.get('/login', async (c) => {
    const returnTo = c.req.query('return_to') ? safeReturnTo(c.req.query('return_to')) : null;
    const session = c.get('session');
    const reauth = c.req.query('reauth') === '1';
    if (session && !reauth) return c.redirect(safeReturnTo(returnTo), 303);
    let methods: {
      google: boolean;
      email: string | null;
      passkey: boolean;
      password: boolean;
    } | null = null;
    if (session && reauth) {
      const identities = await listIdentities(c.env, session.user.id);
      methods = {
        google: identities.some((i) => i.provider === 'google'),
        email: identities.find((i) => i.provider === 'email')?.email ?? null,
        passkey: (await listPasskeys(c.env.DB, session.user.id)).length > 0,
        password: (await passwordState(c.env.DB, session.user.id)).set,
      };
    }
    // A captcha before a code is emailed (DESIGN §4.46), when the owner turned it on.
    const captcha = methods
      ? null
      : await captchaFor(c.env, 'email_code', { ip: clientIp(c), now: deps.now() });
    const html = signInPage({
      returnTo,
      mode: await signupMode(c.env),
      reauth: methods,
      methods: await enabledMethods(c.env),
      captcha,
    });
    return captcha ? captchaHtml(html) : mfaHtml(html);
  });

  app.get('/login/google', async (c) => {
    if (!(await underRateLimit(c, 'login'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    if (!(await isMethodOn(c.env, 'google'))) return c.html(messagePage(MESSAGES.methodOff), 403);
    const now = deps.now();
    const returnTo = safeReturnTo(c.req.query('return_to'));
    // reauth=1: sign in with Google again even though signed in (before adding a first factor).
    if (c.get('session') && c.req.query('reauth') !== '1') return c.redirect(returnTo, 303);

    const tx = await createLoginTx(c.env.DB, c.env.SESSION_PEPPER, now, returnTo);
    setCookie(c, LOGIN_TX_COOKIE, tx.cookieValue, LOGIN_TX_TTL_SECONDS);
    await audit(c.env.DB, now, 'login.started', { ipPrefix: clientIp(c) });

    return c.redirect(
      buildGoogleAuthUrl({
        clientId: c.env.GOOGLE_CLIENT_ID,
        redirectUri: `${c.env.ISSUER}/callback/google`,
        state: tx.state,
        nonce: tx.nonce,
        codeChallenge: await pkceChallenge(tx.pkceVerifier),
      }),
      302,
    );
  });

  app.get('/callback/google', async (c) => {
    if (!(await underRateLimit(c, 'callback'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts), 429);
    }
    const now = deps.now();
    const ip = clientIp(c);
    const fail = async (reason: string, status: 400 | 403 = 400) => {
      await audit(c.env.DB, now, status === 403 ? 'login.denied' : 'login.failed', {
        ipPrefix: ip,
        detail: { reason },
      });
      return c.html(
        messagePage(status === 403 ? MESSAGES.notInvited : MESSAGES.signInFailed),
        status,
      );
    };

    // The transaction is single-use and bound to this browser by its cookie.
    const tx = await consumeLoginTx(
      c.env.DB,
      c.env.SESSION_PEPPER,
      now,
      readCookie(c.req.header('Cookie'), LOGIN_TX_COOKIE),
      c.req.query('state'),
    );
    clearCookie(c, LOGIN_TX_COOKIE);
    if (!tx) return fail('transaction_invalid');

    // Re-authentication before deletion ends differently from a sign-in (DESIGN §6.3).
    const deleting = tx.purpose === 'delete_account';
    const stop = async (
      reason: string,
      message: Message = MESSAGES.deletionNotConfirmed,
      status: 400 | 403 | 500 = 400,
    ) => {
      await audit(c.env.DB, now, 'account.deletion_stopped', {
        actorUserId: tx.userId,
        ipPrefix: ip,
        detail: { reason },
      });
      return c.html(messagePage(message, 'Deletion stopped'), status);
    };

    if (c.req.query('error')) return deleting ? stop('google_error') : fail('google_error');
    const code = c.req.query('code');
    if (!code) return deleting ? stop('code_missing') : fail('code_missing');

    let identity;
    try {
      const idToken = await exchangeCode(deps.fetch, {
        clientId: c.env.GOOGLE_CLIENT_ID,
        clientSecret: c.env.GOOGLE_CLIENT_SECRET,
        code,
        codeVerifier: tx.pkceVerifier,
        redirectUri: `${c.env.ISSUER}/callback/google`,
      });
      identity = await verifyGoogleIdToken(idToken, {
        jwks: deps.googleJwks,
        clientId: c.env.GOOGLE_CLIENT_ID,
        nonce: tx.nonce,
        now,
      });
    } catch (error) {
      const reason = error instanceof GoogleSignInError ? error.reason : 'unexpected';
      return deleting ? stop(reason) : fail(reason);
    }

    if (deleting) {
      // The same browser session that asked, and the Google account linked to it.
      const session = c.get('session');
      if (!session || session.user.id !== tx.userId) return stop('session_changed');
      const linked = await c.env.DB.prepare(
        "SELECT 1 AS ok FROM identities WHERE user_id = ? AND provider = 'google' AND subject = ?",
      )
        .bind(session.user.id, identity.subject)
        .first<{ ok: number }>();
      if (!linked) return stop('different_account', MESSAGES.deletionWrongAccount, 403);
      return finishDeletion(c, now, session.user.id, stop);
    }

    // Adding Google to the signed-in account (DESIGN §4.9): the same browser session that asked.
    if (tx.purpose === 'link_google') {
      const session = c.get('session');
      if (!session || session.user.id !== tx.userId) {
        return c.html(messagePage(MESSAGES.linkNotConfirmed, 'Nothing changed'), 400);
      }
      const owner = await userForGoogle(c.env.DB, identity.subject);
      if (owner && owner !== session.user.id) {
        return c.html(messagePage(MESSAGES.googleTaken, 'Nothing changed'), 409);
      }
      // An address that signs in to another account by email code stays that account's (B3).
      const clash = owner
        ? null
        : await accountWithEmail(c.env.DB, identity.email, session.user.id);
      if (clash?.provider === 'email') {
        return c.html(messagePage(MESSAGES.emailTaken, 'Nothing changed'), 409);
      }
      if (!owner) {
        await addGoogleIdentity(c.env.DB, now, session.user.id, identity);
        await audit(c.env.DB, now, 'identity.added', {
          actorUserId: session.user.id,
          ipPrefix: ip,
          detail: { provider: 'google' },
        });
        notifyLater(c, session.user.id, {
          kind: 'method_added',
          method: `the Google account ${identity.email}`,
        });
      }
      return c.redirect('/account?added=google', 303);
    }

    // A new account: sign-up must be open, or the account invited; and an address that already
    // signs in with an email code stays that account's (no joining by address, THREAT_MODEL B3).
    const known = await userForGoogle(c.env.DB, identity.subject);
    if (!known) {
      const clash = await accountWithEmail(c.env.DB, identity.email);
      if (clash?.provider === 'email') {
        await audit(c.env.DB, now, 'login.denied', {
          ipPrefix: ip,
          detail: { reason: 'email_has_account' },
        });
        return c.html(messagePage(MESSAGES.emailHasAccount), 409);
      }
    }
    if ((await signupMode(c.env)) === 'invite') {
      const match = await allowlistMatch(c.env.DB, identity);
      if (!match && !known) return fail('not_allowlisted', 403);
      if (!match && known) {
        // An account made while sign-up was open keeps working after it closes.
      } else if (match === 'email') {
        await pinAllowlistToSubject(c.env.DB, now, identity);
        await audit(c.env.DB, now, 'allowlist.pinned', { ipPrefix: ip });
      }
    }

    const { userId, created } = await upsertGoogleUser(c.env.DB, now, identity);
    if (created) {
      await audit(c.env.DB, now, 'user.created', { actorUserId: userId, ipPrefix: ip });
      if (identity.email) await adoptNewAccount(c.env.DB, now, userId, identity.email);
    }

    if (!(await isUserActive(c.env.DB, userId))) return fail('user_suspended', 403);
    const refusal = await signInRefusal(c, userId, 'google');
    if (refusal) {
      await audit(c.env.DB, now, 'login.denied', {
        actorUserId: userId,
        ipPrefix: ip,
        detail: { reason: 'sso_required', method: 'google' },
      });
      return c.html(messagePage(refusal), 403);
    }

    return startSession(c, now, userId, tx.returnTo, { welcome: created, method: 'google' });
  });

  // The sign-out screen (DESIGN §4.11): this browser or everywhere. Apps send people to
  // /oidc/logout, which shows the same screen with "only this app" too.
  app.get('/logout', async (c) => {
    const session = c.get('session');
    if (!session) return c.html(signedOutPage());
    return c.html(
      signOutPage({
        appName: null,
        query: null,
        others: await otherSessionCount(c.env.DB, deps.now(), session),
        account: session.user.primaryEmail ?? session.user.displayName ?? null,
      }),
    );
  });

  app.post('/logout', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    const session = c.get('session');
    // A form without a choice ("Not you? Sign out") signs out of this browser, as before.
    const form = await c.req.raw.formData().catch(() => null);
    const scope = logoutScope(form?.get('decision'), 'browser');
    if (session) {
      if (scope === 'app') return c.redirect('/account', 303);
      await signOut(c, deps, session, scope, 'login');
    }
    clearCookie(c, SESSION_COOKIE);
    return c.redirect('/', 303);
  });

  app.get('/account/guide', (c) => {
    if (!c.get('session')) return c.redirect('/login?return_to=%2Faccount%2Fguide', 303);
    return c.html(accountGuidePage());
  });

  app.get('/account', async (c) => {
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=%2Faccount', 303);
    const oauth = (await resolveAuthorizationServer(c.env)).getOAuthApi(c.env);
    const notices: Record<string, string> = {
      disconnected: 'App disconnected.',
      google: 'You can now sign in with Google too.',
      email: 'You can now sign in with a code sent to that address too.',
      removed: 'Sign-in method removed.',
      name: 'Name saved.',
      left: 'You left the organization.',
      org_deleted: 'Organization deleted.',
      declined: 'Invitation declined.',
    };
    const key =
      c.req.query('disconnected') === '1'
        ? 'disconnected'
        : (c.req.query('added') ??
          (c.req.query('removed') === '1' ? 'removed' : c.req.query('saved')));
    const notice = key ? notices[key] : undefined;
    const role = await staffRoleOf(c.env, session.user.id);
    const pw = await passwordState(c.env.DB, session.user.id);
    return c.html(
      accountPage({
        email: session.user.primaryEmail,
        name: session.user.displayName,
        memberSince: session.user.createdAt,
        apps: await connectedApps(oauth, session.user.id, c.env),
        factors: await listFactors(c.env.DB, session.user.id),
        isOwner: await isOwnerUser(c.env, session.user.id),
        methods: await listIdentities(c.env, session.user.id),
        orgs: await membershipsOf(c.env.DB, session.user.id),
        canCreateOrgs: role !== null && staffCan.createOrgs(role),
        hasPassword: pw.set,
        devices: (
          await listSessions(
            c.env.DB,
            c.env.SESSION_PEPPER,
            deps.now(),
            session.user.id,
            session.idHash,
          )
        ).length,
        recoveryRemaining: await remainingRecoveryCodes(c.env.DB, session.user.id),
        managedBy: session.user.managedBy
          ? ((await managerOf(c.env.DB, session.user.id))?.name ?? null)
          : null,
        ...(notice ? { notice } : {}),
      }),
    );
  });

  app.get('/account/apps', async (c) => {
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=%2Faccount%2Fapps', 303);
    const oauth = (await resolveAuthorizationServer(c.env)).getOAuthApi(c.env);
    return c.html(
      appsPage({
        apps: await connectedApps(oauth, session.user.id, c.env),
        notice: c.req.query('disconnected') === '1' ? 'App disconnected.' : null,
      }),
    );
  });

  app.get('/account/orgs', async (c) => {
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=%2Faccount%2Forgs', 303);
    const notices: Record<string, string> = {
      left: 'You left the organization.',
      org_deleted: 'Organization deleted.',
      declined: 'Invitation declined.',
    };
    const role = await staffRoleOf(c.env, session.user.id);
    return c.html(
      orgsPage({
        orgs: await membershipsOf(c.env.DB, session.user.id),
        notice: notices[c.req.query('saved') ?? ''] ?? null,
        canCreate: role !== null && staffCan.createOrgs(role),
        setup: await setupInvitationsFor(c.env.DB, deps.now(), session.user.id),
      }),
    );
  });

  app.get('/account/data', async (c) => {
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=%2Faccount%2Fdata', 303);
    const managedBy = session.user.managedBy
      ? ((await managerOf(c.env.DB, session.user.id))?.name ?? null)
      : null;
    return c.html(dataPage({ managedBy }));
  });

  app.post('/account/apps/disconnect', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=%2Faccount', 303);
    const form = await c.req.raw.formData();
    // One app can hold many grants (one per sign-in); disconnecting it ends them all.
    const grantIds = [
      ...new Set(
        form.getAll('grant').filter((v): v is string => typeof v === 'string' && v.length > 0),
      ),
    ].slice(0, 200);
    if (grantIds.length === 0) {
      return c.redirect('/account', 303);
    }
    const oauth = (await resolveAuthorizationServer(c.env)).getOAuthApi(c.env);
    // revokeGrant is scoped to this user: another user's grant ID does nothing.
    await Promise.all(grantIds.map((id) => oauth.revokeGrant(id, session.user.id)));
    await audit(c.env.DB, deps.now(), 'grant.revoked', {
      actorUserId: session.user.id,
      ipPrefix: clientIp(c),
      ...(grantIds.length > 1 ? { detail: { grants: grantIds.length } } : {}),
    });
    return c.redirect('/account/apps?disconnected=1', 303);
  });

  // ---- Data-subject rights (DATA_PROTECTION §6, DESIGN §4.5) ------------------------------

  app.get('/account/export', async (c) => {
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=%2Faccount%2Fexport', 303);
    const now = deps.now();
    const oauth = (await resolveAuthorizationServer(c.env)).getOAuthApi(c.env);
    const [account, services] = await Promise.all([
      exportAccount(c.env, c.env.DB, oauth, session.user.id, session.idHash, now),
      exportFromServices(c.env, session.user.id),
    ]);
    const data = { ...account, services };
    await audit(c.env.DB, now, 'account.exported', {
      actorUserId: session.user.id,
      ipPrefix: clientIp(c),
    });
    const date = new Date(now * 1000).toISOString().slice(0, 10);
    return new Response(`${JSON.stringify(data, null, 2)}\n`, {
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': `attachment; filename="2earl-account-${date}.json"`,
      },
    });
  });

  app.get('/account/delete', async (c) => {
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=%2Faccount%2Fdelete', 303);
    const manager = session.user.managedBy ? await managerOf(c.env.DB, session.user.id) : null;
    if (manager) return c.html(messagePage(managedDeletion(manager.name), 'Not deleted'), 403);
    const oauth = (await resolveAuthorizationServer(c.env)).getOAuthApi(c.env);
    const { items } = await oauth.listUserGrants(session.user.id, { limit: 1000 });
    const invited = await c.env.DB.prepare(
      `SELECT 1 AS ok FROM allowlist a JOIN identities i
         ON i.provider = 'google' AND a.kind = 'google_sub' AND a.value = i.subject
       WHERE i.user_id = ?`,
    )
      .bind(session.user.id)
      .first<{ ok: number }>();
    const identities = await listIdentities(c.env, session.user.id);
    return c.html(
      deleteAccountPage({
        email: session.user.primaryEmail,
        appCount: items.filter((g) => !(g.metadata as { sts?: boolean } | undefined)?.sts).length,
        invited: Boolean(invited),
        confirmWith: {
          google: identities.some((i) => i.provider === 'google'),
          email: identities.find((i) => i.provider === 'email')?.email ?? null,
        },
        organizations: await ownershipPlan(c.env.DB, session.user.id),
      }),
    );
  });

  app.post('/account/delete', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'delete'))) {
      return c.html(messagePage(MESSAGES.tooManyAttempts, 'Deletion stopped'), 429);
    }
    const session = c.get('session');
    if (!session) return c.redirect('/login?return_to=%2Faccount%2Fdelete', 303);
    if (session.user.managedBy) return c.redirect('/account/delete', 303);
    const form = await c.req.raw.formData();
    if (form.get('confirm') !== 'on') return c.redirect('/account/delete', 303);
    // With a second factor, deletion also needs it, used in the last 5 minutes (THREAT_MODEL R9).
    if (session.hasFactor && !isStepUpFresh(session, deps.now())) {
      return c.redirect('/mfa?step_up=1&return_to=%2Faccount%2Fdelete', 303);
    }

    const now = deps.now();
    const identities = await listIdentities(c.env, session.user.id);
    const emailMethod = identities.find((i) => i.provider === 'email')?.email ?? null;
    const hasGoogle = identities.some((i) => i.provider === 'google');
    // With a code to the account's own address, when that's how it signs in (DESIGN §4.9).
    if (emailMethod && (form.get('method') === 'email' || !hasGoogle)) {
      await audit(c.env.DB, now, 'account.deletion_started', {
        actorUserId: session.user.id,
        ipPrefix: clientIp(c),
      });
      return sendCode(c, now, {
        email: emailMethod,
        purpose: 'delete_account',
        userId: session.user.id,
      });
    }

    // Deletion happens only after Google confirms the linked account in this browser.
    const tx = await createLoginTx(c.env.DB, c.env.SESSION_PEPPER, now, null, {
      purpose: 'delete_account',
      userId: session.user.id,
    });
    setCookie(c, LOGIN_TX_COOKIE, tx.cookieValue, LOGIN_TX_TTL_SECONDS);
    await audit(c.env.DB, now, 'account.deletion_started', {
      actorUserId: session.user.id,
      ipPrefix: clientIp(c),
    });
    return c.redirect(
      buildGoogleAuthUrl({
        clientId: c.env.GOOGLE_CLIENT_ID,
        redirectUri: `${c.env.ISSUER}/callback/google`,
        state: tx.state,
        nonce: tx.nonce,
        codeChallenge: await pkceChallenge(tx.pkceVerifier),
        loginHint: session.user.primaryEmail,
      }),
      302,
    );
  });

  app.get('/account/deleted', (c) =>
    c.get('session') ? c.redirect('/account', 303) : c.html(accountDeletedPage()),
  );

  registerEmailRoutes(app, deps);
  registerMethodRoutes(app, deps);
  registerManagedRoutes(app, deps);
  // Before the organization API: it ends with a catch-all for /api/v1/*.
  registerPlatformApiRoutes(app, deps);
  registerOrgApiRoutes(app, deps);
  registerMfaRoutes(app, deps);
  registerPasskeyRoutes(app, deps);
  // Test accounts (DESIGN §4.42) became temporary users that sign in with their address and
  // password (§4.47): the old address says where to go.
  app.get('/login/test', (c) => c.html(messagePage(MESSAGES.testAccountsMoved, 'Moved'), 410));
  registerPasswordRoutes(app, deps);
  registerIconRoutes(app, deps);
  registerAdminRoutes(app, deps);
  registerOrgRoutes(app, deps);
  registerScimRoutes(app, deps);
  registerSamlIdpRoutes(app, deps);
  registerSamlRoutes(app, deps);

  // ---- OAuth authorization server (DESIGN §4.1, §4.3) ------------------------------------

  app.get('/authorize', async (c) => {
    const oauth = (await resolveAuthorizationServer(c.env)).getOAuthApi(c.env);
    // A pushed request (RFC 9126, DESIGN §4.15): the parameters come from what the client pushed,
    // never from the browser's URL. Redirects to sign in keep the short URL with `request_uri`.
    const original = new URL(c.req.url);
    const pushed = await pushedRequestUrl(c.env, deps.now(), original);
    if (pushed === 'invalid') return c.html(messagePage(MESSAGES.authorizeInvalid), 400);
    // A client's resource indicators, mapped to the one registered resource they mean (§4.41).
    const fromClient = pushed ?? original;
    const canonical = await canonicalResourceParams(c.env, fromClient.searchParams);
    const effective = canonical
      ? new URL(`${fromClient.origin}${fromClient.pathname}?${canonical.toString()}`)
      : fromClient;
    let request: AuthRequest;
    try {
      request = await oauth.parseAuthRequest(
        effective === original ? c.req.raw : new Request(effective, c.req.raw),
      );
    } catch (error) {
      return authorizeError(c, error);
    }

    // Stricter than the library for all clients, confidential ones included: PKCE with S256,
    // and an explicit resource indicator (RFC 8707), as MCP requires.
    if (!request.codeChallenge || request.codeChallengeMethod !== 'S256') {
      return c.redirect(
        authorizationErrorRedirect(request, 'invalid_request', 'PKCE with S256 is required'),
        302,
      );
    }
    const query = effective.searchParams;
    const openid = request.scope.includes('openid');
    // An OpenID Connect sign-in may leave out `resource`: its token is for UserInfo (DESIGN
    // §4.11). Every other request must name its resource (RFC 8707), as MCP requires.
    if (!query.has('resource') && !openid) {
      return c.redirect(
        authorizationErrorRedirect(request, 'invalid_target', 'The resource parameter is required'),
        302,
      );
    }
    const nonce = query.get('nonce');
    // `organization`: the app asks to act for one of the person's organizations (DESIGN §4.32).
    const orgParam = query.get('organization');
    if (orgParam !== null && !/^org_[A-Za-z0-9_-]{1,60}$/.test(orgParam)) {
      return c.redirect(
        authorizationErrorRedirect(request, 'invalid_request', 'organization must be an org_… ID'),
        302,
      );
    }
    if (nonce !== null && (nonce.length === 0 || nonce.length > 255)) {
      return c.redirect(
        authorizationErrorRedirect(request, 'invalid_request', 'nonce must be 1 to 255 characters'),
        302,
      );
    }
    const prompt = new Set((query.get('prompt') ?? '').split(' ').filter(Boolean));
    if (prompt.has('none') && prompt.size > 1) {
      return c.redirect(
        authorizationErrorRedirect(request, 'invalid_request', 'prompt=none stands alone'),
        302,
      );
    }
    const maxAgeText = query.get('max_age');
    const maxAge = maxAgeText === null ? null : Number(maxAgeText);
    if (maxAge !== null && (!Number.isInteger(maxAge) || maxAge < 0)) {
      return c.redirect(
        authorizationErrorRedirect(request, 'invalid_request', 'max_age must be a whole number'),
        302,
      );
    }
    // Each service has its own permissions (src/services.ts): only that service's scopes count.
    const service = await resolveServiceForResource(c.env, request.resource);
    if (!service || request.resource === undefined) {
      return c.redirect(
        authorizationErrorRedirect(request, 'invalid_target', 'Unknown resource'),
        302,
      );
    }

    if (openid && !request.scope.every((s) => s === 'openid' || Object.hasOwn(service.scopes, s))) {
      // A service's app may sign the person in too (`openid` beside its scopes, for an ID token
      // with `sid` and back-channel logout, DESIGN §4.57); the account's details (`profile`,
      // `email`, `organizations`) stay login's own.
      return c.redirect(
        authorizationErrorRedirect(
          request,
          'invalid_scope',
          'Only openid can be combined with a service’s scopes',
        ),
        302,
      );
    }
    // A client that asks for none of the service's permissions (no `scope`, or only others')
    // is offered all it may have; the person still chooses on the consent page (§4.41).
    if ((!openid || service.id !== IDENTITY.id) && scopesFor(service, request.scope).length === 0) {
      const all = Object.keys(service.scopes);
      const refusedAll = new Set(refusedScopes(c.env, service, request.clientId, all));
      request.scope = [...request.scope, ...all.filter((s) => !refusedAll.has(s))];
    }

    if (service.id === 'login' && !openid) {
      return c.redirect(
        authorizationErrorRedirect(request, 'invalid_scope', 'The openid scope is required'),
        302,
      );
    }

    // A service account's library client is for the client credentials grant only (§4.33).
    if (request.redirectUri === serviceAccountCallback(c.env)) {
      return c.html(
        messagePage(
          {
            title: 'This app can’t sign people in',
            body: 'It belongs to a service account, which gets its access on its own.',
          },
          'Connection stopped',
        ),
        400,
      );
    }

    // An app's own sign-in scope is for that app only (DESIGN §4.32, src/authz/client-policy.ts).
    const refused = refusedScopes(c.env, service, request.clientId, request.scope);
    if (refused.length > 0) {
      if ((await clientScopePolicy(c.env.DB)) === 'enforce') {
        await audit(c.env.DB, deps.now(), 'authz.scope_policy_refused', {
          clientId: request.clientId,
          ipPrefix: clientIp(c),
          detail: { scope: refused.join(' ') },
        });
        return c.redirect(
          authorizationErrorRedirect(
            request,
            'invalid_scope',
            'This app may not ask for these permissions',
          ),
          302,
        );
      }
      await audit(c.env.DB, deps.now(), 'authz.scope_policy_would_refuse', {
        clientId: request.clientId,
        ipPrefix: clientIp(c),
        detail: { scope: refused.join(' '), at: 'authorize' },
      });
    }

    const session = c.get('session');
    if (!session) {
      if (prompt.has('none')) {
        return c.redirect(oidcErrorRedirect(request, 'login_required'), 302);
      }
      return c.redirect(
        `/login?return_to=${encodeURIComponent(original.pathname + original.search)}`,
        303,
      );
    }

    // The organization that manages the account may allow only some apps (DESIGN §4.22).
    const access = await appAllowed(c.env.DB, session.user.id, request.clientId);
    if (!access.allowed) {
      if (prompt.has('none')) {
        return c.redirect(
          authorizationErrorRedirect(request, 'access_denied', 'The app is not allowed'),
          302,
        );
      }
      await audit(c.env.DB, deps.now(), 'consent.denied', {
        actorUserId: session.user.id,
        clientId: request.clientId,
        ipPrefix: clientIp(c),
        detail: { reason: 'app_not_allowed' },
      });
      return c.html(
        messagePage({
          title: 'Your organization doesn’t allow this app',
          body: `“${access.orgName ?? 'Your organization'}” manages your account and allows only some apps. Ask its admins to allow this one.`,
          action: { href: '/account', label: 'Your account' },
        }),
        403,
      );
    }

    // A service only its team may use (DESIGN §4.57): its permissions are for its team. Where the
    // request is for nothing else, it ends here; otherwise it goes on without them.
    const team = await teamOnlyBlocked(c.env, session.user.id, service, request.scope);
    if (team.blocked.length > 0) {
      const left = request.scope.filter((s) => !team.blocked.includes(s));
      if (scopesFor(service, left).length === 0) {
        if (prompt.has('none')) {
          return c.redirect(
            authorizationErrorRedirect(request, 'access_denied', 'Only for the app’s team'),
            302,
          );
        }
        await audit(c.env.DB, deps.now(), 'consent.denied', {
          actorUserId: session.user.id,
          clientId: request.clientId,
          ipPrefix: clientIp(c),
          detail: { reason: 'team_only', service: team.service?.id ?? service.id },
        });
        return c.html(
          messagePage({
            title: 'This app is only for its team',
            body: `“${team.service?.name ?? service.name}” can be used only by the people 2earl added to its team. Your account is not one of them.`,
            action: { href: '/account', label: 'Your account' },
          }),
          403,
        );
      }
      request.scope = left;
    }

    // prompt=login, or a sign-in older than max_age: the person signs in again first. The
    // request comes back without `login` in prompt, so it doesn't ask twice.
    const now = deps.now();
    if (prompt.has('login') || (maxAge !== null && now - session.createdAt > maxAge)) {
      if (prompt.has('none')) {
        return c.redirect(oidcErrorRedirect(request, 'login_required'), 302);
      }
      // A pushed request comes back as a plain one here: its prompt has to change.
      const back = new URL(effective);
      prompt.delete('login');
      if (prompt.size > 0) back.searchParams.set('prompt', [...prompt].join(' '));
      else back.searchParams.delete('prompt');
      back.searchParams.delete('max_age');
      return c.redirect(
        `/login?reauth=1&return_to=${encodeURIComponent(back.pathname + back.search)}`,
        303,
      );
    }

    // An app can require a recent second factor, e.g. for its admin area. login asks for it
    // first; the app checks `aal2At` in the grant's props, so this step is for the user, not the
    // only check.
    const acr = (query.get('acr_values') ?? '').split(' ');
    const claimsParam = query.get('claims');
    let claimsRequireAal2 = false;
    if (claimsParam) {
      type ClaimsShape = { id_token?: { acr?: { value?: unknown; values?: unknown } } };
      let parsedClaims: ClaimsShape;
      try {
        parsedClaims = JSON.parse(claimsParam) as ClaimsShape;
      } catch {
        return c.redirect(
          authorizationErrorRedirect(request, 'invalid_request', 'claims must be valid JSON'),
          302,
        );
      }
      const acrClaim = parsedClaims.id_token?.acr;
      const acrValues = [
        ...(typeof acrClaim?.value === 'string' ? [acrClaim.value] : []),
        ...(Array.isArray(acrClaim?.values)
          ? acrClaim.values.filter((v: unknown): v is string => typeof v === 'string')
          : []),
      ];
      if (acrValues.includes(ACR_AAL2)) claimsRequireAal2 = true;
    }
    if ((acr.includes(ACR_AAL2) || claimsRequireAal2) && !isStepUpFresh(session, deps.now())) {
      if (prompt.has('none')) {
        return c.redirect(oidcErrorRedirect(request, 'interaction_required'), 302);
      }
      const back = encodeURIComponent(original.pathname + original.search);
      return c.redirect(
        session.hasFactor
          ? `/mfa?step_up=1&return_to=${back}`
          : `/account/security?return_to=${back}`,
        303,
      );
    }

    const orgName =
      orgParam === null
        ? null
        : (await activeMembership(c.env.DB, orgParam, session.user.id))?.name;
    if (orgParam !== null && !orgName) {
      return c.redirect(
        authorizationErrorRedirect(
          request,
          'access_denied',
          'You aren’t an active member of that organization',
        ),
        302,
      );
    }

    const remember = { secret: c.env.CONSENT_REMEMBER_SECRET, subject: session.user.id };
    if (!prompt.has('consent') && (await oauth.isConsentRemembered(c.req.raw, request, remember))) {
      const scope = grantable(service, request.scope);
      const { redirectTo } = await oauth.completeAuthorization({
        request,
        userId: session.user.id,
        metadata: {},
        scope,
        props: await grantProps(c, deps.now(), session, request, scope, nonce, orgParam),
      });
      await audit(c.env.DB, deps.now(), 'consent.reused', {
        actorUserId: session.user.id,
        clientId: request.clientId,
        ipPrefix: clientIp(c),
      });
      return c.redirect(redirectTo, 302);
    }

    if (prompt.has('none')) {
      return c.redirect(oidcErrorRedirect(request, 'consent_required'), 302);
    }

    let details;
    try {
      details = await oauth.describeConsent(request); // before beginConsent: a failed lookup stores nothing
    } catch (error) {
      return authorizeError(c, error);
    }
    const consent = await oauth.beginConsent(request);
    const trusted = await c.env.DB.prepare('SELECT 1 AS t FROM trusted_clients WHERE client_id = ?')
      .bind(request.clientId)
      .first<{ t: number }>();

    const offered = grantable(service, details.scope);
    const html = consentPage({
      handle: consent.handle,
      offeredMac: await offeredScopesMac(c.env, consent.handle, offered),
      nonce:
        nonce === null ? null : { value: nonce, mac: await nonceMac(c.env, consent.handle, nonce) },
      organization:
        orgParam === null || !orgName
          ? null
          : { value: orgParam, name: orgName, mac: await orgMac(c.env, consent.handle, orgParam) },
      clientName: details.clientName,
      clientId: request.clientId,
      // login's own (OpenID Connect) has no service icon: the 2earl mark is already shown.
      serviceId: service.id === IDENTITY.id ? null : service.id,
      account: session.user.primaryEmail ?? session.user.displayName ?? null,
      clientDomain: details.clientDomain ?? null,
      trusted: Boolean(trusted),
      redirectHost: details.redirectHost,
      redirectIsLoopback: details.redirectIsLoopback,
      resource: resourceLabel(service, request.resource),
      scopes: await Promise.all(
        grantable(service, details.scope).map(async (scope) => ({
          scope,
          label: await resolveScopeLabel(c.env, scope),
        })),
      ),
      unavailable: details.scope.filter((s) => !Object.hasOwn(service.scopes, s)),
    });

    // The library's headers bind the consent form to this browser and forbid framing.
    const response = new Response(html, { status: 200, headers: consent.headers });
    response.headers.set('Content-Type', 'text/html; charset=utf-8');
    // No form-action: approving redirects to the client's redirect URI (DESIGN §7).
    response.headers.set('Content-Security-Policy', CONSENT_CSP);
    return response;
  });

  app.post('/authorize', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    const session = c.get('session');
    if (!session) return c.html(messagePage(MESSAGES.consentExpired, 'Approval stopped'), 401);

    const oauth = (await resolveAuthorizationServer(c.env)).getOAuthApi(c.env);
    const form = await c.req.raw.clone().formData();
    const handle = form.get('handle');
    if (typeof handle !== 'string') {
      return c.html(messagePage(MESSAGES.consentExpired, 'Approval stopped'), 400);
    }
    const offeredField = form.get('offered');
    const offered = typeof offeredField === 'string' ? offeredField.split(' ').filter(Boolean) : [];
    const mac = form.get('offered_mac');
    if (
      typeof mac !== 'string' ||
      !timingSafeEqual(mac, await offeredScopesMac(c.env, handle, offered))
    ) {
      return c.html(messagePage(MESSAGES.consentExpired, 'Approval stopped'), 400);
    }
    const scope = form
      .getAll('scope')
      .filter((s): s is string => typeof s === 'string' && offered.includes(s));
    // Signing in is what an OpenID Connect app asked for: `openid` can't be left out, only the
    // name and address can.
    if (offered.includes('openid') && scope.length > 0 && !scope.includes('openid')) {
      scope.unshift('openid');
    }
    const nonceField = form.get('nonce');
    const nonceMacField = form.get('nonce_mac');
    let nonce: string | null = null;
    if (typeof nonceField === 'string') {
      if (
        typeof nonceMacField !== 'string' ||
        !timingSafeEqual(nonceMacField, await nonceMac(c.env, handle, nonceField))
      ) {
        return c.html(messagePage(MESSAGES.consentExpired, 'Approval stopped'), 400);
      }
      nonce = nonceField;
    }
    const orgField = form.get('organization');
    let org: string | null = null;
    if (typeof orgField === 'string') {
      const macField = form.get('organization_mac');
      if (
        typeof macField !== 'string' ||
        !timingSafeEqual(macField, await orgMac(c.env, handle, orgField)) ||
        !(await activeMembership(c.env.DB, orgField, session.user.id))
      ) {
        return c.html(messagePage(MESSAGES.consentExpired, 'Approval stopped'), 400);
      }
      org = orgField;
    }

    try {
      if (form.get('decision') !== 'approve' || scope.length === 0) {
        const denied = await oauth.denyConsent(c.req.raw, handle);
        await audit(c.env.DB, deps.now(), 'consent.denied', {
          actorUserId: session.user.id,
          clientId: denied.request.clientId,
          ipPrefix: clientIp(c),
        });
        return new Response(null, { status: 302, headers: denied.headers });
      }

      const remember =
        form.get('remember') === 'on'
          ? { secret: c.env.CONSENT_REMEMBER_SECRET, subject: session.user.id }
          : undefined;
      const approved = await oauth.approveConsent(c.req.raw, handle, {
        scope,
        ...(remember ? { remember } : {}),
      });
      // The resource comes from server-side storage; a scope of another service never passes.
      const approvedService = await resolveServiceForResource(c.env, approved.request.resource);
      const approvedScope = approvedService
        ? grantable(approvedService, approved.request.scope)
        : [];
      if (approvedScope.length === 0) {
        return c.html(messagePage(MESSAGES.consentExpired, 'Approval stopped'), 400);
      }
      // A notice by email the first time an app is allowed, not on every later sign-in with it.
      const earlier = await oauth.listUserGrants(session.user.id, { limit: 1000 });
      const firstTime = !earlier.items.some(
        (g) =>
          !(g.metadata as { sts?: boolean } | undefined)?.sts &&
          g.clientId === approved.request.clientId,
      );
      const { redirectTo } = await oauth.completeAuthorization({
        request: approved.request, // from server-side storage, not from the form
        userId: session.user.id,
        metadata: {},
        scope: approvedScope,
        props: await grantProps(
          c,
          deps.now(),
          session,
          approved.request,
          approvedScope,
          nonce,
          org,
        ),
      });
      await audit(c.env.DB, deps.now(), 'consent.approved', {
        actorUserId: session.user.id,
        clientId: approved.request.clientId,
        ipPrefix: clientIp(c),
        detail: { scope: approvedScope.join(' ') },
      });
      if (firstTime) {
        let app = 'An app';
        try {
          app = (await oauth.lookupClient(approved.request.clientId))?.clientName ?? app;
        } catch {
          // The app's details can't be loaded now; the notice still goes out.
        }
        notifyLater(c, session.user.id, { kind: 'app_connected', app });
      }
      approved.headers.set('Location', redirectTo);
      return new Response(null, { status: 302, headers: approved.headers });
    } catch (error) {
      if (error instanceof AuthorizationError) {
        return c.html(messagePage(MESSAGES.consentExpired, 'Approval stopped'), 400);
      }
      throw error;
    }
  });

  // Metadata, token endpoint and revocation belong to the library.
  // The token endpoint's limit lives here, not in the zone's per-address rule: every Claude user
  // refreshes from the same few Anthropic addresses (access tokens last 15 minutes), so a coarse
  // per-address limit would lock them all out together. Guessing is not possible here (a code
  // needs its PKCE verifier; refresh tokens are long and random), so this only bounds load.
  app.post('/oauth/token', async (c) => {
    const { success } = await c.env.TOKEN_RATE_LIMITER.limit({ key: clientIp(c) ?? 'unknown' });
    if (!success) {
      return c.json(
        { error: 'temporarily_unavailable', error_description: 'Too many requests; retry shortly' },
        429,
        { 'Retry-After': '10' },
      );
    }
    const form = await c.req.raw
      .clone()
      .formData()
      .catch(() => null);
    const grantType = form?.get('grant_type');
    const now = deps.now();
    // DPoP (RFC 9449, DESIGN §4.15): a proof binds what this request issues to the client's key.
    let exchangeEnv: Env = c.env;
    const proof = c.req.header('DPoP');
    if (proof !== undefined) {
      try {
        const { jkt } = await verifyDpopProof(c.env.DB, now, {
          proof,
          method: 'POST',
          url: `${c.env.ISSUER}/oauth/token`,
        });
        exchangeEnv = withDpop(c.env, jkt);
      } catch (error) {
        if (!(error instanceof DpopError)) throw error;
        return c.json({ error: 'invalid_dpop_proof', error_description: error.description }, 400, {
          'Cache-Control': 'no-store',
        });
      }
    }
    // Several or slash-ended resource indicators, mapped to the one registered resource (§4.41).
    const tokenRequest = await withCanonicalTokenResource(c.env, c.req.raw);
    // The device grant (RFC 8628) is login's own, around the library's code flow (§4.13), and so
    // is client credentials for service accounts (§4.33).
    const response =
      grantType === DEVICE_GRANT && form
        ? await deviceTokenResponse(c, now, form, exchangeEnv)
        : // An agent's claim (auth.md, §4.43): the device grant without a client ID.
          grantType === CLAIM_GRANT && form
          ? await claimTokenResponse(c, now, form, exchangeEnv)
          : grantType === CLIENT_CREDENTIALS && form
            ? await clientCredentialsResponse(c, now, form, exchangeEnv)
            : // Security Token Service (RFC 8693): federation, downscoping & on-behalf-of delegation.
              grantType === TOKEN_EXCHANGE && form
              ? await stsTokenExchangeResponse(c, now, form, exchangeEnv)
              : await withIdToken(
                  c.env,
                  now,
                  typeof grantType === 'string' ? grantType : null,
                  // OpenID Connect: an ID token beside the access token when the grant includes `openid`.
                  await (
                    await resolveAuthorizationServer(c.env)
                  ).fetch(tokenRequest, exchangeEnv, workerCtx(c)),
                );
    return dpopOf(exchangeEnv)?.accessTokenBound ? asDpopTokenType(response) : response;
  });
  registerIntrospection(app, deps);
  registerRevocation(app, deps);
  registerDynamicClientRegistration(app, deps);
  registerAuthzen(app, deps);
  registerParRoute(app, deps);
  registerDeviceRoutes(app, deps);
  registerAgentRoutes(app, deps);
  app.all('/oauth/*', async (c) =>
    (await resolveAuthorizationServer(c.env)).fetch(c.req.raw, c.env, workerCtx(c)),
  );
  registerOidcRoutes(app, deps);
  app.get('/.well-known/*', async (c) =>
    (await resolveAuthorizationServer(c.env)).fetch(c.req.raw, c.env, workerCtx(c)),
  );

  app.notFound((c) =>
    (c.req.header('Accept') ?? '').includes('text/html')
      ? c.html(notFoundPage(), 404)
      : c.json({ error: 'not_found' }, 404),
  );

  app.onError((err, c) => {
    // Never echo error details to the client; they may contain request data. The log keeps
    // the name and a redacted message; the person gets the Ray ID to quote.
    // eslint-disable-next-line @typescript-eslint/no-unsafe-argument -- Hono types onError's input as any
    logError(c, err);
    const reference = rayId(c.req.raw);
    return (c.req.header('Accept') ?? '').includes('text/html')
      ? c.html(serverErrorPage(reference), 500)
      : c.json({ error: 'server_error', reference }, 500);
  });

  return app;
}
