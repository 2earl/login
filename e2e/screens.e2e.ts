import { createHash, randomBytes } from 'node:crypto';
import { test, type Page } from '@playwright/test';

/**
 * Screenshots of every screen for design review. The helpers are copied from flows.e2e.ts:
 * Google's sign-in page is intercepted, everything on login.2earl.com's side is real.
 */

const OWNER = { sub: 'e2e-owner-sub', email: 'ffrhtd@gmail.com', name: 'E2E Owner' };
const APP_REDIRECT = 'http://127.0.0.1:9/callback';
const RESOURCE = 'https://mcp.2earl.com/mcp';

const b64url = (data: Buffer | string) => Buffer.from(data).toString('base64url');

let googleIdentity = OWNER;

/** Who "Google" signs in as on the next trip there. */
function googleSignsInAs(identity: typeof OWNER): void {
  googleIdentity = identity;
}

/**
 * Stands in for Google's sign-in page. Playwright can't intercept a request the browser makes by
 * following a redirect, so the two app requests that redirect to Google (/login/google and the deletion
 * form) are fetched here as the browser would send them, and Google's answer is put in place of
 * the redirect: straight back to the callback with a code naming `googleIdentity`.
 */
async function interceptGoogle(page: Page): Promise<void> {
  await page.route(
    /^http:\/\/localhost:8788\/(login\/google|account\/delete)(\?|$)/,
    async (route) => {
      const response = await route.fetch({
        maxRedirects: 0,
        headers: await route.request().allHeaders(),
      });
      const location = response.headers().location ?? '';
      if (!location.startsWith('https://accounts.google.com/')) {
        await route.fulfill({ response });
        return;
      }
      const auth = new URL(location);
      const code = b64url(
        JSON.stringify({
          ...googleIdentity,
          nonce: auth.searchParams.get('nonce'),
          codeChallenge: auth.searchParams.get('code_challenge'),
        }),
      );
      const back = new URL(auth.searchParams.get('redirect_uri') ?? '');
      back.searchParams.set('code', code);
      back.searchParams.set('state', auth.searchParams.get('state') ?? '');
      await route.fulfill({
        response,
        headers: { ...response.headers(), location: back.toString() },
      });
    },
  );
}

/** Signs out from the account menu in the top bar, through the sign-out screen (this browser). */
async function signOut(page: Page): Promise<void> {
  await page.locator('.account-menu summary').click();
  await page.getByRole('link', { name: 'Sign out' }).click();
  await page.getByRole('button', { name: 'Sign out' }).click();
}

/**
 * Chromium's built-in virtual authenticator: a platform passkey that says yes at once. Returns a
 * switch for that: while it is off, requests wait, as for a person who hasn't touched anything.
 */
async function addVirtualAuthenticator(page: Page): Promise<(on: boolean) => Promise<void>> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return async (on) => {
    await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: on });
  };
}

/**
 * Every screen at a phone and a desktop width, for reviewing the design (not a test of
 * behaviour). Runs only with SCREENS=1: `SCREENS=1 pnpm test:e2e screens`; images go to
 * screens/ (not committed).
 */
const OUT = process.env.SCREENS_DIR ?? 'screens';
test('screens', async ({ page }) => {
  test.skip(!process.env.SCREENS, 'set SCREENS=1');
  test.setTimeout(600_000);
  page.setDefaultTimeout(20_000);
  const shots: [string, string][] = [];
  const shoot = async (name: string) => {
    for (const width of [1280, 390]) {
      await page.setViewportSize({ width, height: width > 500 ? 860 : 844 });
      await page.screenshot({ path: `${OUT}/${name}-${String(width)}.png`, fullPage: true });
    }
    await page.setViewportSize({ width: 1280, height: 860 });
  };
  const visit = async (name: string, path: string) => {
    await page.goto(path);
    shots.push([name, path]);
    await shoot(name);
  };

  const touch = await addVirtualAuthenticator(page);
  await touch(false);
  await interceptGoogle(page);
  await visit('public-login', '/login');
  await page.getByLabel(/Email/).first().fill('someone@example.com');
  await page
    .getByRole('button', { name: /Continue with email|Email me a code|Continue/ })
    .first()
    .click();
  await shoot('public-login-code');
  await visit('public-device', '/device');

  googleSignsInAs(OWNER);
  await page.goto('/login');
  await page.getByRole('link', { name: 'Continue with Google' }).click();
  await shoot('welcome');
  await page.getByRole('button', { name: 'Continue' }).click();
  await visit('account', '/account');
  await visit('account-security', '/account/security');
  await page.goto('/account/security');
  await touch(true);
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await page.waitForURL('**/recovery-codes');
  await shoot('recovery-codes');
  await page.getByRole('link', { name: 'I’ve saved them' }).click();
  await visit('account-security-on', '/account/security');
  await visit('account-sessions', '/account/sessions');
  await visit('account-apps', '/account/apps');
  await visit('account-data', '/account/data');
  await visit('account-delete', '/account/delete');

  await touch(false);
  await page.goto('/account');
  await signOut(page);
  await page.goto('/login');
  await page.getByRole('link', { name: 'Continue with Google' }).click();
  await shoot('mfa');
  // The page starts the passkey request itself; with a touch, reopening it is enough.
  await touch(true);
  await page.reload({ waitUntil: 'commit' }).catch(() => null);
  await page.waitForURL('**/account', { timeout: 20_000 });

  // An app to consent to.
  await page.goto('/admin/apps');
  await page.getByText('Register an app', { exact: true }).click();
  await page.getByLabel('App name').fill('Acme Notes');
  await page.getByLabel(/Redirect URIs/).fill(APP_REDIRECT);
  await page.getByRole('button', { name: 'Register app' }).click();
  const notice = await page.getByRole('status').innerText();
  const clientId = /client ID is (\S+)\./.exec(notice)?.[1] ?? '';
  const authorize = new URL('/authorize', 'http://localhost:8788');
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: APP_REDIRECT,
    scope: 'mcp:tools.read mcp:promptshare.read',
    state: 's',
    code_challenge: b64url(
      createHash('sha256')
        .update(b64url(randomBytes(32)))
        .digest(),
    ),
    code_challenge_method: 'S256',
    resource: RESOURCE,
  }).toString();
  await visit('consent', authorize.toString());

  await page.goto('/account/orgs');
  await shoot('account-orgs-empty');
  await page.getByRole('link', { name: 'Create an organization' }).click();
  await shoot('org-new');
  await page.getByLabel('Name').fill('Acme Bank');
  await page.getByRole('button', { name: 'Create organization' }).click();
  const orgId = /\/orgs\/([^/?]+)/.exec(page.url())?.[1] ?? '';
  await page.getByLabel('Email address').fill('teammate@example.com');
  await page.getByRole('button', { name: 'Send invitation' }).click();
  await visit('account-orgs', '/account/orgs');
  await page.goto(`/admin/orgs/${orgId}`);
  await page.getByRole('button', { name: 'Turn on Emanet' }).click();
  await page.goto('/admin/orgs');
  await page.getByRole('button', { name: 'Make the team' }).first().click();
  const teamId = /\/orgs\/([^/?]+)/.exec(page.url())?.[1] ?? '';

  for (const [name, path] of [
    ['org-members', `/orgs/${orgId}`],
    ['org-activity', `/orgs/${orgId}/activity`],
    ['org-access', `/orgs/${orgId}/access`],
    ['org-review', `/orgs/${orgId}/access/review`],
    ['org-directory', `/orgs/${orgId}/directory`],
    ['org-settings', `/orgs/${orgId}/settings`],
    ['org-delete', `/orgs/${orgId}/delete`],
    ['team-access', `/orgs/${teamId}/access`],
    ['admin', '/admin'],
    ['admin-users', '/admin/users'],
    ['admin-staff', '/admin/team'],
    ['admin-orgs', '/admin/orgs'],
    ['admin-org', `/admin/orgs/${orgId}`],
    ['admin-signup', '/admin/invitations'],
    ['admin-apps', '/admin/apps'],
    ['admin-log', '/admin/log'],
    ['admin-sign-in', '/admin/sign-in'],
    ['admin-guide', '/admin/guide'],
    ['account-guide', '/account/guide'],
    ['sso', '/login/sso'],
    ['docs-api', '/docs/api'],
    ['not-found', '/nothing-here'],
  ] as const) {
    await visit(name, path);
  }
});
