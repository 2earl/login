import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { setOAuthClock } from '../src/oauth';
import { totpCode, totpStep } from '../src/totp';
import {
  FakeGoogle,
  NOW,
  ORIGIN,
  call,
  count,
  freshIp,
  makeApp,
  resetDatabase,
  signIn,
} from './helpers';

/** DESIGN §4.36: the ways people sign in, switched on /admin/sign-in. */

const FORM = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Origin: ORIGIN,
  'Sec-Fetch-Site': 'same-origin',
};

let google: FakeGoogle;
let app: ReturnType<typeof makeApp>;
let owner: string;
let ip: string;

const as = (session: string) => ({ '__Host-session': session });
const post = (path: string, body: Record<string, string>, session = owner) =>
  call(app, path, {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams(body),
    cookies: as(session),
    ip,
  });

beforeEach(async () => {
  ip = freshIp();
  setOAuthClock(() => NOW);
  await resetDatabase();
  await env.DB.prepare("DELETE FROM settings WHERE key LIKE 'method.%'").run();
  google = new FakeGoogle();
  app = makeApp(google, () => NOW);
  owner = (await signIn(app, google)).session ?? '';
  // Admin pages that change something need a second factor.
  const page = await (await call(app, '/account/security/totp', { cookies: as(owner) })).text();
  const secret = (/<code class="secret">([A-Z2-7 ]+)<\/code>/.exec(page)?.[1] ?? '').replace(
    / /g,
    '',
  );
  await post('/account/security/totp', { code: await totpCode(secret, totpStep(NOW)) });
});

describe('sign-in methods', () => {
  it('lists each method with its state, and what Google needs', async () => {
    const page = await (await call(app, '/admin/sign-in', { cookies: as(owner) })).text();
    expect(page).toContain('Google');
    expect(page).toContain('A code by email');
    expect(page).toContain('/callback/google');
    expect(page).toContain('Coming next');
    expect(page).toContain('Microsoft');
  });

  it('turns email codes off: gone from the sign-in page, refused, recorded; and back on', async () => {
    const off = await post('/admin/sign-in', { action: 'off', method: 'email' });
    expect(off.headers.get('Location')).toBe('/admin/sign-in?done=method_off');
    expect(await count('audit_events', "event = 'admin.sign_in_method_changed'")).toBe(1);
    const signInPage = await (await call(app, '/login')).text();
    expect(signInPage).not.toContain('Continue with email');
    expect(signInPage).toContain('Continue with Google');
    const refused = await post('/login/email', { email: 'someone@example.com' }, '');
    expect(refused.status).toBe(403);
    expect(await refused.text()).toContain('turned off');
    await post('/admin/sign-in', { action: 'on', method: 'email' });
    expect(await (await call(app, '/login')).text()).toContain('Continue with email');
  });

  it('never leaves the owner, or anyone, without a way in', async () => {
    // The owner signs in only with Google: Google can't go off.
    const refused = await post('/admin/sign-in', { action: 'off', method: 'google' });
    expect(refused.status).toBe(409);
    expect(await refused.text()).toContain('no way left to sign in');
    expect(
      await env.DB.prepare("SELECT 1 FROM settings WHERE key = 'method.google'").first(),
    ).toBeNull();
    // Google switched off anyway (as by an old setting) is refused at its start.
    await env.DB.prepare(
      "INSERT INTO settings (key, value, updated_at) VALUES ('method.google', 'off', 0)",
    ).run();
    expect((await call(app, '/login/google')).status).toBe(403);
  });

  it('is only for staff who manage sign-up', async () => {
    expect((await call(app, '/admin/sign-in')).status).not.toBe(200);
    await post('/admin/sign-in', { action: 'off', method: 'email' }, '');
    expect(
      await env.DB.prepare("SELECT 1 FROM settings WHERE key = 'method.email'").first(),
    ).toBeNull();
  });
});

describe('the guide', () => {
  it('opens for people and for staff, and every page links to its own section', async () => {
    const account = await call(app, '/account/guide', { cookies: as(owner) });
    expect(account.status).toBe(200);
    const text = await account.text();
    expect(text).toContain('id="security"');
    expect(text).toContain('When something happens');
    const overview = await (await call(app, '/account/sessions', { cookies: as(owner) })).text();
    expect(overview).toContain('href="/account/guide#devices"');
    const admin = await (await call(app, '/admin/orgs', { cookies: as(owner) })).text();
    expect(admin).toContain('href="/admin/guide#orgs"');
    expect((await call(app, '/admin/guide', { cookies: as(owner) })).status).toBe(200);
    expect((await call(app, '/account/guide')).status).toBe(303);
  });
});

describe('one account in /admin', () => {
  it('shows the account’s organizations, ways in, devices and events, and logs the visit', async () => {
    const id =
      (await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>())?.id ?? '';
    const list = await (await call(app, '/admin/users', { cookies: as(owner) })).text();
    expect(list).toContain(`href="/admin/users/${id}"`);
    await env.DB.prepare(
      "INSERT INTO service_people (service_id, user_id, first_at, last_at) VALUES ('meyl', ?, 1000, 90000)",
    )
      .bind(id)
      .run();
    const page = await call(app, `/admin/users/${id}`, { cookies: as(owner) });
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('href="/admin/services/meyl/people">Meyl</a>');
    expect(html).toContain('Last signed in');
    for (const heading of [
      'Organizations',
      'Ways to sign in',
      'Second factor',
      'Signed-in devices',
      '2earl services',
      'Connected apps',
      'Recent security events',
    ]) {
      expect(html).toContain(heading);
    }
    expect(await count('audit_events', "event = 'admin.user_viewed'")).toBe(1);
    expect((await call(app, '/admin/users/nobody', { cookies: as(owner) })).status).toBe(404);
    expect((await call(app, `/admin/users/${id}`)).status).not.toBe(200);
  });
});
