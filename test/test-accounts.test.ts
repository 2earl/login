import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { setOAuthClock } from '../src/oauth';
import { MAX_FAILURES, LOCK_SECONDS, usernameFor } from '../src/test-accounts';
import { totpCode, totpStep } from '../src/totp';
import {
  FakeGoogle,
  NOW,
  ORIGIN,
  call,
  freshIp,
  makeApp,
  resetDatabase,
  setCookies,
  signIn,
} from './helpers';

const FORM = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Origin: ORIGIN,
  'Sec-Fetch-Site': 'same-origin',
};

let google: FakeGoogle;
let now: number;
let app: ReturnType<typeof makeApp>;
let owner: string;

const as = (session: string) => ({ '__Host-session': session });

function post(path: string, body: Record<string, string>, session?: string, ip = freshIp()) {
  return call(app, path, {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams(body),
    ...(session ? { cookies: as(session) } : {}),
    ip,
  });
}

async function giveOwnerAFactor(): Promise<void> {
  const page = await (await call(app, '/account/security/totp', { cookies: as(owner) })).text();
  const secret = (/<code class="secret">([A-Z2-7 ]+)<\/code>/.exec(page)?.[1] ?? '').replace(
    / /g,
    '',
  );
  const response = await post(
    '/account/security/totp',
    { code: await totpCode(secret, totpStep(now)) },
    owner,
  );
  expect(response.status).toBe(303);
}

/** Makes a test account on /admin/invitations and returns what staff are shown once. */
async function makeTestAccount(label = 'OpenAI review') {
  const response = await post('/admin/invitations', { action: 'test_create', label }, owner);
  expect(response.status).toBe(200);
  const html = await response.text();
  const username = /Username <code>([^<]+)<\/code><br>/.exec(html)?.[1] ?? '';
  const password = /Password <code>([^<]+)<\/code>/.exec(html)?.[1] ?? '';
  const user = await env.DB.prepare('SELECT user_id FROM test_accounts WHERE username = ?')
    .bind(username)
    .first<{ user_id: string }>();
  return { username, password, userId: user?.user_id ?? '', html };
}

function signInWith(username: string, password: string, extra: Record<string, string> = {}) {
  return post('/login/test', { username, password, ...extra });
}

beforeEach(async () => {
  now = NOW;
  setOAuthClock(() => now);
  await resetDatabase();
  google = new FakeGoogle();
  app = makeApp(google, () => now);
  owner = (await signIn(app, google)).session ?? '';
  await giveOwnerAFactor();
});

describe('test accounts for app reviewers', () => {
  it('turns a label into a username a reviewer can type', () => {
    expect(usernameFor('OpenAI review')).toBe('openai-review');
    expect(usernameFor('  Claude — directory  ')).toBe('claude-directory');
  });

  it('are made by staff, with a password shown once and only its hash kept', async () => {
    const made = await makeTestAccount();
    expect(made.username).toBe('openai-review');
    expect(made.password).toMatch(/^[A-Za-z0-9]{8}-[A-Za-z0-9]{8}-[A-Za-z0-9]{8}$/);
    const row = await env.DB.prepare('SELECT password_hash FROM test_accounts').first<{
      password_hash: string;
    }>();
    expect(row?.password_hash).not.toContain(made.password);
    const again = await (await call(app, '/admin/invitations', { cookies: as(owner) })).text();
    expect(again).toContain('openai-review');
    expect(again).not.toContain(made.password);
    const duplicate = await post(
      '/admin/invitations',
      { action: 'test_create', label: 'OpenAI review' },
      owner,
    );
    expect(duplicate.status).toBe(400);
  });

  it('can’t be made by someone signed out or without a staff role', async () => {
    const response = await post('/admin/invitations', { action: 'test_create', label: 'X review' });
    expect(response.status).toBe(303);
    expect(await env.DB.prepare('SELECT COUNT(*) AS n FROM test_accounts').first('n')).toBe(0);
  });

  it('are offered on the sign-in page only once one exists', async () => {
    const before = await (await call(app, '/login?return_to=%2Faccount')).text();
    expect(before).not.toContain('/login/test');
    await makeTestAccount();
    const after = await (await call(app, '/login?return_to=%2Faccount')).text();
    expect(after).toContain('href="/login/test?return_to=%2Faccount"');
  });

  it('sign in with the password, and never need a second factor, even when 2earl requires one', async () => {
    const made = await makeTestAccount();
    const response = await signInWith(made.username, made.password, { return_to: '/account' });
    expect(response.status).toBe(303);
    expect(response.headers.get('Location')).toBe('/account');
    const session = setCookies(response)['__Host-session'] ?? '';
    expect(session).not.toBe('');
    const account = await call(app, '/account', {
      cookies: as(session),
      vars: { MFA_REQUIRED: 'true' },
    });
    expect(account.status).toBe(200);
    const method = await env.DB.prepare('SELECT method FROM sessions WHERE user_id = ?')
      .bind(made.userId)
      .first<{ method: string }>();
    expect(method?.method).toBe('password');
  });

  it('can’t add a second factor', async () => {
    const made = await makeTestAccount();
    const session =
      setCookies(await signInWith(made.username, made.password))['__Host-session'] ?? '';
    const totp = await call(app, '/account/security/totp', { cookies: as(session) });
    expect(totp.status).toBe(403);
    const passkey = await post('/account/security/passkeys/options', {}, session);
    expect(passkey.status).toBe(403);
    expect(
      await env.DB.prepare('SELECT COUNT(*) AS n FROM mfa_factors WHERE user_id = ?')
        .bind(made.userId)
        .first('n'),
    ).toBe(0);
  });

  it('answer a wrong password and an unknown username the same way', async () => {
    const made = await makeTestAccount();
    const wrong = await signInWith(made.username, 'not-the-password');
    const unknown = await signInWith('nobody', 'not-the-password');
    expect(wrong.status).toBe(400);
    expect(unknown.status).toBe(400);
    const message = 'That username and password don’t match a test account.';
    expect(await wrong.text()).toContain(message);
    expect(await unknown.text()).toContain(message);
  });

  it('lock after ten wrong passwords in a row, for 15 minutes', async () => {
    const made = await makeTestAccount();
    for (let i = 1; i < MAX_FAILURES; i++) {
      expect((await signInWith(made.username, 'wrong')).status).toBe(400);
    }
    expect((await signInWith(made.username, 'wrong')).status).toBe(429);
    expect((await signInWith(made.username, made.password)).status).toBe(429);
    now += LOCK_SECONDS + 1;
    expect((await signInWith(made.username, made.password)).status).toBe(303);
  });

  it('refuse a form posted from another site', async () => {
    const made = await makeTestAccount();
    const response = await call(app, '/login/test', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'https://evil.example',
      },
      body: new URLSearchParams({ username: made.username, password: made.password }),
      ip: freshIp(),
    });
    expect(response.status).toBe(403);
  });

  it('get a new password from staff: the old one and its sessions stop working', async () => {
    const made = await makeTestAccount();
    const session =
      setCookies(await signInWith(made.username, made.password))['__Host-session'] ?? '';
    const reset = await post(
      '/admin/invitations',
      { action: 'test_reset', user: made.userId },
      owner,
    );
    const password = /Password <code>([^<]+)<\/code>/.exec(await reset.text())?.[1] ?? '';
    expect(password).not.toBe(made.password);
    expect((await call(app, '/account', { cookies: as(session) })).status).toBe(303);
    expect((await signInWith(made.username, made.password)).status).toBe(400);
    expect((await signInWith(made.username, password)).status).toBe(303);
  });

  it('are deleted by staff, with the account', async () => {
    const made = await makeTestAccount();
    const response = await post(
      '/admin/invitations',
      { action: 'test_delete', user: made.userId },
      owner,
    );
    expect(response.status).toBe(303);
    expect(
      await env.DB.prepare('SELECT COUNT(*) AS n FROM users WHERE id = ?')
        .bind(made.userId)
        .first('n'),
    ).toBe(0);
    expect((await signInWith(made.username, made.password)).status).toBe(400);
  });
});
