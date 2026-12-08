import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { loadConfig, saveSetting, saveText } from '../src/config';
import { saveCaptchaSecret } from '../src/captcha';
import { mfaGate } from '../src/mfa';
import { setOAuthClock } from '../src/oauth';
import {
  checkPolicy,
  hashPassword,
  isBreached,
  needsRehash,
  verifyPassword,
} from '../src/passwords';
import { CAPTCHA_CSP } from '../src/security-headers';
import {
  NOW,
  ORIGIN,
  call,
  count,
  envOverride,
  freshIp,
  resetDatabase,
  setCookies,
  testJwks,
  routePolicy,
} from './helpers';

/** DESIGN §4.46: email and password, sign-up, reset, captcha. */

const FORM = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Origin: ORIGIN,
  'Sec-Fetch-Site': 'same-origin',
};
const GOOD = 'correct horse battery staple';
const ADDRESS = 'ada@example.com';

interface Sent {
  to: string;
  subject: string;
  text: string;
}

let sent: Sent[];
let now: number;
let breached: Set<string>;
let siteverify: { success: boolean; action?: string; hostname?: string } | null;
let app: ReturnType<typeof createApp>;

const mailer = {
  send: (message: Sent) => {
    sent.push(message);
    return Promise.resolve({ messageId: 'm' });
  },
};

async function sha1(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

/** Outbound calls: Pwned Passwords and Turnstile's Siteverify; Google is never reached here. */
const outbound: typeof fetch = async (input) => {
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  if (url.startsWith('https://api.pwnedpasswords.com/range/')) {
    const prefix = url.slice(-5);
    const lines: string[] = [];
    for (const password of breached) {
      const hash = await sha1(password);
      if (hash.startsWith(prefix)) lines.push(`${hash.slice(5)}:42`);
    }
    lines.push('0000000000000000000000000000000000A:0');
    return new Response(lines.join('\r\n'));
  }
  if (url.includes('/turnstile/v0/siteverify')) {
    if (!siteverify) throw new TypeError('network down');
    return Response.json(siteverify);
  }
  throw new Error(`unexpected outbound fetch to ${url}`);
};

const vars = { MAILER: mailer, LOGIN_LOCKED: 'false' };

async function post(path: string, body: Record<string, string>, cookies = {}, ip = freshIp()) {
  return call(app, path, {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams(body),
    cookies,
    ip,
    vars,
  });
}

const get = (path: string, cookies = {}) => call(app, path, { cookies, ip: freshIp(), vars });
const lastCode = () => /^\s+(\d{6})$/m.exec(sent.at(-1)?.text ?? '')?.[1] ?? '';

/** Signs up with a password; returns the new session. */
async function signUp(email = ADDRESS, password = GOOD) {
  const asked = await post('/signup', { email, password, name: 'Ada Lovelace' });
  expect(asked.status).toBe(303);
  expect(asked.headers.get('Location')).toBe('/login/email/code');
  const cookie = setCookies(asked)['__Host-email_code'] ?? '';
  const done = await post(
    '/login/email/code',
    { code: lastCode() },
    { '__Host-email_code': cookie },
  );
  return { done, session: setCookies(done)['__Host-session'] ?? '' };
}

beforeEach(async () => {
  now = NOW;
  sent = [];
  breached = new Set(['password1234', 'Password123!']);
  siteverify = { success: true };
  setOAuthClock(() => now);
  await resetDatabase();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM email_codes'),
    env.DB.prepare('DELETE FROM settings'),
    env.DB.prepare('DELETE FROM password_credentials'),
  ]);
  await loadConfig(env.DB);
  app = createApp({ fetch: outbound, googleJwks: testJwks, now: () => now });
});

describe('hashing', () => {
  it('verifies only the right password, and says when a hash should be renewed', async () => {
    const hash = await hashPassword(env, GOOD);
    expect(hash).toMatch(/^scrypt\$32768\.8\.3\$s\$/);
    expect(await verifyPassword(env, hash, GOOD)).toBe(true);
    expect(await verifyPassword(env, hash, `${GOOD}!`)).toBe(false);
    expect(await verifyPassword(env, 'md5$abc', GOOD)).toBe(false);
    expect(needsRehash(env, hash)).toBe(false);
    // Once PASSWORD_PEPPER is set, old hashes still verify, and are renewed.
    const peppered = envOverride({ PASSWORD_PEPPER: 'a-long-dedicated-pepper-value' });
    expect(await verifyPassword(peppered, hash, GOOD)).toBe(true);
    expect(needsRehash(peppered, hash)).toBe(true);
    expect(await hashPassword(peppered, GOOD)).toMatch(/\$p\$/);
  });

  it('refuses short, personal and breached passwords', async () => {
    expect(await checkPolicy('short', { email: ADDRESS }, outbound)).toBe('too_short');
    expect(await checkPolicy('ada@example.com', { email: ADDRESS }, outbound)).toBe('personal');
    expect(await checkPolicy('2earl2earl2e', { brand: '2earl' }, outbound)).toBe('personal');
    expect(await checkPolicy('Password123!', {}, outbound)).toBe('breached');
    breached.add('a much longer breached one');
    expect(await isBreached('a much longer breached one', outbound)).toBe(true);
    expect(await checkPolicy('a much longer breached one', {}, outbound)).toBe('breached');
    expect(await checkPolicy(GOOD, { email: ADDRESS }, outbound)).toBeNull();
    // Without the breach check, or when the list can't be reached, it passes.
    await saveSetting(env.DB, now, 'password.breach_check', '0');
    expect(await checkPolicy('a much longer breached one', {}, outbound)).toBeNull();
    await saveSetting(env.DB, now, 'password.breach_check', '1');
    const down: typeof fetch = () => Promise.reject(new TypeError('down'));
    expect(await isBreached('a much longer breached one', down)).toBe(false);
  });
});

describe('sign-up', () => {
  it('creates the account only once the address is confirmed', async () => {
    expect((await get('/signup')).status).toBe(200);
    const asked = await post('/signup', { email: ADDRESS, password: GOOD, name: 'Ada' });
    expect(asked.status).toBe(303);
    // Nothing exists yet: the password waits with the code.
    expect(await count('users')).toBe(0);
    expect(sent.at(-1)?.subject).toContain('is your 2earl code');
    const cookie = setCookies(asked)['__Host-email_code'] ?? '';
    const done = await post(
      '/login/email/code',
      { code: lastCode() },
      { '__Host-email_code': cookie },
    );
    expect(done.status).toBe(303);
    expect(done.headers.get('Location')).toMatch(/^\/welcome/);
    expect(await count('users', "primary_email = ? AND display_name = 'Ada'", ADDRESS)).toBe(1);
    expect(await count('identities', "provider = 'email' AND email = ?", ADDRESS)).toBe(1);
    expect(await count('password_credentials')).toBe(1);
    expect(await count('terms_acceptances')).toBe(1);
    expect(await count('audit_events', "event = 'user.created'")).toBe(1);
  });

  it('refuses a weak password before sending anything', async () => {
    const weak = await post('/signup', { email: ADDRESS, password: 'short' });
    expect(weak.status).toBe(400);
    expect(await weak.text()).toContain('too short');
    breached.add('this one leaked somewhere');
    const leaked = await post('/signup', { email: ADDRESS, password: 'this one leaked somewhere' });
    expect(leaked.status).toBe(400);
    expect(await leaked.text()).toContain('known data breaches');
    expect(sent).toHaveLength(0);
  });

  it('answers the same for an address that has an account, and gives it no second one', async () => {
    await signUp();
    const again = await signUp(ADDRESS, 'another long passphrase here');
    expect(again.done.status).toBe(409);
    expect(await count('users')).toBe(1);
  });

  it('is off with the sign-in method', async () => {
    await env.DB.prepare(
      "INSERT INTO settings (key, value, updated_at) VALUES ('method.password', 'off', 0)",
    ).run();
    expect((await get('/signup')).status).toBe(403);
    expect((await get('/login/password')).status).toBe(403);
  });
});

describe('signing in with a password', () => {
  it('signs in with the right password, the same answer for anything else, and locks', async () => {
    await signUp();
    await env.DB.prepare('DELETE FROM sessions').run();
    const wrong = await post('/login/password', { email: ADDRESS, password: 'not it at all' });
    expect(wrong.status).toBe(400);
    const nobody = await post('/login/password', { email: 'nobody@example.com', password: GOOD });
    expect(nobody.status).toBe(400);
    expect(await wrong.text()).toContain('don’t match');
    expect(await nobody.text()).toContain('don’t match');

    const ok = await post('/login/password', {
      email: ADDRESS,
      password: GOOD,
      return_to: '/account',
    });
    expect(ok.status).toBe(303);
    expect(ok.headers.get('Location')).toBe('/account');
    expect(setCookies(ok)['__Host-session']).toBeTruthy();
    expect(await count('sessions', "method = 'password'")).toBe(1);

    for (let i = 0; i < 10; i++) {
      await post('/login/password', { email: ADDRESS, password: `wrong ${String(i)} attempt` });
    }
    const locked = await post('/login/password', { email: ADDRESS, password: GOOD });
    expect(locked.status).toBe(429);
    now += 16 * 60;
    expect((await post('/login/password', { email: ADDRESS, password: GOOD })).status).toBe(303);
    // A dozen scrypt hashes: slow on a busy CI runner.
  }, 30_000);

  it('follows the second-factor rules like every other way in', () => {
    const required = envOverride({ MFA_REQUIRED: 'true' });
    expect(mfaGate(env, { aal: 'aal1', hasFactor: true, method: 'password' })).toBe('challenge');
    expect(mfaGate(required, { aal: 'aal1', hasFactor: false, method: 'password' })).toBe('enrol');
    // Only an account marked exempt (a reviewer's test account) goes without.
    expect(
      mfaGate(required, { aal: 'aal1', hasFactor: false, method: 'password', mfaExempt: true }),
    ).toBeNull();
  });
});

describe('resetting a password', () => {
  it('sets the new password once the code is confirmed, and signs out everywhere', async () => {
    const { session } = await signUp();
    const newPassword = 'a brand new passphrase';
    const asked = await post('/login/password/forgot', { email: ADDRESS, password: newPassword });
    expect(asked.status).toBe(303);
    const cookie = setCookies(asked)['__Host-email_code'] ?? '';
    const done = await post(
      '/login/email/code',
      { code: lastCode() },
      { '__Host-email_code': cookie },
    );
    expect(done.status).toBe(303);
    // The earlier session is gone.
    expect((await get('/account', { '__Host-session': session })).status).toBe(303);
    expect(await count('audit_events', "event = 'password.reset'")).toBe(1);
    await env.DB.prepare('DELETE FROM sessions').run();
    expect((await post('/login/password', { email: ADDRESS, password: GOOD })).status).toBe(400);
    expect((await post('/login/password', { email: ADDRESS, password: newPassword })).status).toBe(
      303,
    );
  });

  it('does nothing for an address without a password', async () => {
    const asked = await post('/login/password/forgot', {
      email: 'someone@example.com',
      password: 'a brand new passphrase',
    });
    // The same answer: a code is sent either way.
    expect(asked.status).toBe(303);
    const cookie = setCookies(asked)['__Host-email_code'] ?? '';
    const done = await post(
      '/login/email/code',
      { code: lastCode() },
      { '__Host-email_code': cookie },
    );
    expect(done.status).toBe(404);
    expect(await count('password_credentials')).toBe(0);
  });
});

describe('the account’s password', () => {
  it('changes only with the current password, and removes it only when another way in exists', async () => {
    const { session } = await signUp();
    const cookies = { '__Host-session': session };
    expect((await get('/account/security/password', cookies)).status).toBe(200);
    const wrong = await post(
      '/account/security/password',
      { action: 'set', current: 'not the password', password: 'another long passphrase' },
      cookies,
    );
    expect(wrong.status).toBe(400);
    const changed = await post(
      '/account/security/password',
      { action: 'set', current: GOOD, password: 'another long passphrase' },
      cookies,
    );
    expect(changed.status).toBe(303);
    expect(changed.headers.get('Location')).toBe('/account/security?done=password_changed');
    // An email-code account keeps its email method, so the password can go.
    const removed = await post('/account/security/password', { action: 'remove' }, cookies);
    expect(removed.headers.get('Location')).toBe('/account/security?done=password_removed');
    expect(await count('password_credentials')).toBe(0);
  });
});

describe('captcha', () => {
  async function turnOn() {
    await saveText(env.DB, now, 'captcha.site_key', '0x4AAAAAAATestSiteKey');
    expect(await saveCaptchaSecret(env, now, '0x4AAAAAAATestSecretKey')).toBe(true);
  }

  it('asks nothing until a site key and a secret key are set', async () => {
    const page = await get('/signup');
    expect(await page.text()).not.toContain('cf-turnstile');
    await turnOn();
    const asked = await get('/signup');
    const html = await asked.text();
    expect(html).toContain('class="cf-turnstile captcha"');
    expect(html).toContain('data-action="signup"');
    expect(html).toContain('challenges.cloudflare.com/turnstile/v0/api.js');
    expect(routePolicy(asked.headers.get('Content-Security-Policy'))).toBe(CAPTCHA_CSP);
  });

  it('refuses a form without a valid answer, and lets a checked one through', async () => {
    await turnOn();
    const missing = await post('/signup', { email: ADDRESS, password: GOOD });
    expect(missing.status).toBe(400);
    siteverify = { success: false };
    const failed = await post('/signup', {
      email: ADDRESS,
      password: GOOD,
      'cf-turnstile-response': 'token',
    });
    expect(failed.status).toBe(400);
    siteverify = { success: true, action: 'password_signin' };
    const wrongForm = await post('/signup', {
      email: ADDRESS,
      password: GOOD,
      'cf-turnstile-response': 'token',
    });
    expect(wrongForm.status).toBe(400);
    siteverify = { success: true, action: 'signup', hostname: new URL(env.ISSUER).hostname };
    const passed = await post('/signup', {
      email: ADDRESS,
      password: GOOD,
      'cf-turnstile-response': 'token',
    });
    expect(passed.status).toBe(303);
    expect(sent).toHaveLength(1);
  });

  it('refuses when Cloudflare can’t be reached, unless set to let it through', async () => {
    await turnOn();
    siteverify = null;
    const body = { email: ADDRESS, 'cf-turnstile-response': 'token' };
    expect((await post('/login/email', body)).status).toBe(400);
    await saveSetting(env.DB, now, 'captcha.fail_open', '1');
    expect((await post('/login/email', body)).status).toBe(303);
  });

  it('asks a quiet network nothing on the password and code forms, when adaptive (§4.54)', async () => {
    await turnOn();
    await saveSetting(env.DB, now, 'captcha.after_attempts', '3');
    const ip = '198.51.100.7';
    const page = async () => (await call(app, '/login/password', { ip, vars })).text();
    expect(await page()).not.toContain('cf-turnstile');
    // Sign-up still asks: adaptive is for the sign-in forms.
    expect(await (await get('/signup')).text()).toContain('cf-turnstile');
    for (let i = 0; i < 2; i += 1) {
      const wrong = await post('/login/password', { email: ADDRESS, password: 'not it' }, {}, ip);
      expect(wrong.status).toBe(400);
      expect(await wrong.text()).not.toContain('cf-turnstile');
    }
    // The third failure makes the network busy: the page it answers already asks.
    const third = await post('/login/password', { email: ADDRESS, password: 'not it' }, {}, ip);
    expect(await third.text()).toContain('cf-turnstile');
    expect(await page()).toContain('cf-turnstile');
    const unchecked = await post('/login/password', { email: ADDRESS, password: GOOD }, {}, ip);
    expect(await unchecked.text()).toContain('Confirm you’re a person');
    // Another network is still quiet.
    expect((await post('/login/email', { email: ADDRESS })).status).toBe(303);
  });

  it('can be switched off per form', async () => {
    await turnOn();
    await saveSetting(env.DB, now, 'captcha.email_code', '0');
    expect((await post('/login/email', { email: ADDRESS })).status).toBe(303);
    expect((await post('/signup', { email: ADDRESS, password: GOOD })).status).toBe(400);
  });
});
