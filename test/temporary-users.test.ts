import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { base64url, hmacHex } from '../src/crypto';
import { codeMail, sendMail } from '../src/mail';
import { mfaGate } from '../src/mfa';
import { setOAuthClock } from '../src/oauth';
import { userClaims } from '../src/oidc';
import { verifyPassword } from '../src/passwords';
import { getSession } from '../src/sessions';
import {
  createTemporaryUser,
  expiredTemporaryUsers,
  extendTemporaryUser,
  localPart,
  resetTemporaryPassword,
  slug,
} from '../src/temporary-users';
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
} from './helpers';

/** DESIGN §4.47: temporary users. */

const FORM = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Origin: ORIGIN,
  'Sec-Fetch-Site': 'same-origin',
};

let now: number;
let sent: { to: string }[];
let app: ReturnType<typeof createApp>;
const mailer = {
  send: (message: { to: string }) => {
    sent.push(message);
    return Promise.resolve({ messageId: 'm' });
  },
};
const noOutbound: typeof fetch = () => Promise.reject(new TypeError('offline'));

const post = (path: string, body: Record<string, string>, cookies = {}) =>
  call(app, path, {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams(body),
    cookies,
    ip: freshIp(),
    vars: { MAILER: mailer },
  });

async function make(overrides: Partial<Parameters<typeof createTemporaryUser>[2]> = {}) {
  const made = await createTemporaryUser(env, now, {
    label: 'OpenAI review',
    purpose: 'review',
    days: 14,
    mfaExempt: true,
    captchaExempt: false,
    createdBy: null,
    ...overrides,
  });
  if (!made.ok) throw new Error(made.reason);
  return made;
}

beforeEach(async () => {
  now = NOW;
  sent = [];
  setOAuthClock(() => now);
  await resetDatabase();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM temporary_users'),
    env.DB.prepare('DELETE FROM password_credentials'),
    env.DB.prepare('DELETE FROM email_codes'),
  ]);
  app = createApp({ fetch: noOutbound, googleJwks: testJwks, now: () => now });
});

describe('making one', () => {
  it('gets a readable generated address at the instance’s domain, and a strong password', async () => {
    expect(slug('OpenAI review')).toBe('openai-review');
    expect(localPart('')).toMatch(/^[a-z]+-[a-z]+-\d{2}$/);
    const made = await make();
    expect(made.email).toMatch(/^openai-review-[a-z]+-\d{2}@2earl\.com$/);
    expect(made.password).toMatch(/^[A-Za-z0-9]{8}-[A-Za-z0-9]{8}-[A-Za-z0-9]{8}$/);
    expect(made.expiresAt).toBe(now + 14 * 86_400);
    expect(await count('users', 'primary_email = ?', made.email)).toBe(1);
    // No sign-in method but the password: no identity, so no verified address.
    expect(await count('identities')).toBe(0);
    // Two of the same name get different addresses.
    const other = await make();
    expect(other.email).not.toBe(made.email);
  });

  it('refuses too long a life', async () => {
    const tooLong = await createTemporaryUser(env, now, {
      label: 'Pilot',
      purpose: 'pilot',
      days: 400,
      mfaExempt: false,
      captchaExempt: false,
      createdBy: null,
    });
    expect(tooLong).toEqual({ ok: false, reason: 'invalid_days' });
  });
});

describe('signing in', () => {
  it('signs in with the address and password, without a second factor when exempt', async () => {
    const made = await make();
    const response = await post('/login/password', { email: made.email, password: made.password });
    expect(response.status).toBe(303);
    const cookie = setCookies(response)['__Host-session'];
    const session = await getSession(env.DB, env.SESSION_PEPPER, now, cookie);
    expect(session).toMatchObject({ method: 'password', mfaExempt: true, temporary: true });
    const required = envOverride({ MFA_REQUIRED: 'true' });
    expect(mfaGate(required, session ?? { aal: 'aal1', hasFactor: false })).toBeNull();
    expect(await count('temporary_users', 'last_login_at = ?', now)).toBe(1);
  });

  it('needs a second factor when staff didn’t exempt it', async () => {
    const made = await make({ mfaExempt: false });
    const response = await post('/login/password', { email: made.email, password: made.password });
    const session = await getSession(
      env.DB,
      env.SESSION_PEPPER,
      now,
      setCookies(response)['__Host-session'],
    );
    expect(session?.mfaExempt).toBe(false);
    expect(
      mfaGate(envOverride({ MFA_REQUIRED: 'true' }), session ?? { aal: 'aal1', hasFactor: false }),
    ).toBe('enrol');
  });

  it('can’t add another way in', async () => {
    const made = await make();
    const response = await post('/login/password', { email: made.email, password: made.password });
    const cookies = { '__Host-session': setCookies(response)['__Host-session'] ?? '' };
    expect((await post('/account/methods/email', { email: 'x@example.com' }, cookies)).status).toBe(
      403,
    );
  });

  it('stops at expiry, before the cron deletes it, and a new password ends the old one', async () => {
    const made = await make({ days: 1 });
    const response = await post('/login/password', { email: made.email, password: made.password });
    const cookie = setCookies(response)['__Host-session'];
    const password = (await resetTemporaryPassword(env, now, made.userId)) ?? '';
    expect(await getSession(env.DB, env.SESSION_PEPPER, now, cookie)).toBeNull();
    expect((await post('/login/password', { email: made.email, password })).status).toBe(303);

    expect(await extendTemporaryUser(env.DB, now, made.userId, 1)).toBe(now + 86_400);
    now += 86_400 + 1;
    expect(await expiredTemporaryUsers(env.DB, now)).toEqual([made.userId]);
    expect((await post('/login/password', { email: made.email, password })).status).toBe(403);
  });
});

describe('its address', () => {
  it('is never mailed, and is not called verified', async () => {
    const made = await make();
    const mailEnv = { ...env, MAILER: mailer } as unknown as Env;
    expect(await sendMail(mailEnv, made.email, codeMail('sign_in', '123456', 'https://x'))).toBe(
      true,
    );
    // Asking for a sign-in code answers as for any address, and sends nothing.
    const asked = await post('/login/email', { email: made.email });
    expect(asked.status).toBe(303);
    expect(sent).toEqual([]);
    const claims = await userClaims(env.DB, made.userId, ['email']);
    expect(claims).toMatchObject({ email: made.email, email_verified: false });
  });
});

describe('test accounts from before (migration 0049)', () => {
  it('keep their password, verified in its old form', async () => {
    const salt = 'c2FsdC1mb3ItdGVzdA';
    const password = 'abcdefgh-ijkmnpqr-stuvwxyz';
    const keyed = await hmacHex(env.SESSION_PEPPER, `test-account-password:${password}`);
    const material = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(keyed),
      'PBKDF2',
      false,
      ['deriveBits'],
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        hash: 'SHA-256',
        salt: new TextEncoder().encode(salt),
        iterations: 100_000,
      },
      material,
      256,
    );
    const stored = `pbkdf2-test$100000$${salt}$${base64url(new Uint8Array(bits))}`;
    expect(await verifyPassword(env, stored, password)).toBe(true);
    expect(await verifyPassword(env, stored, `${password}x`)).toBe(false);
  });
});
