import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { loadConfig, saveSetting } from '../src/config';
import { deviceHash, listDevices, trustDevice } from '../src/known-devices';
import { mfaGate } from '../src/mfa';
import { setOAuthClock } from '../src/oauth';
import { getSession } from '../src/sessions';
import {
  FakeGoogle,
  NOW,
  ORIGIN,
  call,
  count,
  freshIp,
  makeApp,
  resetDatabase,
  setCookies,
  signIdToken,
  startLogin,
} from './helpers';

/** DESIGN §4.50: known browsers, new-sign-in email, remembering a browser for the second factor. */

let google: FakeGoogle;
let app: ReturnType<typeof makeApp>;
let sent: { to: string; subject: string }[];
const mailer = {
  send: (m: { to: string; subject: string }) => {
    sent.push(m);
    return Promise.resolve({ messageId: 'm' });
  },
};

/** A Google sign-in from a browser that holds `device` (or none). */
async function signInFrom(device: string | null) {
  const ip = freshIp();
  const login = await startLogin(app, ip);
  google.nextIdToken = await signIdToken({ nonce: login.nonce });
  const callback = await call(
    app,
    `/callback/google?code=auth-code&state=${encodeURIComponent(login.state)}`,
    {
      ip,
      cookies: {
        '__Host-login_tx': login.txCookie,
        ...(device ? { '__Host-device': device } : {}),
      },
      headers: { 'User-Agent': 'Mozilla/5.0 (Macintosh) Firefox/140.0' },
      vars: { MAILER: mailer },
    },
  );
  const cookies = setCookies(callback);
  return { session: cookies['__Host-session'] ?? '', device: cookies['__Host-device'] ?? device };
}

const newSignInMails = () => sent.filter((m) => m.subject.includes('New sign-in')).length;

beforeEach(async () => {
  sent = [];
  setOAuthClock(() => NOW);
  await resetDatabase();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM known_devices'),
    env.DB.prepare("DELETE FROM settings WHERE key LIKE 'config.%'"),
  ]);
  await loadConfig(env.DB);
  google = new FakeGoogle();
  app = makeApp(google);
});

describe('new browsers', () => {
  it('gives a browser a device cookie, and emails only when another browser signs in', async () => {
    const first = await signInFrom(null);
    expect(first.device).toMatch(/^[A-Za-z0-9_-]{20,}$/);
    // The account's first sign-in: nothing to compare with.
    expect(newSignInMails()).toBe(0);
    await signInFrom(first.device);
    expect(newSignInMails()).toBe(0);
    await signInFrom(null);
    expect(newSignInMails()).toBe(1);
    expect(await count('known_devices')).toBe(2);
  });

  it('can be switched off', async () => {
    await saveSetting(env.DB, NOW, 'signin.new_device_email', '0');
    await signInFrom(null);
    await signInFrom(null);
    expect(newSignInMails()).toBe(0);
  });

  it('can be forgotten, so the next sign-in there is new again', async () => {
    const first = await signInFrom(null);
    const forgot = await call(app, '/account/browsers/forget', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: ORIGIN,
        'Sec-Fetch-Site': 'same-origin',
      },
      body: new URLSearchParams({ device: 'all' }),
      cookies: { '__Host-session': first.session },
      ip: freshIp(),
    });
    expect(forgot.headers.get('Location')).toBe('/account/security?done=browsers_forgotten');
    expect(await count('known_devices')).toBe(0);
  });
});

describe('remembering a browser for the second factor', () => {
  it('is off by default, and once on lets that browser skip the challenge only', async () => {
    const first = await signInFrom(null);
    const userId = (await env.DB.prepare('SELECT id FROM users').first<{ id: string }>())?.id ?? '';
    const hash = await deviceHash(env.SESSION_PEPPER, first.device ?? '');
    expect(await trustDevice(env.DB, NOW, userId, hash)).toBe(false);

    await saveSetting(env.DB, NOW, 'mfa.remember_days', '30');
    expect(await trustDevice(env.DB, NOW, userId, hash)).toBe(true);
    expect((await listDevices(env.DB, userId))[0]?.trustedUntil).toBe(NOW + 30 * 86_400);

    const here = await getSession(env.DB, env.SESSION_PEPPER, NOW, first.session);
    expect(here?.deviceTrusted).toBe(true);
    expect(mfaGate(env, { ...(here ?? { aal: 'aal1' as const }), hasFactor: true })).toBeNull();

    const elsewhere = await signInFrom(null);
    const there = await getSession(env.DB, env.SESSION_PEPPER, NOW, elsewhere.session);
    expect(there?.deviceTrusted).toBe(false);
    expect(mfaGate(env, { ...(there ?? { aal: 'aal1' as const }), hasFactor: true })).toBe(
      'challenge',
    );

    // An organization that requires a second factor isn't satisfied by a remembered browser.
    expect(
      mfaGate(env, {
        aal: 'aal1',
        hasFactor: true,
        deviceTrusted: true,
        user: { policy: { requireFactor: true, passkeysOnly: false } },
      }),
    ).toBe('challenge');

    // Expired.
    const later = await getSession(env.DB, env.SESSION_PEPPER, NOW + 31 * 86_400, first.session);
    expect(later?.deviceTrusted ?? false).toBe(false);
  });
});
