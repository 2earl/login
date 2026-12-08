import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import {
  collectMissing,
  fromPreferences,
  localizeHtml,
  pickLocale,
  uiLocalesOf,
} from '../src/i18n';
import { codeMail, sendMail } from '../src/mail';
import { accountLocale, saveAccountLocale } from '../src/preferences';
import { setOAuthClock } from '../src/oauth';
import {
  FakeGoogle,
  NOW,
  call,
  freshIp,
  resetDatabase,
  setCookies,
  signIn,
  testJwks,
} from './helpers';

/** DESIGN §4.31: languages. */

interface Sent {
  to: string;
  subject: string;
  text: string;
  html: string;
}

let google: FakeGoogle;
let app: ReturnType<typeof createApp>;

beforeEach(async () => {
  setOAuthClock(() => NOW);
  await resetDatabase();
  google = new FakeGoogle();
  app = createApp({
    fetch: (input, init) => google.fetch(input, init),
    googleJwks: testJwks,
    now: () => NOW,
  });
});

describe('choosing the language', () => {
  it('reads Accept-Language and ui_locales by preference', () => {
    expect(fromPreferences('de-DE,tr;q=0.8,en;q=0.5')).toBe('tr');
    expect(fromPreferences('en-GB,tr;q=0.9')).toBe('en');
    expect(fromPreferences('tr-TR')).toBe('tr');
    expect(fromPreferences('fr, de')).toBeNull();
    expect(fromPreferences('tr en')).toBe('tr');
  });

  it('prefers an explicit choice, then the account, the cookie, the browser', () => {
    expect(pickLocale({ query: 'en', acceptLanguage: 'tr' })).toBe('en');
    expect(pickLocale({ uiLocales: 'tr', cookie: 'en' })).toBe('tr');
    // The account's language is every app's: a change made elsewhere wins over this cookie.
    expect(pickLocale({ cookie: 'tr', account: 'en', acceptLanguage: 'en' })).toBe('en');
    expect(pickLocale({ cookie: 'tr', acceptLanguage: 'en' })).toBe('tr');
    expect(pickLocale({ account: 'tr', acceptLanguage: 'en' })).toBe('tr');
    expect(pickLocale({ acceptLanguage: 'tr-TR,tr;q=0.9' })).toBe('tr');
    expect(pickLocale({ query: 'xx', acceptLanguage: 'fr' })).toBe('en');
  });

  it('serves the sign-in page in Turkish to a Turkish browser', async () => {
    const response = await call(app, '/login', { headers: { 'Accept-Language': 'tr-TR,tr' } });
    const html = await response.text();
    expect(response.headers.get('Content-Language')).toBe('tr');
    expect(html).toContain('<html lang="tr">');
    expect(html).toContain('Google ile devam et');
    expect(html).toContain('href="https://2earl.com/tr/privacy"');
    // The switcher names every language in its own words, and keeps the page's address.
    expect(html).toContain('lang="en" translate="no" hreflang="en">English</a>');
    expect(html).toContain('aria-current="true">Türkçe</a>');
  });

  it('remembers ?lang= in a cookie', async () => {
    const chosen = await call(app, '/login?lang=tr');
    const cookie = chosen.headers.get('Set-Cookie') ?? '';
    expect(cookie).toContain('__Host-lang=tr');
    expect(cookie).toContain('Secure');
    const later = await call(app, '/login', { cookies: { '__Host-lang': 'tr' } });
    expect(await later.text()).toContain('Google ile devam et');
    const english = await call(app, '/login?lang=en', { headers: { 'Accept-Language': 'tr' } });
    expect(await english.text()).toContain('Continue with Google');
  });

  it('saves the language on the account, for its emails', async () => {
    const { session } = await signIn(app, google);
    await call(app, '/account?lang=tr', {
      cookies: { '__Host-session': session ?? '' },
      ip: freshIp(),
    });
    const row = await env.DB.prepare('SELECT locale FROM users').first<{ locale: string }>();
    expect(row?.locale).toBe('tr');
  });
});

describe('ui_locales from the OAuth client', () => {
  const authorize = (locales: string) =>
    `/authorize?response_type=code&client_id=c&ui_locales=${encodeURIComponent(locales)}`;
  const login = (locales: string, extra = '') =>
    `/login?return_to=${encodeURIComponent(authorize(locales))}${extra}`;
  const TR = 'Google ile devam et';
  const EN = 'Continue with Google';

  it('reads ui_locales only from a return_to to /authorize', () => {
    expect(uiLocalesOf(authorize('tr'))).toBe('tr');
    expect(uiLocalesOf('/account?ui_locales=tr')).toBeNull();
    expect(uiLocalesOf('//evil.example/authorize?ui_locales=tr')).toBeNull();
    expect(uiLocalesOf(null)).toBeNull();
  });

  it('ranks ?lang=, ui_locales, the sign-in’s ui_locales, account, cookie, browser, English', () => {
    expect(pickLocale({ query: 'en', uiLocales: 'tr', cookie: 'tr' })).toBe('en');
    expect(pickLocale({ query: 'tr', uiLocales: 'en' })).toBe('tr');
    expect(pickLocale({ uiLocales: 'tr', flow: 'en', account: 'en', cookie: 'en' })).toBe('tr');
    expect(pickLocale({ uiLocales: 'en', cookie: 'tr', acceptLanguage: 'tr' })).toBe('en');
    expect(pickLocale({ uiLocales: 'fr de', cookie: 'tr' })).toBe('tr');
    expect(pickLocale({ flow: 'tr', account: 'en', cookie: 'en' })).toBe('tr');
    expect(pickLocale({ cookie: 'tr', acceptLanguage: 'en' })).toBe('tr');
    expect(pickLocale({ acceptLanguage: 'tr' })).toBe('tr');
    expect(pickLocale({})).toBe('en');
  });

  it('shows /login in the client’s language on first load, over a remembered one', async () => {
    const tr = await call(app, login('tr'), { cookies: { '__Host-lang': 'en' } });
    expect(tr.headers.get('Content-Language')).toBe('tr');
    expect(await tr.text()).toContain(TR);
    const en = await call(app, login('en'), {
      cookies: { '__Host-lang': 'tr' },
      headers: { 'Accept-Language': 'tr' },
    });
    expect(en.headers.get('Content-Language')).toBe('en');
    expect(await en.text()).toContain(EN);
  });

  it('lets the switcher (?lang=) win over ui_locales, and remembers that choice', async () => {
    const picked = await call(app, login('tr', '&lang=en'), {
      cookies: { '__Host-flow-lang': 'tr' },
    });
    expect(await picked.text()).toContain(EN);
    const cookies = setCookies(picked);
    expect(cookies['__Host-lang']).toBe('en');
    expect(cookies['__Host-flow-lang']).toBe('');
  });

  it('keeps the client’s language for the rest of the sign-in, not past the user’s pick', async () => {
    const first = await call(app, login('tr'), { cookies: { '__Host-lang': 'en' } });
    const flow = setCookies(first)['__Host-flow-lang'];
    expect(flow).toBe('tr');
    expect(first.headers.get('Set-Cookie')).toContain('Max-Age=1800');
    // A later page of the same sign-in has no return_to (the email-code page, say).
    const later = await call(app, '/login', {
      cookies: { '__Host-lang': 'en', '__Host-flow-lang': flow ?? '' },
    });
    expect(await later.text()).toContain(TR);
    // ui_locales doesn't change the remembered language.
    expect(setCookies(first)['__Host-lang']).toBeUndefined();
  });
});

describe('one language for every app', () => {
  it('follows the account when another app changed it, and updates this browser’s cookie', async () => {
    const { session } = await signIn(app, google);
    const cookies = { '__Host-session': session ?? '', '__Host-lang': 'en' };
    await call(app, '/account', { cookies, ip: freshIp() });
    // Another app saves Turkish through the RPC (src/preferences.ts).
    expect(await saveAccountLocale(env.DB, NOW, await onlyUser(), 'tr')).toBe(true);
    const page = await call(app, '/account', { cookies, ip: freshIp() });
    expect(page.headers.get('Content-Language')).toBe('tr');
    expect(page.headers.get('Set-Cookie') ?? '').toContain('__Host-lang=tr');
    expect(await accountLocale(env.DB, await onlyUser())).toBe('tr');
  });

  it('refuses a language login doesn’t offer, and an unknown account', async () => {
    await signIn(app, google);
    expect(await saveAccountLocale(env.DB, NOW, await onlyUser(), 'xx')).toBe(false);
    expect(await saveAccountLocale(env.DB, NOW, 'no-such-user', 'tr')).toBe(false);
    expect(await accountLocale(env.DB, 'no-such-user')).toBeNull();
  });
});

async function onlyUser(): Promise<string> {
  const row = await env.DB.prepare('SELECT id FROM users').first<{ id: string }>();
  return row?.id ?? '';
}

describe('translating', () => {
  it('moves inline elements with the words, and keeps what isn’t to be translated', () => {
    const html =
      '<!doctype html><html lang="en"><head><title>Delete account · 2earl</title></head><body>' +
      '<p>By continuing, you agree to the <a href="https://2earl.com/terms">Terms of service</a> and acknowledge the <a href="https://2earl.com/privacy">Privacy policy</a>.</p>' +
      '<input placeholder="Email address"><span translate="no">Delete</span>' +
      '<p>Reference: <code>Delete</code></p></body></html>';
    const out = localizeHtml(html, 'tr');
    expect(out).toContain('<html lang="tr">');
    expect(out).toContain('<title>Hesabı sil · 2earl</title>');
    expect(out).toContain(
      '<p>Devam ederek <a href="https://2earl.com/tr/terms">Kullanım koşullarını</a> kabul etmiş ve <a href="https://2earl.com/tr/privacy">Gizlilik politikasını</a> okumuş olursunuz.</p>',
    );
    expect(out).toContain('placeholder="E-posta adresi"');
    expect(out).toContain('<span translate="no">Delete</span>');
    expect(out).toContain('<p>Referans: <code>Delete</code></p>');
  });

  it('fills placeholders and translates month names', () => {
    const out = localizeHtml('<p>Joined 9 November 2025</p><p>Ada <span>Owner</span></p>', 'tr');
    expect(out).toContain('<p>9 Kasım 2025 tarihinde katıldı</p>');
    expect(out).toContain('<p>Ada <span>Sahip</span></p>');
  });

  it('sends emails in the recipient’s language', async () => {
    const sent: Sent[] = [];
    const mailer = {
      send: (m: Sent) => {
        sent.push(m);
        return Promise.resolve({ messageId: 'm' });
      },
    };
    const mailEnv = { ...env, MAILER: mailer } as unknown as Env;
    await sendMail(
      mailEnv,
      'someone@example.org',
      codeMail('sign_in', '123456', 'https://login.2earl.com/login/email/x'),
      'tr',
    );
    expect(sent[0]?.subject).toBe('2earl kodunuz: 123456');
    expect(sent[0]?.text).toContain('2earl’e giriş yapmak ya da hesabınızı oluşturmak için');
    expect(sent[0]?.html).toContain('<html lang="tr">');
    expect(sent[0]?.html).toContain('https://2earl.com/tr/privacy');
  });
});

describe('coverage', () => {
  it('has every sentence of the pages people use most', async () => {
    const missing = collectMissing();
    const { session } = await signIn(app, google);
    const cookies = { '__Host-session': session ?? '', '__Host-lang': 'tr' };
    for (const path of [
      '/account',
      '/account/security',
      '/account/sessions',
      '/account/apps',
      '/account/orgs',
      '/account/data',
      '/account/delete',
      '/account/security/password',
      '/logout',
    ]) {
      const response = await call(app, path, { cookies, ip: freshIp() });
      expect(response.status, path).toBeLessThan(400);
    }
    for (const path of [
      '/login',
      '/login/sso',
      '/device',
      '/not-a-page',
      '/signup',
      '/login/password',
      '/login/password/forgot',
    ]) {
      await call(app, path, { cookies: { '__Host-lang': 'tr' }, ip: freshIp() });
    }
    // The sign-out screen an app sends people to (RP-Initiated Logout).
    await call(app, '/oidc/logout?client_id=unknown', { cookies, ip: freshIp() });
    // Names from the test data are the person's own words, not ours.
    const ours = [...missing].filter((m) => !/^(Owner Example)$/.test(m));
    expect(ours).toEqual([]);
  });
});

describe('icons beside words', () => {
  it('leaves a decorative icon outside the sentence it sits beside', () => {
    const svg = '<svg class="icon" aria-hidden="true"><path d="M0 0"/></svg>';
    const html = `<!doctype html><html lang="en"><body><nav><a href="/account">${svg}<span>Overview</span></a><a href="/account/sessions">${svg}<span>Devices</span></a></nav></body></html>`;
    const tr = localizeHtml(html, 'tr');
    expect(tr).toContain(`${svg}<span>Genel bakış</span>`);
    expect(tr).toContain('<span>Cihazlar</span>');
    // An icon and bare text in one element: the text is still the sentence.
    const bare = localizeHtml(
      `<!doctype html><html lang="en"><body><p>${svg} Second factor on</p></body></html>`,
      'tr',
    );
    expect(bare).toContain(`${svg}İkinci doğrulama adımı açık`);
  });
});
