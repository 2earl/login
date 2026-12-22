import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { flowClientId, pickAppBrand } from '../src/app-brand';
import {
  FakeGoogle,
  ORIGIN,
  call,
  freshIp,
  makeApp,
  resetDatabase,
  setCookies,
  signIn,
} from './helpers';

/** People arriving from an Emanet app read "Emanet", not "2earl" (DESIGN §4.59). */

const SAHA = 'https://saha.emanet.dev/oauth/client.json';
const OTHER = 'https://promptshare.cc/oauth/client.json';
const COOKIE = '__Host-flow-app';

interface Sent {
  subject: string;
  text: string;
  html?: string;
  from: { email: string; name: string };
}

let google: FakeGoogle;
let app: ReturnType<typeof makeApp>;
let sent: Sent[];
const vars = {
  LOGIN_LOCKED: 'false',
  MAILER: {
    send: (message: Sent) => {
      sent.push(message);
      return Promise.resolve({ messageId: 'm' });
    },
  },
} as unknown as Partial<Record<keyof Env, unknown>>;

const login = (client: string, extra = '') =>
  `/login?return_to=${encodeURIComponent(`/authorize?response_type=code&client_id=${encodeURIComponent(client)}`)}${extra}`;

/** What a person reads: no tags, no addresses in attributes. */
const visible = (html: string) =>
  html
    .replace(/<(script|style)[\s\S]*?<\/\1>/g, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ');

beforeEach(async () => {
  await resetDatabase();
  await env.DB.prepare('DELETE FROM email_codes').run();
  google = new FakeGoogle();
  app = makeApp(google);
  sent = [];
});

describe('the product a sign-in is for', () => {
  it('comes from the client on the request, by its exact ID', () => {
    expect(flowClientId(new URL(`${ORIGIN}${login(SAHA)}`))).toBe(SAHA);
    expect(flowClientId(new URL(`${ORIGIN}/oidc/logout?client_id=x`))).toBe('x');
    expect(flowClientId(new URL(`${ORIGIN}/login?return_to=//evil.example`))).toBeNull();
    expect(pickAppBrand(SAHA, null)?.name).toBe('Emanet');
    expect(pickAppBrand(`${SAHA}?x`, null)).toBeNull();
    expect(pickAppBrand('https://saha.emanet.dev.evil.example/oauth/client.json', null)).toBeNull();
    // Another client wins over what was remembered.
    expect(pickAppBrand(OTHER, 'emanet')).toBeNull();
    expect(pickAppBrand(null, 'emanet')?.name).toBe('Emanet');
  });

  it.each(['en', 'tr'])('is the only name on the sign-in pages (%s)', async (lang) => {
    const first = await call(app, login(SAHA, `&lang=${lang}`), { vars });
    expect(setCookies(first)[COOKIE]).toBe('emanet');
    const html = await first.text();
    expect(html).toContain('· Emanet</title>');
    expect(html).toContain('<span class="brand-name">Emanet</span>');
    // The terms and the privacy policy are still those of who runs the sign-in.
    expect(html).toContain(`href="https://2earl.com/${lang === 'tr' ? 'tr/' : ''}privacy"`);
    expect(visible(html)).not.toMatch(/2earl/i);
    const cookies = { [COOKIE]: 'emanet', '__Host-lang': lang };
    for (const path of ['/login', '/signup', '/login/password', '/login/sso', '/logout']) {
      const page = await call(app, path, { cookies, vars, ip: freshIp() });
      expect(visible(await page.text()), path).not.toMatch(/2earl/i);
    }
  });

  it('stays 2earl for every other app, and drops the remembered product', async () => {
    const page = await call(app, login(OTHER), { cookies: { [COOKIE]: 'emanet' }, vars });
    expect(setCookies(page)[COOKIE]).toBe('');
    expect(await page.text()).toContain('<span class="brand-name">2earl</span>');
    const plain = await call(app, '/login', { vars });
    expect(await plain.text()).toContain('<span class="brand-name">2earl</span>');
  });

  it.each([
    ['en', 'is your Emanet code'],
    ['tr', 'Emanet kodunuz: '],
  ])('names the product in the code email (%s)', async (lang, subject) => {
    const ask = (cookies: Record<string, string>) =>
      call(app, '/login/email', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: ORIGIN,
          'Sec-Fetch-Site': 'same-origin',
        },
        body: new URLSearchParams({ email: `${lang}@example.com` }),
        cookies: { '__Host-lang': lang, ...cookies },
        ip: freshIp(),
        vars,
      });
    const response = await ask({ [COOKIE]: 'emanet' });
    const mail = sent.at(-1);
    expect(mail?.from.name).toBe('Emanet');
    expect(mail?.subject).toContain(subject);
    expect(
      `${mail?.subject ?? ''} ${visible(mail?.html ?? '')}`.replace(/https:\S+/g, ''),
    ).not.toMatch(/2earl/i);
    expect((mail?.text ?? '').replace(/https:\S+/g, '')).not.toMatch(/2earl/i);
    expect(mail?.text).toContain('Emanet · https://emanet.dev');
    const code = await call(app, '/login/email/code', {
      cookies: {
        '__Host-lang': lang,
        [COOKIE]: 'emanet',
        '__Host-email_code': setCookies(response)['__Host-email_code'] ?? '',
      },
      ip: freshIp(),
      vars,
    });
    expect(visible(await code.text())).not.toMatch(/2earl/i);
    await ask({});
    expect(sent.at(-1)?.from.name).toBe('2earl');
  });

  it.each(['en', 'tr'])(
    'is on the sign-out screen, which says every app is signed out, but not in the account (%s)',
    async (lang) => {
      const { session } = await signIn(app, google);
      const cookies = {
        '__Host-session': session ?? '',
        '__Host-lang': lang,
        [COOKIE]: 'emanet',
      };
      const out = visible(await (await call(app, `/logout?lang=${lang}`, { cookies })).text());
      expect(out).not.toMatch(/2earl/i);
      expect(out).toContain(
        lang === 'tr' ? 'Bu tarayıcıdaki tüm uygulamalar' : 'All apps in this browser',
      );
      const account = await call(app, '/account', { cookies, ip: freshIp() });
      expect(await account.text()).toContain('<span class="brand-name">2earl</span>');
    },
  );
});
