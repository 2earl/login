import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { iconLinks, letterIcon, loadIcon, sniffImage } from '../src/app-icons';
import { setOAuthClock } from '../src/oauth';
import { ensureCatalog, upsertService } from '../src/service-registry';
import { FakeGoogle, NOW, call, resetDatabase, signIn, testJwks } from './helpers';

/** DESIGN §4.56: app and service icons instead of their first letter. */

const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);

let google: FakeGoogle;
let session: string;
let fetched: string[];
let sites: Record<string, Response | (() => Response)>;

function makeIconApp() {
  const fetchFn = (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new Request(input, init).url;
    if (url in sites) {
      fetched.push(url);
      const answer = sites[url];
      const res = typeof answer === 'function' ? answer() : (answer as Response).clone();
      return Promise.resolve(res);
    }
    return google.fetch(input, init);
  };
  return createApp({ fetch: fetchFn, googleJwks: testJwks, now: () => NOW });
}

beforeEach(async () => {
  setOAuthClock(() => NOW);
  await resetDatabase();
  await env.DB.exec("DELETE FROM app_icons; DELETE FROM registered_services WHERE id = 'billing'");
  google = new FakeGoogle();
  fetched = [];
  sites = {};
  session = (await signIn(makeIconApp(), google)).session ?? '';
  await upsertService(
    env.DB,
    NOW,
    {
      id: 'billing',
      name: 'Billing',
      resource: 'https://billing.example/api',
      scopes: { 'billing:account': 'Sign in to Billing' },
      firstPartyClients: { 'billing:account': ['https://billing.example/oauth/client.json'] },
    },
    null,
  );
  await ensureCatalog(env.DB);
});

describe('icons', () => {
  it('are checked by their bytes, and an SVG with script is refused', () => {
    expect(sniffImage(PNG)).toBe('image/png');
    expect(sniffImage(new Uint8Array([0xff, 0xd8, 0xff, 0xe0]))).toBe('image/jpeg');
    expect(sniffImage(new Uint8Array([0, 0, 1, 0, 1, 0]))).toBe('image/x-icon');
    const svg = (text: string) => sniffImage(new TextEncoder().encode(text));
    expect(svg('<svg xmlns="http://www.w3.org/2000/svg"><circle r="4"/></svg>')).toBe(
      'image/svg+xml',
    );
    expect(svg('<svg><script>alert(1)</script></svg>')).toBeNull();
    expect(svg('<svg><a onclick="x()"/></svg>')).toBeNull();
    expect(svg('<html><body>not an icon</body></html>')).toBeNull();
  });

  it('take the best icon a site names', () => {
    const html =
      '<link rel="icon" href="/favicon-16.png" sizes="16x16">' +
      "<link rel='apple-touch-icon' href='/touch.png'>" +
      '<link rel="stylesheet" href="/app.css">';
    expect(iconLinks(html, 'https://a.example')).toEqual([
      'https://a.example/touch.png',
      'https://a.example/favicon-16.png',
      'https://a.example/favicon.ico',
    ]);
  });

  it('of a service come from its site, are kept, and only signed-in people get them', async () => {
    const app = makeIconApp();
    sites['https://billing.example/'] = () =>
      new Response('<link rel="icon" href="/logo.png">', {
        headers: { 'Content-Type': 'text/html' },
      });
    sites['https://billing.example/logo.png'] = () =>
      new Response(PNG, { headers: { 'Content-Type': 'image/png' } });

    expect((await call(app, '/icons/service/billing')).status).toBe(404);
    const cookies = { '__Host-session': session };
    const first = await call(app, '/icons/service/billing', { cookies });
    expect(first.status).toBe(200);
    expect(first.headers.get('Content-Type')).toBe('image/png');
    expect(first.headers.get('Content-Security-Policy')).toContain('sandbox');
    expect(new Uint8Array(await first.arrayBuffer())).toEqual(PNG);
    expect(fetched).toEqual(['https://billing.example/', 'https://billing.example/logo.png']);

    // Its own app shows the service's icon, from what was kept: nothing is fetched again.
    const own = await call(
      app,
      `/icons/app?client=${encodeURIComponent('https://billing.example/oauth/client.json')}`,
      { cookies },
    );
    expect(own.headers.get('Content-Type')).toBe('image/png');
    expect(fetched).toHaveLength(2);
  });

  it('of 2earl Books is the one its site serves', async () => {
    const row = await env.DB.prepare(
      "SELECT icon_url FROM registered_services WHERE id = 'books'",
    ).first<{ icon_url: string }>();
    expect(row?.icon_url).toBe('https://books.2earl.com/icon.svg');
  });

  it('fall back to a letter, and a site that sends no image is asked again only a day later', async () => {
    const app = makeIconApp();
    sites['https://billing.example/'] = () => new Response('nope', { status: 500 });
    sites['https://billing.example/favicon.ico'] = () =>
      new Response('<html>not an image</html>', { headers: { 'Content-Type': 'image/x-icon' } });
    const cookies = { '__Host-session': session };
    const answer = await call(app, '/icons/service/billing', { cookies });
    expect(answer.headers.get('Content-Type')).toBe('image/svg+xml');
    // The browser doesn't keep a letter: an icon added later shows at once.
    expect(answer.headers.get('Cache-Control')).toBe('private, no-cache');
    expect(await answer.text()).toBe(letterIcon('Billing'));
    const tries = fetched.length;
    await call(app, '/icons/service/billing', { cookies });
    expect(fetched).toHaveLength(tries);
    expect(
      await loadIcon(env.DB, makeFetch(), NOW + 2 * 86400, {
        kind: 'site',
        origin: 'https://billing.example',
      }),
    ).toBeNull();
    expect(fetched.length).toBeGreaterThan(tries);
  });

  it('use the one staff set for a service, and never fetch from plain http or a local address', async () => {
    await upsertService(
      env.DB,
      NOW,
      {
        id: 'billing',
        name: 'Billing',
        resource: 'https://billing.example/api',
        scopes: { 'billing:account': 'Sign in to Billing' },
        iconUrl: 'https://cdn.example/billing.png',
      },
      null,
    );
    sites['https://cdn.example/billing.png'] = () => new Response(PNG);
    const answer = await call(makeIconApp(), '/icons/service/billing', {
      cookies: { '__Host-session': session },
    });
    expect(answer.headers.get('Content-Type')).toBe('image/png');
    expect(fetched).toEqual(['https://cdn.example/billing.png']);
    expect(
      (
        await upsertService(
          env.DB,
          NOW,
          {
            id: 'billing',
            name: 'Billing',
            resource: 'https://billing.example/api',
            scopes: { 'billing:account': 'Sign in to Billing' },
            iconUrl: 'http://cdn.example/billing.png',
          },
          null,
        )
      ).ok,
    ).toBe(false);
    expect(
      await loadIcon(env.DB, makeFetch(), NOW, { kind: 'image', url: 'https://localhost/x.png' }),
    ).toBeNull();
  });
});

function makeFetch(): typeof fetch {
  return (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new Request(input, init).url;
    fetched.push(url);
    const answer = sites[url];
    if (!answer) return Promise.resolve(new Response('missing', { status: 404 }));
    return Promise.resolve(typeof answer === 'function' ? answer() : answer.clone());
  };
}
