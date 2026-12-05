import type { Hono } from 'hono';
import type { Deps } from './app';
import type { AppEnv } from './http';
import { resolveAuthorizationServer } from './oauth';

/**
 * App and service icons (DESIGN §4.56). The consent page, the connected apps on /account and the
 * lists in /admin show each app's and each service's icon instead of its first letter.
 *
 * Where an icon comes from, most trusted first:
 * - an app that is one of a registered service's own clients: that service's icon;
 * - a service: the icon staff set on /admin/services, else its site's icon;
 * - an app with a Client ID Metadata Document: its `logo_uri` when on the document's own host,
 *   else the icon of that host's site;
 * - another app: its `logo_uri` when staff marked it trusted, else the icon of the site its
 *   access is sent to (the redirect host), never a picture it merely claims.
 *
 * Icons are fetched by login, checked (at most 256 KB; PNG, JPEG, GIF, WebP, ICO or SVG by their
 * bytes, not their headers), kept in D1 and served from this origin, so the pages' CSP stays
 * `img-src 'self'` and the person's browser never contacts the app's site. Without an icon, a
 * letter drawn here. Only signed-in people may ask: the route can't be used to make login fetch
 * arbitrary sites.
 */

const MAX_BYTES = 256 * 1024;
const MAX_HTML = 512 * 1024;
/** A fetched icon is used for a week, a failure retried after a day. */
const FRESH_SECONDS = 7 * 24 * 60 * 60;
const RETRY_SECONDS = 24 * 60 * 60;
const TIMEOUT_MS = 4000;

/** Where an icon comes from: an image URL, or a site whose icon is looked up. */
export type IconSource = { kind: 'image'; url: string } | { kind: 'site'; origin: string };

const sourceKey = (s: IconSource) => (s.kind === 'image' ? `image:${s.url}` : `site:${s.origin}`);

function httpsUrl(raw: string | null | undefined): URL | null {
  if (!raw) return null;
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' && !isLocal(url.hostname) ? url : null;
  } catch {
    return null;
  }
}

function isLocal(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  return (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h === '::1' ||
    /^127\./.test(h) ||
    /^10\./.test(h) ||
    /^192\.168\./.test(h) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
    /^169\.254\./.test(h) ||
    !h.includes('.')
  );
}

/** The icon of a registered service: the one staff set, else its site's. */
export function serviceIconSource(service: {
  resource: string;
  iconUrl: string | null;
}): IconSource | null {
  const own = httpsUrl(service.iconUrl);
  if (own) return { kind: 'image', url: own.href };
  const site = httpsUrl(service.resource);
  return site ? { kind: 'site', origin: site.origin } : null;
}

interface ServiceRow {
  id: string;
  name: string;
  resource: string;
  icon_url: string | null;
  first_party_clients_json: string | null;
}

async function serviceRows(db: D1Database): Promise<ServiceRow[]> {
  const { results } = await db
    .prepare(
      'SELECT id, name, resource, icon_url, first_party_clients_json FROM registered_services',
    )
    .all<ServiceRow>();
  return results;
}

/** The service whose own client this is, if any. */
async function serviceOfClient(db: D1Database, clientId: string): Promise<ServiceRow | null> {
  for (const row of await serviceRows(db)) {
    try {
      const clients = JSON.parse(row.first_party_clients_json ?? '{}') as Record<string, unknown>;
      if (Object.values(clients).some((ids) => Array.isArray(ids) && ids.includes(clientId))) {
        return row;
      }
    } catch {
      // A malformed row names no client.
    }
  }
  return null;
}

/** Where an app's icon comes from, and the name to draw a letter from without one. */
export async function clientIconSource(
  env: Env,
  clientId: string,
): Promise<{ source: IconSource | null; name: string }> {
  const service = await serviceOfClient(env.DB, clientId);
  if (service) {
    return {
      source: serviceIconSource({ resource: service.resource, iconUrl: service.icon_url }),
      name: service.name,
    };
  }
  let client: { clientName?: string; logoUri?: string; redirectUris?: string[] } | null;
  try {
    client = await (await resolveAuthorizationServer(env)).getOAuthApi(env).lookupClient(clientId);
  } catch {
    client = null;
  }
  const name = client?.clientName ?? clientId;
  const logo = httpsUrl(client?.logoUri);
  // A Client ID Metadata Document: its host is the app's own, verified by fetching it.
  const documentUrl = httpsUrl(clientId);
  if (documentUrl) {
    if (logo && logo.host === documentUrl.host)
      return { source: { kind: 'image', url: logo.href }, name };
    return { source: { kind: 'site', origin: documentUrl.origin }, name };
  }
  const trusted = await env.DB.prepare('SELECT 1 AS t FROM trusted_clients WHERE client_id = ?')
    .bind(clientId)
    .first();
  if (trusted && logo) return { source: { kind: 'image', url: logo.href }, name };
  // Otherwise the site its access goes to: the one thing about it that isn't self-asserted.
  const redirect = httpsUrl(client?.redirectUris?.[0]);
  return { source: redirect ? { kind: 'site', origin: redirect.origin } : null, name };
}

// ---- Fetching and checking ----------------------------------------------------------------------

/** The image type its first bytes say, if it's one we serve. */
export function sniffImage(bytes: Uint8Array): string | null {
  const b = bytes;
  if (b.length < 4) return null;
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'image/png';
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return 'image/gif';
  if (b[0] === 0x00 && b[1] === 0x00 && b[2] === 0x01 && b[3] === 0x00) return 'image/x-icon';
  if (
    b.length >= 12 &&
    String.fromCharCode(...b.slice(0, 4)) === 'RIFF' &&
    String.fromCharCode(...b.slice(8, 12)) === 'WEBP'
  ) {
    return 'image/webp';
  }
  const head = new TextDecoder().decode(b.slice(0, 1024)).trimStart().toLowerCase();
  if ((head.startsWith('<svg') || head.startsWith('<?xml')) && head.includes('<svg')) {
    const all = new TextDecoder().decode(b).toLowerCase();
    // Served sandboxed and shown only as an image, but a script in an icon is refused anyway.
    if (/<script|javascript:|<foreignobject|\son[a-z]+\s*=/.test(all)) return null;
    return 'image/svg+xml';
  }
  return null;
}

async function readCapped(res: Response, max: number): Promise<Uint8Array | null> {
  const declared = Number(res.headers.get('Content-Length') ?? '0');
  if (declared > max) return null;
  if (!res.body) return null;
  const reader = (res.body as ReadableStream<Uint8Array>).getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const chunk: ReadableStreamReadResult<Uint8Array> = await reader.read();
    if (chunk.done) break;
    const value = chunk.value;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

async function get(fetchFn: typeof fetch, url: string, accept: string): Promise<Response | null> {
  try {
    const res = await fetchFn(url, {
      headers: { Accept: accept, 'User-Agent': 'login-app-icons/1' },
      redirect: 'follow',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    // Every hop stays on https: a redirect to plain http or a local address is refused.
    if (!res.ok || (res.url && !httpsUrl(res.url))) return null;
    return res;
  } catch {
    return null;
  }
}

async function fetchImage(
  fetchFn: typeof fetch,
  url: string,
): Promise<{ type: string; body: Uint8Array } | null> {
  if (!httpsUrl(url)) return null;
  const res = await get(fetchFn, url, 'image/*');
  if (!res) return null;
  const body = await readCapped(res, MAX_BYTES);
  const type = body ? sniffImage(body) : null;
  return body && type ? { type, body } : null;
}

/** The icons a site's home page names, best first; then /favicon.ico. */
export function iconLinks(html: string, origin: string): string[] {
  const found: { href: string; score: number }[] = [];
  for (const tag of html.match(/<link\b[^>]*>/gi) ?? []) {
    const attr = (name: string) =>
      new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
    const value = (m: RegExpExecArray | null) => (m ? (m[2] ?? m[3] ?? m[4] ?? '') : '');
    const rel = value(attr('rel')).toLowerCase().split(/\s+/);
    if (!rel.some((r) => r === 'icon' || r.startsWith('apple-touch-icon'))) continue;
    const href = value(attr('href')).replace(/&amp;/g, '&');
    if (!href) continue;
    let resolved: string;
    try {
      resolved = new URL(href, `${origin}/`).href;
    } catch {
      continue;
    }
    const sizes = /(\d+)x\d+/.exec(value(attr('sizes')))?.[1];
    const size = sizes ? Number(sizes) : 0;
    const svg = /\.svg(\?|$)/i.test(href) || value(attr('type')).includes('svg');
    // Big enough to look sharp at 48 px; a touch icon or an SVG usually is.
    const score =
      (rel.some((r) => r.startsWith('apple-touch-icon')) ? 300 : 0) +
      (svg ? 250 : 0) +
      Math.min(size, 256);
    found.push({ href: resolved, score });
  }
  found.sort((a, b) => b.score - a.score);
  return [...found.map((f) => f.href), `${origin}/favicon.ico`];
}

async function fetchSiteIcon(
  fetchFn: typeof fetch,
  origin: string,
): Promise<{ type: string; body: Uint8Array } | null> {
  let candidates = [`${origin}/favicon.ico`];
  const page = await get(fetchFn, `${origin}/`, 'text/html');
  if (page && (page.headers.get('Content-Type') ?? '').includes('html')) {
    const bytes = await readCapped(page, MAX_HTML);
    if (bytes) candidates = iconLinks(new TextDecoder().decode(bytes), origin);
  }
  for (const url of candidates.slice(0, 4)) {
    if (!httpsUrl(url)) continue;
    const image = await fetchImage(fetchFn, url);
    if (image) return image;
  }
  return null;
}

/** The icon for `source`, from D1 when fresh, else fetched now and kept. */
export async function loadIcon(
  db: D1Database,
  fetchFn: typeof fetch,
  now: number,
  source: IconSource,
): Promise<{ type: string; body: Uint8Array } | null> {
  const key = sourceKey(source);
  const kept = await db
    .prepare('SELECT content_type, body, fetched_at FROM app_icons WHERE source = ?')
    .bind(key)
    .first<{
      content_type: string | null;
      body: ArrayBuffer | number[] | null;
      fetched_at: number;
    }>();
  if (kept) {
    const fresh = now - kept.fetched_at < (kept.content_type ? FRESH_SECONDS : RETRY_SECONDS);
    if (fresh) {
      return kept.content_type && kept.body
        ? { type: kept.content_type, body: new Uint8Array(kept.body) }
        : null;
    }
  }
  const image =
    source.kind === 'image'
      ? await fetchImage(fetchFn, source.url)
      : await fetchSiteIcon(fetchFn, source.origin);
  // A site that answered once keeps its last good icon while it is briefly down.
  if (!image && kept?.content_type && kept.body) {
    await db
      .prepare('UPDATE app_icons SET fetched_at = ? WHERE source = ?')
      .bind(now - FRESH_SECONDS + RETRY_SECONDS, key)
      .run();
    return { type: kept.content_type, body: new Uint8Array(kept.body) };
  }
  await db
    .prepare(
      `INSERT INTO app_icons (source, content_type, body, fetched_at) VALUES (?, ?, ?, ?)
       ON CONFLICT (source) DO UPDATE SET content_type = excluded.content_type,
         body = excluded.body, fetched_at = excluded.fetched_at`,
    )
    .bind(key, image?.type ?? null, image?.body ?? null, now)
    .run();
  return image;
}

/** A letter on the brand's colour, for an app without an icon. */
export function letterIcon(name: string): string {
  const letter = (Array.from(name.trim())[0] ?? '?').toLocaleUpperCase('en');
  const safe = letter.replace(/[<>&"']/g, '?');
  return (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48">' +
    '<rect width="48" height="48" rx="12" fill="#f2a541"/>' +
    `<text x="24" y="31" text-anchor="middle" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="22" font-weight="600" fill="#1c1b1f">${safe}</text>` +
    '</svg>'
  );
}

/** The paths the pages use for icons. */
// `v` only makes the address new: browsers kept the letter for a day under the old one.
export const clientIconPath = (clientId: string) =>
  `/icons/app?v=2&client=${encodeURIComponent(clientId)}`;
export const serviceIconPath = (serviceId: string) =>
  `/icons/service/${encodeURIComponent(serviceId)}?v=2`;

function imageResponse(type: string, body: Uint8Array | string, keep = true): Response {
  return new Response(body, {
    headers: {
      'Content-Type': type,
      // A letter is not kept by the browser: when the app gets an icon, it shows at once.
      'Cache-Control': keep ? 'private, max-age=86400' : 'private, no-cache',
      'X-Content-Type-Options': 'nosniff',
      // An SVG opened on its own runs nothing and loads nothing.
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
      'Cross-Origin-Resource-Policy': 'same-origin',
    },
  });
}

export function registerIconRoutes(app: Hono<AppEnv>, deps: Deps): void {
  const serve = async (env: Env, source: IconSource | null, name: string) => {
    const icon = source ? await loadIcon(env.DB, deps.fetch, deps.now(), source) : null;
    return icon
      ? imageResponse(icon.type, icon.body)
      : imageResponse('image/svg+xml', letterIcon(name), false);
  };

  app.get('/icons/app', async (c) => {
    if (!c.get('session')) return c.body(null, 404);
    const clientId = (c.req.query('client') ?? '').slice(0, 2048);
    if (!clientId) return c.body(null, 404);
    const { source, name } = await clientIconSource(c.env, clientId);
    return serve(c.env, source, name);
  });

  app.get('/icons/service/:id', async (c) => {
    if (!c.get('session')) return c.body(null, 404);
    const row = (await serviceRows(c.env.DB)).find((s) => s.id === c.req.param('id'));
    if (!row) return c.body(null, 404);
    return serve(
      c.env,
      serviceIconSource({ resource: row.resource, iconUrl: row.icon_url }),
      row.name,
    );
  });
}
