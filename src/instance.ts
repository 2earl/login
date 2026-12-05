import { settingList, settingText } from './config';

/**
 * Who this login instance is (DESIGN §4.44): its name, its website and legal pages, and how its
 * email reads. One place, so nothing else needs to know it is 2earl's. Values come from
 * /admin/settings, else from Worker variables, else from what the code always had.
 *
 * The sending address is not here: Cloudflare Email Service only sends from the addresses
 * `send_email` allows in wrangler.jsonc, so it changes with a deploy (`MAIL_FROM`).
 */
export interface Instance {
  brandName: string;
  issuer: string;
  /** The website, without a trailing slash. */
  siteUrl: string;
  /** Empty when there is none: the link is then not shown. `{locale}` is already filled in. */
  links: {
    privacy: string;
    terms: string;
    imprint: string;
    dpa: string;
    contact: string;
  };
  mail: { fromAddress: string; fromName: string; replyTo: string };
  supportEmail: string;
  /** Domains whose addresses are ours: only they become links in emails. */
  ownDomains: string[];
}

export const DEFAULT_MAIL_FROM = 'noreply@2earl.com';

/** The sending address: the Worker variable, which must match wrangler.jsonc's `send_email`. */
export function mailFrom(env?: Env): string {
  const raw = env ? (env as unknown as Record<string, unknown>).MAIL_FROM : undefined;
  return typeof raw === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(raw.trim())
    ? raw.trim()
    : DEFAULT_MAIL_FROM;
}

const fill = (url: string, locale: string) => url.replaceAll('{locale}', locale);

/**
 * The instance as it holds now. `locale` fills `{locale}` in links; without it, the placeholder
 * goes with the slash before it (`https://example.com/{locale}/privacy` → `…/privacy`).
 */
export function instance(env: Env | undefined = currentEnv, locale?: string): Instance {
  const link = (key: Parameters<typeof settingText>[0]) => {
    const url = settingText(key, env);
    return locale ? fill(url, locale) : url.replaceAll('/{locale}', '').replaceAll('{locale}', '');
  };
  return {
    brandName: settingText('brand.name', env),
    issuer: env?.ISSUER ?? 'https://login.2earl.com',
    siteUrl: settingText('brand.site_url', env).replace(/\/+$/, ''),
    links: {
      privacy: link('brand.privacy_url'),
      terms: link('brand.terms_url'),
      imprint: link('brand.imprint_url'),
      dpa: link('brand.dpa_url'),
      contact: link('brand.contact_url'),
    },
    mail: {
      fromAddress: mailFrom(env),
      fromName: settingText('mail.from_name', env),
      replyTo: settingText('mail.reply_to', env),
    },
    supportEmail: settingText('mail.support_email', env),
    ownDomains: settingList('brand.own_domains', env),
  };
}

/** Whether `hostname` is one of our own domains or under one. */
export function isOwnHost(hostname: string, domains: readonly string[]): boolean {
  const host = hostname.toLowerCase();
  return domains.some((d) => host === d || host.endsWith(`.${d}`));
}

// ---- Rebranding (DESIGN §4.48) ------------------------------------------------------------------

const DEFAULT_BRAND = '2earl';
const DEFAULT_SITE = 'https://2earl.com';
const DEFAULT_ISSUER = 'https://login.2earl.com';
const DEFAULT_LINKS = {
  privacy: 'https://2earl.com/privacy',
  terms: 'https://2earl.com/terms',
  imprint: 'https://2earl.com/imprint',
  dpa: 'https://2earl.com/dpa',
  contact: 'https://2earl.com/contact',
} as const;

const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The brand's name as a word, not inside an identifier: `2earl` in "your 2earl account", never in
 * `login.2earl.com`, `2earl_…` keys, `X-2earl-Signature`, `urn:2earl:aal2` or
 * `_2earl-challenge`. Those are protocol identifiers integrations rely on; they stay.
 */
const BRAND_WORD = /(?<![\w./@:_-])2earl(?![\w@_-]|\.[a-z])/g;

/**
 * Rewrites text written for 2earl into this instance's words: its name, its website and legal
 * pages, its own address. For 2earl itself (nothing configured) the text comes back unchanged.
 * Applied to every HTML page (after translation) and every email.
 */
export function rebrand(text: string, env: Env | undefined = currentEnv): string {
  const it = instance(env);
  let out = text;
  const swaps: [string, string][] = [];
  if (it.issuer !== DEFAULT_ISSUER) swaps.push([DEFAULT_ISSUER, it.issuer]);
  for (const key of Object.keys(DEFAULT_LINKS) as (keyof typeof DEFAULT_LINKS)[]) {
    const configured = it.links[key];
    if (configured !== DEFAULT_LINKS[key])
      swaps.push([DEFAULT_LINKS[key], configured || it.siteUrl]);
  }
  if (it.siteUrl !== DEFAULT_SITE) {
    swaps.push([DEFAULT_SITE, it.siteUrl]);
    // "the contact form on 2earl.com": the site's host as text.
    swaps.push(['2earl.com', new URL(it.siteUrl).host]);
  }
  // Longest first, so a link is replaced before the site address inside it.
  swaps.sort((a, b) => b[0].length - a[0].length);
  if (swaps.length > 0) {
    const pattern = new RegExp(
      swaps.map(([from]) => `(?<![\\w.-])${escapeRegex(from)}(?![\\w-])`).join('|'),
      'g',
    );
    const map = new Map(swaps);
    out = out.replace(pattern, (match) => map.get(match) ?? match);
  }
  if (it.brandName !== DEFAULT_BRAND) out = out.replace(BRAND_WORD, it.brandName);
  return out;
}

/** Whether this instance says anything differently from 2earl's (then pages are rewritten). */
export function rebranded(env: Env | undefined = currentEnv): boolean {
  const it = instance(env);
  return (
    it.brandName !== DEFAULT_BRAND ||
    it.siteUrl !== DEFAULT_SITE ||
    it.issuer !== DEFAULT_ISSUER ||
    (Object.keys(DEFAULT_LINKS) as (keyof typeof DEFAULT_LINKS)[]).some(
      (k) => it.links[k] !== DEFAULT_LINKS[k],
    )
  );
}

// The Worker's env, for code that renders without it (pages, emails). Every request in an isolate
// has the same env, so the last one seen is the one.
let currentEnv: Env | undefined;

export function setInstanceEnv(env: Env): void {
  currentEnv = env;
}

export function instanceEnv(): Env | undefined {
  return currentEnv;
}
