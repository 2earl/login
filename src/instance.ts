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
export function instance(env?: Env, locale?: string): Instance {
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
