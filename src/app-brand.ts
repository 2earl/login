import { AsyncLocalStorage } from 'node:async_hooks';

/**
 * A product with its own name whose people sign in here (DESIGN §4.59). Someone who came from one
 * of its apps reads that name on the sign-in pages and in the emails sent on the way, not 2earl's.
 * Everything else about the page stays: the address, the legal links, the methods.
 */
export interface AppBrand {
  id: string;
  name: string;
  /** Its website, for the "How … works" link and the emails' last line. */
  site: string;
  /** Where its people write to. */
  contact: string;
  /** Exact client IDs. Never a pattern: the name on this page is what people trust. */
  clients: readonly string[];
  /** Drawn over the 2earl mark (a 100 × 100 viewBox). */
  markExtra: string;
}

const BRANDS: readonly AppBrand[] = [
  {
    id: 'emanet',
    name: 'Emanet',
    site: 'https://emanet.dev',
    contact: 'iletisim@emanet.dev',
    clients: [
      'https://kurumsal.emanet.dev/oauth/client.json',
      'https://saha.emanet.dev/oauth/client.json',
      'https://merkez.emanet.dev/oauth/client.json',
    ],
    markExtra: '<path fill="#ED1C24" d="M50 7 66 23 50 39 34 23Z"/>',
  },
];

/** Kept for the rest of the sign-in: the code and second-factor pages carry no `return_to`. */
export const APP_BRAND_COOKIE = '__Host-flow-app';
export const APP_BRAND_COOKIE_MAX_AGE = 30 * 60;

/** The OAuth client this request is about: on it (/authorize, /oidc/logout) or in `return_to`. */
export function flowClientId(url: URL): string | null {
  const own = url.searchParams.get('client_id');
  if (own) return own;
  const returnTo = url.searchParams.get('return_to');
  if (!returnTo?.startsWith('/') || returnTo.startsWith('//')) return null;
  try {
    const target = new URL(returnTo, 'https://return-to.invalid');
    if (target.origin !== 'https://return-to.invalid' || target.pathname !== '/authorize') {
      return null;
    }
    return target.searchParams.get('client_id');
  } catch {
    return null;
  }
}

/** A client named on the request decides, whatever it is; without one, the remembered product. */
export function pickAppBrand(clientId: string | null, remembered: string | null): AppBrand | null {
  if (clientId) return BRANDS.find((b) => b.clients.includes(clientId)) ?? null;
  return BRANDS.find((b) => b.id === remembered) ?? null;
}

const store = new AsyncLocalStorage<AppBrand | null>();

export function withAppBrand<T>(brand: AppBrand | null, run: () => Promise<T>): Promise<T> {
  return store.run(brand, run);
}

export function currentAppBrand(): AppBrand | null {
  return store.getStore() ?? null;
}

/** 2earl's name as a word, never inside an address or an identifier (as in src/instance.ts). */
const NAME = '(?<![\\w./@:_-])2earl(?![\\w@_-]|\\.[a-z])';

/**
 * Where the product's name alone would say something untrue (an account opens other apps too, and
 * signing out ends their sessions), and Turkish, whose suffixes follow the name's last vowel.
 * Written for the finished page or email: English, or already translated.
 */
const WORDS: readonly [RegExp, string | ((brand: AppBrand) => string)][] = [
  // Signing out.
  [
    /Signs you out of 2earl and of every 2earl app you use in this browser/g,
    'Signs you out of your account and of every app you use with it in this browser',
  ],
  [/signed in to 2earl and to its other apps/g, 'signed in to your account and to its other apps'],
  [/signed in to 2earl, and every 2earl app there/g, 'signed in, and every app there'],
  [/([Aa]ll|every) 2earl app(s?)\b/g, '$1 app$2'],
  [/2earl’de ve diğer 2earl uygulamalarında/g, 'hesabınızda ve diğer uygulamalarda'],
  [
    /2earl’den ve kullandığınız tüm 2earl uygulamalarından/g,
    'hesabınızdan ve onunla kullandığınız tüm uygulamalardan',
  ],
  [/2earl’de oturum açtığınız tüm/g, 'Oturum açtığınız tüm'],
  [/tüm 2earl uygulamaları(?![a-zçğıöşü])/g, 'tüm uygulamalar'],
  // The account.
  [/([Yy]our) 2earl (account|password)\b/g, '$1 $2'],
  [/\ba 2earl account\b/g, 'an account'],
  [/(^|[>"“]\s*|[.:!?] )2earl hesa/gm, '$1Hesa'],
  [/2earl hesa/g, 'hesa'],
  // Questions go to the product's own address.
  [/write to us through the contact form on 2earl\.com/g, (b) => `write to ${b.contact}`],
  [/2earl\.com’daki iletişim form(?:uyla|undan) bize yazın/g, (b) => `${b.contact} adresine yazın`],
  // The email's last line.
  [/^2earl · https:\/\/2earl\.com$/gm, (b) => `${b.name} · ${b.site}`],
];

/** Suffixes on "2earl" → the same ones on "Emanet". */
const SUFFIXES: Record<string, string> = {
  ün: 'in',
  ın: 'in',
  ü: 'i',
  ı: 'i',
  e: 'e',
  a: 'e',
  de: 'te',
  da: 'te',
  den: 'ten',
  dan: 'ten',
  deki: 'teki',
};

/** Rewrites a finished page or email for the product the person came from; none: unchanged. */
export function brandText(text: string, brand: AppBrand | null = currentAppBrand()): string {
  if (!brand) return text;
  let out = text;
  for (const [pattern, to] of WORDS) {
    out = typeof to === 'string' ? out.replace(pattern, to) : out.replace(pattern, to(brand));
  }
  out = out.replace(
    new RegExp(`${NAME}’(${Object.keys(SUFFIXES).join('|')})(?![a-zçğıöşü])`, 'g'),
    (_, suffix: string) => `${brand.name}’${SUFFIXES[suffix] ?? suffix}`,
  );
  return out.replace(new RegExp(NAME, 'g'), brand.name);
}
