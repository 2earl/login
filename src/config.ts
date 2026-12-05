/**
 * Configuration (DESIGN §4.39): the limits and lifetimes 2earl's owner changes on
 * /admin/settings without a deploy. Each one is declared here once, with what it means, its
 * default (what the code used before it was configurable) and the bounds it must stay within;
 * a changed value is a row of `settings` (`config.<key>`). Nothing has to be in the table: with
 * no row, the default holds.
 *
 * Words and addresses (DESIGN §4.44) are here too, in TEXT_ITEMS: the brand name, the links on
 * pages and in emails, who mail seems to come from. A text item's default comes from a Worker
 * variable when one is named and set, else from the item itself (what the code had).
 *
 * What is not here, on purpose: protocol rules (DPoP and SAML clock windows, code lengths),
 * retention periods the privacy policy states, token lifetimes that apps and a database
 * constraint rely on, and anything that would weaken a rule when set carelessly (admin always
 * needs a second factor, whatever is set here).
 */

export type Unit = 'count' | 'minutes' | 'hours' | 'days' | 'flag';

interface Item {
  group: GroupId;
  /** What it is, as the settings page says it. */
  label: string;
  unit: Unit;
  default: number;
  min: number;
  max: number;
}

export type GroupId =
  | 'brand'
  | 'mail'
  | 'signin'
  | 'mfa'
  | 'orgs'
  | 'machines'
  | 'access'
  | 'passwords'
  | 'captcha'
  | 'temporary'
  | 'deletion';

export const GROUPS: Readonly<Record<GroupId, { name: string; about: string }>> = {
  brand: {
    name: 'Brand and links',
    about:
      'The name people see, and where the links on every page and in every email go. Leave a link empty to hide it.',
  },
  mail: {
    name: 'Mail',
    about:
      'Who emails seem to come from and where replies go. The sending address itself is set when the Worker is deployed.',
  },
  signin: {
    name: 'Sign-in and sessions',
    about: 'How long people stay signed in, and how sign-in codes by email behave.',
  },
  mfa: {
    name: 'Second factor',
    about:
      'The admin area always needs a second factor, and people who set one up are always asked for it; neither can be switched off here.',
  },
  orgs: {
    name: 'Organizations',
    about: 'Limits for every organization: members, invitations and domains.',
  },
  machines: {
    name: 'Machine access',
    about:
      'How many service accounts, credentials, keys and connected apps an organization may have.',
  },
  access: {
    name: 'Roles and access',
    about: 'Limits for custom roles, role assignments, policies and temporary access.',
  },
  passwords: {
    name: 'Passwords and sign-up',
    about:
      'For people who sign in with an email address and a password. Passwords are never stored, only a hash; there are no rules about kinds of characters.',
  },
  captcha: {
    name: 'Captcha',
    about:
      'Cloudflare Turnstile on the forms bots abuse. It needs a site key and a secret key from the Cloudflare dashboard (Turnstile → Add widget, for this host name); until both are set, no form asks.',
  },
  temporary: {
    name: 'Temporary users',
    about:
      'Accounts staff make for a while (an app directory’s review, a demo, a pilot), with a generated address that has no mailbox. They are deleted when they expire.',
  },
  deletion: {
    name: 'Deletion',
    about:
      'Accounts are deleted at once when their person or staff ask. An organization loses access at once and its data goes after the grace period; staff can restore it until then.',
  },
};

const item = (
  group: GroupId,
  label: string,
  unit: Unit,
  def: number,
  min: number,
  max: number,
): Item => ({ group, label, unit, default: def, min, max });

export const ITEMS = {
  'sessions.idle_hours': item(
    'signin',
    'A session ends after this long without activity',
    'hours',
    12,
    1,
    168,
  ),
  'sessions.absolute_days': item(
    'signin',
    'A session ends this long after sign-in, whatever the activity',
    'days',
    7,
    1,
    90,
  ),
  'signin.email_code_minutes': item(
    'signin',
    'A sign-in code sent by email works for',
    'minutes',
    10,
    5,
    30,
  ),
  'signin.new_device_email': item(
    'signin',
    'Email people when their account signs in from a browser it hasn’t used before',
    'flag',
    1,
    0,
    1,
  ),
  'signin.code_sends_per_hour': item(
    'signin',
    'Sign-in codes one address may be sent in an hour',
    'count',
    5,
    1,
    20,
  ),
  'signin.code_sends_per_day': item(
    'signin',
    'Sign-in codes one address may be sent in a day',
    'count',
    10,
    1,
    50,
  ),
  'signin.code_sends_per_network_hour': item(
    'signin',
    'Sign-in codes one network may ask for in an hour',
    'count',
    20,
    1,
    500,
  ),
  'signin.code_sends_service_day': item(
    'signin',
    'Sign-in codes the whole service sends in a day',
    'count',
    2000,
    100,
    100_000,
  ),
  'signin.email_code_attempts': item(
    'signin',
    'Wrong tries before a sign-in code stops working',
    'count',
    5,
    3,
    10,
  ),

  'mfa.remember_days': item(
    'mfa',
    'People may have a browser remembered for the second factor for (0: never)',
    'days',
    0,
    0,
    90,
  ),
  'mfa.required': item(
    'mfa',
    'Everyone must set up a second factor before using their account',
    'flag',
    0,
    0,
    1,
  ),
  'mfa.failed_attempts': item(
    'mfa',
    'Wrong second-factor tries before the account is locked',
    'count',
    5,
    3,
    10,
  ),
  'mfa.lockout_minutes': item('mfa', 'How long that lock lasts', 'minutes', 15, 5, 1440),
  'mfa.admin_step_up_minutes': item(
    'mfa',
    'Changes in the admin area need a second factor confirmed within',
    'minutes',
    15,
    5,
    60,
  ),
  'mfa.app_step_up_minutes': item(
    'mfa',
    'Changes to service accounts from an app need a second factor confirmed within',
    'minutes',
    15,
    5,
    60,
  ),

  'orgs.max_memberships': item(
    'orgs',
    'Organizations one account may belong to',
    'count',
    50,
    1,
    500,
  ),
  'orgs.max_seats': item('orgs', 'Members in one organization', 'count', 1000, 1, 100_000),
  'orgs.max_open_invitations': item(
    'orgs',
    'Invitations an organization may have open at once',
    'count',
    100,
    1,
    5000,
  ),
  'orgs.max_invitations_per_day': item(
    'orgs',
    'Invitations an organization may send in a day',
    'count',
    50,
    1,
    5000,
  ),
  'orgs.invitation_days': item(
    'orgs',
    'An invitation to an organization works for',
    'days',
    7,
    1,
    60,
  ),
  'orgs.setup_invitation_days': item(
    'orgs',
    'An invitation to set up a new organization works for',
    'days',
    14,
    1,
    90,
  ),
  'orgs.max_open_setup_invitations': item(
    'orgs',
    'Invitations to set up an organization that may be open at once',
    'count',
    200,
    1,
    5000,
  ),
  'orgs.max_domains': item('orgs', 'Domains one organization may register', 'count', 10, 1, 100),
  'orgs.self_service_per_day': item(
    'orgs',
    'Organizations one account may create by signing up at an app, in a day',
    'count',
    3,
    0,
    50,
  ),
  'orgs.max_allowed_apps': item(
    'orgs',
    'Apps on an organization’s list of allowed apps',
    'count',
    200,
    1,
    2000,
  ),

  'machines.max_service_accounts': item(
    'machines',
    'Service accounts in one organization',
    'count',
    20,
    1,
    500,
  ),
  'machines.max_credentials': item(
    'machines',
    'Credentials on one service account',
    'count',
    10,
    1,
    50,
  ),
  'machines.max_sts_policies': item(
    'machines',
    'Token-exchange policies on one service account',
    'count',
    20,
    1,
    200,
  ),
  'machines.max_api_keys': item(
    'machines',
    'Keys for the organization’s own API',
    'count',
    5,
    1,
    50,
  ),
  'machines.max_scim_tokens': item(
    'machines',
    'Directory sync (SCIM) tokens in one organization',
    'count',
    2,
    1,
    10,
  ),
  'machines.max_saml_apps': item(
    'machines',
    'Apps an organization signs in to with 2earl as SAML provider',
    'count',
    50,
    1,
    500,
  ),

  'access.max_custom_roles': item(
    'access',
    'Custom roles in one organization',
    'count',
    50,
    1,
    500,
  ),
  'access.max_assignments': item(
    'access',
    'Role assignments in one organization',
    'count',
    5000,
    100,
    100_000,
  ),
  'access.max_iam_policies': item('access', 'Policies in one organization', 'count', 100, 1, 1000),
  'access.max_request_hours': item(
    'access',
    'Longest access someone may ask for',
    'hours',
    720,
    1,
    8760,
  ),
  'access.max_support_hours': item(
    'access',
    'Longest support access an owner may give 2earl staff',
    'hours',
    72,
    1,
    720,
  ),
  'access.max_open_requests': item(
    'access',
    'Access requests one person may have open at once',
    'count',
    5,
    1,
    50,
  ),

  'password.min_length': item('passwords', 'Shortest password allowed', 'count', 12, 8, 64),
  'password.max_failures': item(
    'passwords',
    'Wrong passwords in a row before the password is locked',
    'count',
    10,
    3,
    50,
  ),
  'password.lock_minutes': item('passwords', 'How long that lock lasts', 'minutes', 15, 1, 1440),
  'password.breach_check': item(
    'passwords',
    'Refuse passwords that appear in known data breaches (Pwned Passwords)',
    'flag',
    1,
    0,
    1,
  ),

  'captcha.signup': item('captcha', 'Ask on the sign-up form', 'flag', 1, 0, 1),
  'captcha.password_signin': item('captcha', 'Ask on the password sign-in form', 'flag', 1, 0, 1),
  'captcha.email_code': item('captcha', 'Ask before emailing a sign-in code', 'flag', 1, 0, 1),
  'captcha.forgot': item('captcha', 'Ask on the forgotten-password form', 'flag', 1, 0, 1),
  // Adaptive (DESIGN §4.54): 0 asks every time; otherwise the password and code forms ask only once
  // the network made this many failed sign-ins or code requests in the last hour.
  'captcha.after_attempts': item(
    'captcha',
    'Ask on the password and code forms only after this many failed sign-ins or code requests from the network in an hour (0: always ask)',
    'count',
    0,
    0,
    50,
  ),
  'captcha.fail_open': item(
    'captcha',
    'Let the form through when Cloudflare can’t be reached (otherwise it is refused)',
    'flag',
    0,
    0,
    1,
  ),

  'temp_users.default_days': item(
    'temporary',
    'A new temporary user lasts, unless staff choose otherwise',
    'days',
    30,
    1,
    365,
  ),
  'temp_users.max_days': item('temporary', 'Longest a temporary user may last', 'days', 90, 1, 365),

  'deletion.org_grace_days': item(
    'deletion',
    'A deleted organization can be restored for',
    'days',
    30,
    0,
    90,
  ),
} as const satisfies Record<string, Item>;

export type SettingKey = keyof typeof ITEMS;

const SECONDS: Readonly<Record<Unit, number>> = {
  count: 1,
  flag: 1,
  minutes: 60,
  hours: 3600,
  days: 86_400,
};

const PREFIX = 'config.';

/** The values changed from their defaults, as this isolate last read them. */
let changed = new Map<SettingKey, number>();

const isKey = (key: string): key is SettingKey => Object.hasOwn(ITEMS, key);

/** A stored value if it is a whole number within the item's bounds, else null (the default holds). */
function valid(key: SettingKey, raw: string): number | null {
  if (!/^\d{1,9}$/.test(raw)) return null;
  const value = Number(raw);
  const { min, max } = ITEMS[key];
  return value >= min && value <= max ? value : null;
}

/**
 * Reads the changed values: at the start of every request, scheduled run and entrypoint call.
 * A row that no longer fits (an unknown key, a value out of bounds) is ignored, never an error.
 */
export async function loadConfig(db: D1Database): Promise<void> {
  const { results } = await db
    .prepare("SELECT key, value FROM settings WHERE key LIKE 'config.%'")
    .all<{ key: string; value: string }>();
  const next = new Map<SettingKey, number>();
  const nextText = new Map<TextKey, string>();
  for (const row of results) {
    const key = row.key.slice(PREFIX.length);
    if (isTextKey(key)) {
      const value = validText(key, row.value);
      if (value !== null) nextText.set(key, value);
      continue;
    }
    if (!isKey(key)) continue;
    const value = valid(key, row.value);
    if (value !== null) next.set(key, value);
  }
  changed = next;
  changedText = nextText;
}

/** A setting as its item states it (minutes, hours, days, a count, 0 or 1). */
export function settingValue(key: SettingKey): number {
  return changed.get(key) ?? ITEMS[key].default;
}

/** Whether the owner set it, rather than the default holding. */
export function settingIsSet(key: SettingKey): boolean {
  return changed.has(key);
}

/** A setting for code: a duration in seconds, a count as it is, a flag as 0 or 1. */
export function setting(key: SettingKey): number {
  return settingValue(key) * SECONDS[ITEMS[key].unit];
}

export type SaveResult =
  { ok: true; changed: boolean } | { ok: false; reason: 'unknown' | 'invalid' };

/** Sets a value, in the item's own unit. Setting the default removes the row. */
export async function saveSetting(
  db: D1Database,
  now: number,
  key: string,
  raw: string,
): Promise<SaveResult> {
  if (!isKey(key)) return { ok: false, reason: 'unknown' };
  const value = valid(key, raw.trim());
  if (value === null) return { ok: false, reason: 'invalid' };
  const had = changed.get(key);
  // A flag is always stored once chosen: its default may come from the Worker's variables.
  if (value === ITEMS[key].default && ITEMS[key].unit !== 'flag') {
    if (had === undefined) return { ok: true, changed: false };
    await db
      .prepare('DELETE FROM settings WHERE key = ?')
      .bind(PREFIX + key)
      .run();
    changed.delete(key);
  } else {
    if (had === value) return { ok: true, changed: false };
    await db
      .prepare(
        `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      )
      .bind(PREFIX + key, String(value), now)
      .run();
    changed.set(key, value);
  }
  return { ok: true, changed: true };
}

/** Back to the default: the row goes. */
export async function resetSetting(db: D1Database, key: string): Promise<boolean> {
  if (!isKey(key)) return false;
  const result = await db
    .prepare('DELETE FROM settings WHERE key = ?')
    .bind(PREFIX + key)
    .run();
  changed.delete(key);
  return result.meta.changes > 0;
}

// ---- Words and addresses (DESIGN §4.44) ----------------------------------------------------------

/**
 * - `text`: one line of words;
 * - `url`: an https address, `{locale}` allowed where the page's language goes;
 * - `email`: one address;
 * - `choice`: one of `choices`;
 * - `list`: one entry per line (`entry` says what an entry is).
 */
export type TextKind = 'text' | 'url' | 'email' | 'choice' | 'list';

interface TextItem {
  group: GroupId;
  label: string;
  kind: TextKind;
  /** What the code had. */
  default: string;
  /** A Worker variable that, when set, replaces the default (and only the default). */
  fromVar?: string;
  /** Longest value (characters), or for a list, most entries. */
  max: number;
  /** An empty value is allowed and means "none" (a link that isn't shown). */
  optional?: boolean;
  choices?: readonly string[];
  entry?: 'domain' | 'word' | 'email';
  /** One sentence under the field. */
  hint?: string;
}

const textItem = (
  group: GroupId,
  label: string,
  kind: TextKind,
  def: string,
  rest: Partial<Omit<TextItem, 'group' | 'label' | 'kind' | 'default'>> & { max: number },
): TextItem => ({ group, label, kind, default: def, ...rest });

export const TEXT_ITEMS = {
  'brand.name': textItem('brand', 'The name people see', 'text', '2earl', {
    fromVar: 'BRAND_NAME',
    max: 40,
  }),
  'brand.site_url': textItem('brand', 'Website', 'url', 'https://2earl.com', {
    fromVar: 'SITE_URL',
    max: 200,
  }),
  'brand.privacy_url': textItem('brand', 'Privacy policy', 'url', 'https://2earl.com/privacy', {
    max: 300,
    optional: true,
  }),
  'brand.terms_url': textItem('brand', 'Terms of service', 'url', 'https://2earl.com/terms', {
    max: 300,
    optional: true,
  }),
  'brand.imprint_url': textItem('brand', 'Imprint', 'url', 'https://2earl.com/imprint', {
    max: 300,
    optional: true,
  }),
  'brand.dpa_url': textItem('brand', 'Data processing terms', 'url', 'https://2earl.com/dpa', {
    max: 300,
    optional: true,
  }),
  'brand.contact_url': textItem('brand', 'Contact page', 'url', 'https://2earl.com/contact', {
    max: 300,
    optional: true,
  }),
  'brand.own_domains': textItem('brand', 'Our own domains', 'list', '2earl.com', {
    fromVar: 'OWN_DOMAINS',
    max: 20,
    entry: 'domain',
    hint: 'One per line. Only addresses at these domains, and their subdomains, become links in emails.',
  }),

  'captcha.site_key': textItem('captcha', 'Turnstile site key', 'text', '', {
    fromVar: 'TURNSTILE_SITE_KEY',
    max: 100,
    optional: true,
    hint: 'Public. The secret key is set below and never shown again.',
  }),

  'temp_users.email_domain': textItem(
    'temporary',
    'Domain of temporary users’ addresses',
    'text',
    '2earl.com',
    {
      max: 253,
      hint: 'No mailbox is needed there: login never sends mail to these addresses.',
    },
  ),

  'mail.from_name': textItem('mail', 'Sender name', 'text', '2earl', {
    fromVar: 'MAIL_FROM_NAME',
    max: 60,
  }),
  'mail.reply_to': textItem('mail', 'Replies go to', 'email', 'legal@2earl.com', {
    fromVar: 'MAIL_REPLY_TO',
    max: 254,
  }),
  'mail.support_email': textItem(
    'mail',
    'Address people can write to',
    'email',
    'legal@2earl.com',
    {
      fromVar: 'SUPPORT_EMAIL',
      max: 254,
    },
  ),
} as const satisfies Record<string, TextItem>;

export type TextKey = keyof typeof TEXT_ITEMS;

let changedText = new Map<TextKey, string>();

const isTextKey = (key: string): key is TextKey => Object.hasOwn(TEXT_ITEMS, key);

// Control characters, and the line breaks a one-line field must not have.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const EMAIL = /^[^\s@<>"',;]{1,64}@[^\s@<>"',;]+\.[^\s@<>"',;]{2,}$/;
const WORD = /^[a-z0-9][a-z0-9._-]{0,62}$/;

function validUrl(value: string): boolean {
  try {
    const url = new URL(value.replaceAll('{locale}', 'en'));
    return (
      url.protocol === 'https:' && !url.username && !url.password && url.hostname.includes('.')
    );
  } catch {
    return false;
  }
}

/** The value as it is stored, or null when it doesn't fit the item. */
export function validText(key: TextKey, raw: string): string | null {
  const item: TextItem = TEXT_ITEMS[key];
  if (item.kind === 'list') {
    const entries = raw
      .split(/[\n,]/)
      .map((e) => e.trim().toLowerCase())
      .filter((e) => e.length > 0);
    if (entries.length > item.max) return null;
    if (entries.length === 0 && !item.optional) return null;
    const ok = item.entry === 'domain' ? DOMAIN : item.entry === 'email' ? EMAIL : WORD;
    if (!entries.every((e) => ok.test(e))) return null;
    return [...new Set(entries)].join('\n');
  }
  const value = raw.trim();
  if (CONTROL.test(value) || value.length > item.max) return null;
  if (value === '') return item.optional ? '' : null;
  switch (item.kind) {
    case 'url':
      return validUrl(value) ? value : null;
    case 'email':
      return EMAIL.test(value) ? value.toLowerCase() : null;
    case 'choice':
      return item.choices?.includes(value) ? value : null;
    default:
      return value;
  }
}

/** What holds when nobody changed it: the Worker variable if set and valid, else the item's. */
export function textDefault(key: TextKey, env?: Env): string {
  const item: TextItem = TEXT_ITEMS[key];
  if (env && item.fromVar) {
    const raw = (env as unknown as Record<string, unknown>)[item.fromVar];
    if (typeof raw === 'string' && raw.trim() !== '') {
      const value = validText(key, raw);
      if (value !== null) return value;
    }
  }
  return item.default;
}

/** A text setting as it holds now. `env` lets a Worker variable replace the default. */
export function settingText(key: TextKey, env?: Env): string {
  return changedText.get(key) ?? textDefault(key, env);
}

/** A list setting's entries. */
export function settingList(key: TextKey, env?: Env): string[] {
  return settingText(key, env)
    .split('\n')
    .filter((e) => e.length > 0);
}

export function textIsSet(key: TextKey): boolean {
  return changedText.has(key);
}

/** Sets a text value. The default (as `env` makes it) removes the row. */
export async function saveText(
  db: D1Database,
  now: number,
  key: string,
  raw: string,
  env?: Env,
): Promise<SaveResult> {
  if (!isTextKey(key)) return { ok: false, reason: 'unknown' };
  const value = validText(key, raw);
  if (value === null) return { ok: false, reason: 'invalid' };
  const had = changedText.get(key);
  if (value === textDefault(key, env)) {
    if (had === undefined) return { ok: true, changed: false };
    await db
      .prepare('DELETE FROM settings WHERE key = ?')
      .bind(PREFIX + key)
      .run();
    changedText.delete(key);
    return { ok: true, changed: true };
  }
  if (had === value) return { ok: true, changed: false };
  await db
    .prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    )
    .bind(PREFIX + key, value, now)
    .run();
  changedText.set(key, value);
  return { ok: true, changed: true };
}

export async function resetText(db: D1Database, key: string): Promise<boolean> {
  if (!isTextKey(key)) return false;
  const result = await db
    .prepare('DELETE FROM settings WHERE key = ?')
    .bind(PREFIX + key)
    .run();
  changedText.delete(key);
  return result.meta.changes > 0;
}
