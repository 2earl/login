/**
 * Configuration (DESIGN §4.39): the limits and lifetimes 2earl's owner changes on
 * /admin/settings without a deploy. Each one is declared here once, with what it means, its
 * default (what the code used before it was configurable) and the bounds it must stay within;
 * a changed value is a row of `settings` (`config.<key>`). Nothing has to be in the table: with
 * no row, the default holds.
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

export type GroupId = 'signin' | 'mfa' | 'orgs' | 'machines' | 'access';

export const GROUPS: Readonly<Record<GroupId, { name: string; about: string }>> = {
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
  'signin.email_code_attempts': item(
    'signin',
    'Wrong tries before a sign-in code stops working',
    'count',
    5,
    3,
    10,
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
  for (const row of results) {
    const key = row.key.slice(PREFIX.length);
    if (!isKey(key)) continue;
    const value = valid(key, row.value);
    if (value !== null) next.set(key, value);
  }
  changed = next;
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
