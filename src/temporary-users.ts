import { setting, settingText } from './config';
import { hashPassword, setPasswordStatement } from './passwords';

/**
 * Temporary users (DESIGN §4.47): accounts staff make for a while, for an app directory's
 * reviewers, a demo or a pilot. Each has a generated address at the instance's domain, such as
 * `calm-otter-42@2earl.com`, with no mailbox behind it, and a generated password; it signs in on
 * the ordinary password form and is deleted, with its data in every service, when it expires.
 *
 * What keeps them narrow:
 * - their address isn't verified (`email_verified: false` to apps), and login never mails it;
 * - they have no sign-in method but the password and can't add one, can't be staff, and join an
 *   organization only as a member, when staff put them there;
 * - by default they sign in without a second factor (reviewers can't use one) and can't add one;
 *   staff can require one instead.
 */

export type TemporaryPurpose = 'review' | 'demo' | 'pilot' | 'support' | 'other';
export const PURPOSES: readonly TemporaryPurpose[] = [
  'review',
  'demo',
  'pilot',
  'support',
  'other',
];

const ADJECTIVES = [
  'amber',
  'azure',
  'bold',
  'brave',
  'brisk',
  'calm',
  'clear',
  'clever',
  'cool',
  'crisp',
  'eager',
  'early',
  'easy',
  'fair',
  'fast',
  'fine',
  'firm',
  'fresh',
  'gentle',
  'glad',
  'grand',
  'green',
  'happy',
  'keen',
  'kind',
  'light',
  'lively',
  'loyal',
  'lucky',
  'merry',
  'mild',
  'modest',
  'neat',
  'noble',
  'plain',
  'polite',
  'proud',
  'quick',
  'quiet',
  'rapid',
  'ready',
  'rich',
  'royal',
  'safe',
  'sharp',
  'shiny',
  'silver',
  'simple',
  'sleek',
  'smart',
  'smooth',
  'solid',
  'steady',
  'still',
  'sunny',
  'swift',
  'tidy',
  'true',
  'vivid',
  'warm',
  'wise',
  'witty',
  'young',
  'zesty',
] as const;

const NOUNS = [
  'acorn',
  'badger',
  'beacon',
  'birch',
  'brook',
  'canyon',
  'cedar',
  'comet',
  'coral',
  'crane',
  'delta',
  'dune',
  'eagle',
  'ember',
  'falcon',
  'fern',
  'fjord',
  'forest',
  'garnet',
  'glacier',
  'harbor',
  'hawk',
  'heron',
  'island',
  'jasper',
  'kestrel',
  'lagoon',
  'lantern',
  'lark',
  'maple',
  'meadow',
  'meteor',
  'otter',
  'owl',
  'panda',
  'pebble',
  'pine',
  'planet',
  'prairie',
  'quartz',
  'raven',
  'reef',
  'river',
  'robin',
  'sage',
  'salmon',
  'sequoia',
  'sparrow',
  'spruce',
  'summit',
  'swan',
  'thistle',
  'tiger',
  'tulip',
  'valley',
  'violet',
  'walnut',
  'willow',
  'wren',
  'yak',
  'zebra',
  'harp',
  'orbit',
  'lotus',
] as const;

/** Local parts never generated: addresses that may be real mailboxes or roles. */
const RESERVED = new Set([
  'admin',
  'abuse',
  'billing',
  'contact',
  'hello',
  'help',
  'hostmaster',
  'info',
  'information',
  'legal',
  'mailer-daemon',
  'noreply',
  'no-reply',
  'postmaster',
  'privacy',
  'root',
  'sales',
  'security',
  'support',
  'webmaster',
]);

function randomIndex(max: number): number {
  const buffer = new Uint32Array(1);
  const limit = Math.floor(0x1_0000_0000 / max) * max;
  for (;;) {
    crypto.getRandomValues(buffer);
    const value = buffer[0] ?? 0;
    if (value < limit) return value % max;
  }
}

const pick = <T>(list: readonly T[]): T => list[randomIndex(list.length)] as T;

/** `openai-review` from "OpenAI review": a label as the first part of an address. */
export function slug(label: string): string {
  return label
    .normalize('NFKD')
    .replace(/[^\x20-\x7e]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 30)
    .replace(/-+$/g, '');
}

/** One candidate local part: the label's slug (or a word), a word and two digits. */
export function localPart(label: string): string {
  const first = slug(label) || pick(ADJECTIVES);
  return `${first}-${pick(NOUNS)}-${String(10 + randomIndex(90))}`;
}

const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** The domain temporary addresses are at: the setting, else the sending address's domain. */
export function temporaryDomain(env: Env): string {
  const configured = settingText('temp_users.email_domain', env).toLowerCase();
  return DOMAIN.test(configured) ? configured : '2earl.com';
}

/** A password a person can type: 24 characters in three groups, about 140 bits. */
export function generatePassword(): string {
  const alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const chars = Array.from({ length: 24 }, () => alphabet[randomIndex(alphabet.length)] ?? 'a');
  return `${chars.slice(0, 8).join('')}-${chars.slice(8, 16).join('')}-${chars.slice(16).join('')}`;
}

/** Whether an address is in use anywhere: an account's, a sign-in method's, a temporary one's. */
async function addressTaken(db: D1Database, email: string): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT 1 AS x FROM identities WHERE email = ?1 COLLATE NOCASE
       UNION SELECT 1 FROM users WHERE primary_email = ?1 COLLATE NOCASE
       UNION SELECT 1 FROM temporary_users WHERE email = ?1
       LIMIT 1`,
    )
    .bind(email)
    .first();
  return row !== null;
}

export interface TemporaryUser {
  userId: string;
  email: string;
  label: string;
  purpose: TemporaryPurpose;
  createdAt: number;
  expiresAt: number;
  mfaExempt: boolean;
  captchaExempt: boolean;
  lastLoginAt: number | null;
  status: 'active' | 'suspended';
  orgs: string[];
}

export async function listTemporaryUsers(db: D1Database): Promise<TemporaryUser[]> {
  const { results } = await db
    .prepare(
      `SELECT t.user_id, t.email, t.label, t.purpose, t.created_at, t.expires_at, t.mfa_exempt,
              t.captcha_exempt, t.last_login_at, u.status,
              (SELECT GROUP_CONCAT(o.name, ', ') FROM org_members m
                 JOIN organizations o ON o.id = m.org_id WHERE m.user_id = t.user_id) AS orgs
       FROM temporary_users t JOIN users u ON u.id = t.user_id
       ORDER BY t.expires_at`,
    )
    .all<{
      user_id: string;
      email: string;
      label: string;
      purpose: TemporaryPurpose;
      created_at: number;
      expires_at: number;
      mfa_exempt: number;
      captcha_exempt: number;
      last_login_at: number | null;
      status: 'active' | 'suspended';
      orgs: string | null;
    }>();
  return results.map((r) => ({
    userId: r.user_id,
    email: r.email,
    label: r.label,
    purpose: r.purpose,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    mfaExempt: r.mfa_exempt === 1,
    captchaExempt: r.captcha_exempt === 1,
    lastLoginAt: r.last_login_at,
    status: r.status,
    orgs: r.orgs ? r.orgs.split(', ') : [],
  }));
}

export async function temporaryUser(db: D1Database, userId: string): Promise<TemporaryUser | null> {
  return (await listTemporaryUsers(db)).find((t) => t.userId === userId) ?? null;
}

export async function isTemporary(db: D1Database, userId: string): Promise<boolean> {
  return (
    (await db
      .prepare('SELECT 1 AS x FROM temporary_users WHERE user_id = ?')
      .bind(userId)
      .first()) !== null
  );
}

/** The temporary account at this address, if any. */
export async function temporaryForEmail(
  db: D1Database,
  email: string,
): Promise<{ userId: string; captchaExempt: boolean } | null> {
  const row = await db
    .prepare('SELECT user_id, captcha_exempt FROM temporary_users WHERE email = ?')
    .bind(email.trim().toLowerCase())
    .first<{ user_id: string; captcha_exempt: number }>();
  return row ? { userId: row.user_id, captchaExempt: row.captcha_exempt === 1 } : null;
}

/** Whether an address belongs to a temporary account: login sends no mail there. */
export async function isTemporaryAddress(db: D1Database, email: string): Promise<boolean> {
  return (await temporaryForEmail(db, email)) !== null;
}

export interface CreateInput {
  label: string;
  purpose: TemporaryPurpose;
  days: number;
  mfaExempt: boolean;
  captchaExempt: boolean;
  /** An organization to put it in, as a member. */
  orgId?: string | null;
  createdBy: string | null;
}

export type CreateResult =
  | { ok: true; userId: string; email: string; password: string; expiresAt: number }
  | { ok: false; reason: 'invalid_label' | 'invalid_days' | 'no_address' | 'unknown_org' };

/** A new temporary user and its first password, shown to staff once. */
export async function createTemporaryUser(
  env: Env,
  now: number,
  input: CreateInput,
): Promise<CreateResult> {
  const db = env.DB;
  const label = input.label.trim().replace(/\s+/g, ' ').slice(0, 80);
  if (label.length < 2) return { ok: false, reason: 'invalid_label' };
  const days = Math.floor(input.days);
  if (!(days >= 1 && days <= setting('temp_users.max_days') / 86_400)) {
    return { ok: false, reason: 'invalid_days' };
  }
  if (input.orgId) {
    const org = await db
      .prepare("SELECT 1 AS ok FROM organizations WHERE id = ? AND status = 'active'")
      .bind(input.orgId)
      .first();
    if (!org) return { ok: false, reason: 'unknown_org' };
  }
  const domain = temporaryDomain(env);
  let email: string | null = null;
  for (let i = 0; i < 12 && !email; i++) {
    const local = localPart(i < 6 ? label : '');
    const candidate = `${local}@${domain}`;
    if (RESERVED.has(local.split('-')[0] ?? '')) continue;
    if (!(await addressTaken(db, candidate))) email = candidate;
  }
  if (!email) return { ok: false, reason: 'no_address' };
  const userId = crypto.randomUUID();
  const password = generatePassword();
  const hash = await hashPassword(env, password);
  const expiresAt = now + days * 86_400;
  await db.batch([
    db
      .prepare(
        `INSERT INTO users (id, status, display_name, primary_email, created_at, updated_at)
         VALUES (?, 'active', ?, ?, ?, ?)`,
      )
      .bind(userId, label, email, now, now),
    db
      .prepare(
        `INSERT INTO temporary_users (user_id, email, label, purpose, created_by, created_at,
           expires_at, mfa_exempt, captcha_exempt)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        userId,
        email,
        label,
        input.purpose,
        input.createdBy,
        now,
        expiresAt,
        input.mfaExempt ? 1 : 0,
        input.captchaExempt ? 1 : 0,
      ),
    setPasswordStatement(db, now, userId, hash),
    ...(input.orgId
      ? [
          db
            .prepare(
              `INSERT INTO org_members (org_id, user_id, role, joined_at)
               VALUES (?, ?, 'member', ?)`,
            )
            .bind(input.orgId, userId, now),
        ]
      : []),
  ]);
  return { ok: true, userId, email, password, expiresAt };
}

/** A new password; the old one stops working and every session ends. */
export async function resetTemporaryPassword(
  env: Env,
  now: number,
  userId: string,
): Promise<string | null> {
  if (!(await isTemporary(env.DB, userId))) return null;
  const password = generatePassword();
  await env.DB.batch([
    setPasswordStatement(env.DB, now, userId, await hashPassword(env, password)),
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId),
  ]);
  return password;
}

/** Moves the expiry `days` from now (never past the longest allowed). */
export async function extendTemporaryUser(
  db: D1Database,
  now: number,
  userId: string,
  days: number,
): Promise<number | null> {
  const max = setting('temp_users.max_days') / 86_400;
  const d = Math.floor(days);
  if (!(d >= 1 && d <= max)) return null;
  const expiresAt = now + d * 86_400;
  const result = await db
    .prepare('UPDATE temporary_users SET expires_at = ? WHERE user_id = ?')
    .bind(expiresAt, userId)
    .run();
  return result.meta.changes > 0 ? expiresAt : null;
}

export async function touchTemporaryUser(db: D1Database, now: number, userId: string) {
  await db
    .prepare('UPDATE temporary_users SET last_login_at = ? WHERE user_id = ?')
    .bind(now, userId)
    .run();
}

/** Temporary users whose time is up (the cron deletes them). */
export async function expiredTemporaryUsers(
  db: D1Database,
  now: number,
  limit = 50,
): Promise<string[]> {
  const { results } = await db
    .prepare(
      'SELECT user_id FROM temporary_users WHERE expires_at <= ? ORDER BY expires_at LIMIT ?',
    )
    .bind(now, limit)
    .all<{ user_id: string }>();
  return results.map((r) => r.user_id);
}
