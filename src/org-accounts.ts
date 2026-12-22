import { hashPassword } from './passwords';
import { generatePassword, temporaryDomain } from './temporary-users';

/**
 * Organization-created login accounts (`{username}@2earl.com`):
 * An organization owner creates a managed account with a login-only address at the instance
 * domain (no mailbox behind it) and an auto-generated password. The owner can either have 2earl
 * email the credentials to a real delivery address or copy the password once to share directly.
 *
 * The account is managed by the organization (`users.managed_by = orgId`), so all organization
 * security rules (MFA, passkeys, session lifetime, allowed networks, allowed sign-in methods)
 * and lifecycle controls (deactivate, reactivate, delete) apply immediately — even without
 * verifying a custom domain or setting up SSO/SCIM.
 */

const RESERVED = new Set([
  'admin',
  'administrator',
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
  'owner',
  'postmaster',
  'privacy',
  'root',
  'sales',
  'security',
  'staff',
  'support',
  'system',
  'webmaster',
]);

const USERNAME_PATTERN = /^[a-z0-9](?:[a-z0-9._-]{1,48}[a-z0-9])$/;

export type CreateOrgAccountFailure = 'invalid_username' | 'reserved' | 'taken' | 'invalid_role';

export type CreateOrgAccountResult =
  | {
      ok: true;
      userId: string;
      email: string;
      password: string;
      mustChange: boolean;
    }
  | { ok: false; reason: CreateOrgAccountFailure };

/** Normalises and validates a local-part username, or returns a failure reason. */
export function parseOrgUsername(
  raw: string,
): { ok: true; username: string } | { ok: false; reason: 'invalid_username' | 'reserved' } {
  const cleaned = raw.trim().toLowerCase();
  if (!USERNAME_PATTERN.test(cleaned) || cleaned.includes('..')) {
    return { ok: false, reason: 'invalid_username' };
  }
  if (RESERVED.has(cleaned)) {
    return { ok: false, reason: 'reserved' };
  }
  return { ok: true, username: cleaned };
}

/** Whether `email` is already used by any account, identity, or temporary user. */
async function emailInUse(db: D1Database, email: string): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT 1 AS x FROM identities WHERE email = ?1 COLLATE NOCASE
       UNION SELECT 1 FROM users WHERE primary_email = ?1 COLLATE NOCASE
       UNION SELECT 1 FROM temporary_users WHERE email = lower(?1)
       LIMIT 1`,
    )
    .bind(email)
    .first();
  return row !== null;
}

export async function createOrgLoginAccount(
  env: Env,
  now: number,
  input: {
    orgId: string;
    username: string;
    displayName?: string | null;
    role: 'admin' | 'auditor' | 'member';
    requirePasswordChange: boolean;
  },
): Promise<CreateOrgAccountResult> {
  const parsed = parseOrgUsername(input.username);
  if (!parsed.ok) return parsed;

  const domain = temporaryDomain(env);
  const email = `${parsed.username}@${domain}`;
  if (await emailInUse(env.DB, email)) {
    return { ok: false, reason: 'taken' };
  }

  const userId = crypto.randomUUID();
  const password = generatePassword();
  const hash = await hashPassword(env, password);
  const displayName = input.displayName?.trim().slice(0, 80) || null;
  const mustChange = input.requirePasswordChange ? 1 : 0;

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO users (id, primary_email, display_name, status, managed_by, managed_since, created_at, updated_at)
       VALUES (?, ?, ?, 'active', ?, ?, ?, ?)`,
    ).bind(userId, email, displayName, input.orgId, now, now, now),
    env.DB.prepare(
      `INSERT INTO password_credentials (user_id, hash, set_at, must_change)
       VALUES (?, ?, ?, ?)`,
    ).bind(userId, hash, now, mustChange),
    env.DB.prepare(
      `INSERT INTO org_members (org_id, user_id, role, joined_at)
       VALUES (?, ?, ?, ?)`,
    ).bind(input.orgId, userId, input.role, now),
  ]);

  return {
    ok: true,
    userId,
    email,
    password,
    mustChange: input.requirePasswordChange,
  };
}
