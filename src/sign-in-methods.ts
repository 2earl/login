import { ownerUserId } from './staff';
/**
 * The ways people sign in to 2earl (DESIGN §4.36), switched on and off on /admin/sign-in without
 * a deploy. A provider's credentials stay Worker settings (its client ID a var, its secret a
 * secret): the admin page shows whether they are there, it never holds them. Organizations'
 * own single sign-on (SAML, OpenID Connect: Okta, Entra ID) is not here: it belongs to each
 * organization (Domains & SSO), and addresses at its domains are sent to it.
 */

export type MethodId = 'google' | 'email' | 'passkey' | 'password' | 'microsoft' | 'apple';

export interface SignInMethod {
  id: MethodId;
  name: string;
  /** What it is, in the reader's words. */
  what: string;
  /** Whether the Worker has what the method needs (credentials). */
  ready: (env: Env) => boolean;
  /** Not built yet: shown with what it will need. */
  planned?: string;
}

const nonEmpty = (value: unknown) => typeof value === 'string' && value.length > 0;

export const SIGN_IN_METHODS: readonly SignInMethod[] = [
  {
    id: 'google',
    name: 'Google',
    what: 'Personal and Google Workspace accounts, through Google’s own sign-in page.',
    ready: (env) => nonEmpty(env.GOOGLE_CLIENT_ID) && nonEmpty(env.GOOGLE_CLIENT_SECRET),
  },
  {
    id: 'email',
    name: 'A code by email',
    what: 'Any address: 2earl emails a six-digit code each time. No password.',
    ready: () => true,
  },
  {
    id: 'passkey',
    name: 'Passkey',
    what: 'Fingerprint, face, screen lock or a security key, once someone has added one.',
    ready: () => true,
  },
  {
    id: 'password',
    name: 'Email and password',
    what: 'An address and a password, with sign-up by a code to the address and password reset by email.',
    ready: () => true,
  },
  {
    id: 'microsoft',
    name: 'Microsoft',
    what: 'Personal Microsoft accounts and work accounts from any Entra ID tenant.',
    ready: () => false,
    planned:
      'Needs an app registration in Microsoft Entra ID (accounts in any organization and personal accounts): its client ID in wrangler.jsonc and its secret as MICROSOFT_CLIENT_SECRET.',
  },
  {
    id: 'apple',
    name: 'Apple',
    what: 'Apple Accounts, including “Hide my email” addresses.',
    ready: () => false,
    planned:
      'Needs an Apple Developer membership: a Services ID, its Team ID and Key ID in wrangler.jsonc, and the .p8 key as APPLE_PRIVATE_KEY.',
  },
];

/** The methods people can switch: built and with their credentials in place. */
export const SWITCHABLE: readonly MethodId[] = ['google', 'email', 'passkey', 'password'];

const key = (id: MethodId) => `method.${id}`;

/** The methods that are on now. A method is on unless an admin turned it off. */
export async function enabledMethods(env: Env): Promise<Set<MethodId>> {
  const { results } = await env.DB.prepare(
    "SELECT key, value FROM settings WHERE key LIKE 'method.%'",
  ).all<{ key: string; value: string }>();
  const off = new Set(results.filter((r) => r.value === 'off').map((r) => r.key));
  return new Set(
    SIGN_IN_METHODS.filter((m) => !m.planned && m.ready(env) && !off.has(key(m.id))).map(
      (m) => m.id,
    ),
  );
}

export async function isMethodOn(env: Env, id: MethodId): Promise<boolean> {
  return (await enabledMethods(env)).has(id);
}

export async function setMethod(db: D1Database, now: number, id: MethodId, on: boolean) {
  await db
    .prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    )
    .bind(key(id), on ? 'on' : 'off', now)
    .run();
}

/**
 * The ways the 2earl owner can sign in. A method can't be turned off if the owner would be left
 * with none of the methods still on: nobody could then switch it back.
 */
export async function ownerWays(env: Env): Promise<Set<MethodId>> {
  const ways = new Set<MethodId>();
  const ownerId = await ownerUserId(env);
  // Not signed in yet: with a Google owner, Google is how they will.
  if (!ownerId) {
    const sub: string = env.OWNER_GOOGLE_SUB;
    return sub.length >= 5 ? new Set(['google']) : ways;
  }
  const owner = { user_id: ownerId };
  const { results } = await env.DB.prepare(
    `SELECT DISTINCT provider AS way FROM identities WHERE user_id = ?1
     UNION SELECT 'passkey' FROM mfa_factors WHERE user_id = ?1 AND kind = 'webauthn'
     UNION SELECT 'password' FROM password_credentials WHERE user_id = ?1`,
  )
    .bind(owner.user_id)
    .all<{ way: string }>();
  for (const { way } of results) {
    if (way === 'google' || way === 'email' || way === 'passkey' || way === 'password') {
      ways.add(way);
    }
  }
  return ways;
}

/** Why a method can't be turned off now, or null when it can. */
export async function cannotTurnOff(env: Env, id: MethodId): Promise<string | null> {
  const on = await enabledMethods(env);
  on.delete(id);
  if (on.size === 0) return 'last_method';
  const owner = await ownerWays(env);
  if (![...owner].some((way) => on.has(way))) return 'owner_locked_out';
  return null;
}

/**
 * Accounts with no other way in than this method (no other sign-in method, no passkey): they
 * can't sign in while it is off, unless their organization's single sign-on lets them.
 */
export async function onlyWayCounts(db: D1Database): Promise<Partial<Record<MethodId, number>>> {
  const { results } = await db
    .prepare(
      `SELECT i.provider AS way, COUNT(*) AS n FROM users u
       JOIN identities i ON i.user_id = u.id
       WHERE u.status = 'active'
         AND (SELECT COUNT(*) FROM identities j WHERE j.user_id = u.id) = 1
         AND NOT EXISTS (SELECT 1 FROM mfa_factors f WHERE f.user_id = u.id AND f.kind = 'webauthn')
         AND NOT EXISTS (SELECT 1 FROM password_credentials pc WHERE pc.user_id = u.id)
       GROUP BY i.provider`,
    )
    .all<{ way: string; n: number }>();
  const counts: Partial<Record<MethodId, number>> = {};
  for (const { way, n } of results) {
    if (way === 'google' || way === 'email') counts[way] = n;
  }
  return counts;
}
