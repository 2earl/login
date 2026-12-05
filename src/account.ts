import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import { instance } from './instance';

/**
 * The data-subject rights on /account (docs/DATA_PROTECTION.md §6): a copy of everything the
 * account holds (Art. 15, 20) and deletion (Art. 17, DESIGN §6.3).
 */

export const EXPORT_FORMAT = '2earl-login-export/1';

function iso(unixSeconds: number | null | undefined): string | null {
  return typeof unixSeconds === 'number' ? new Date(unixSeconds * 1000).toISOString() : null;
}

/** Every grant ID of the user. Collected before revoking, so revocation can't skip a page. */
async function grantIds(oauth: OAuthHelpers, userId: string): Promise<string[]> {
  const ids: string[] = [];
  let cursor: string | undefined;
  do {
    const page = await oauth.listUserGrants(userId, { limit: 1000, ...(cursor ? { cursor } : {}) });
    ids.push(...page.items.map((grant) => grant.id));
    cursor = page.cursor;
  } while (cursor);
  return ids;
}

/** Revokes every grant of the user, with its tokens. Returns how many there were. */
export async function revokeAllGrants(oauth: OAuthHelpers, userId: string): Promise<number> {
  const ids = await grantIds(oauth, userId);
  for (const id of ids) await oauth.revokeGrant(id, userId);
  return ids.length;
}

/** What the account holds, as a JSON document the user downloads (DATA_PROTECTION §6). */
export async function exportAccount(
  env: Env,
  db: D1Database,
  oauth: OAuthHelpers,
  userId: string,
  currentSessionHash: string,
  now: number,
): Promise<Record<string, unknown>> {
  const [
    user,
    identities,
    sessions,
    invitation,
    events,
    factors,
    codes,
    subjects,
    orgs,
    sent,
    scim,
  ] = await db.batch<Record<string, unknown>>([
    db
      .prepare(
        `SELECT id, status, display_name, primary_email, created_at, updated_at,
                managed_by, managed_since, deactivated_at, delete_after, locale
         FROM users WHERE id = ?`,
      )
      .bind(userId),
    db
      .prepare(
        `SELECT provider, subject, email, email_verified, created_at, last_login_at
         FROM identities WHERE user_id = ? ORDER BY created_at`,
      )
      .bind(userId),
    db
      .prepare(
        `SELECT id_hash, aal, created_at, last_seen_at, expires_at, ip_prefix, user_agent_hash,
                device, method
         FROM sessions WHERE user_id = ? ORDER BY created_at`,
      )
      .bind(userId),
    db
      .prepare(
        `SELECT a.added_by, a.created_at FROM allowlist a
         JOIN identities i ON i.provider = 'google' AND a.kind = 'google_sub' AND a.value = i.subject
         WHERE i.user_id = ?`,
      )
      .bind(userId),
    db
      .prepare(
        `SELECT at, event, client_id, ip_prefix, detail FROM audit_events
         WHERE actor_user_id = ? ORDER BY at`,
      )
      .bind(userId),
    db
      .prepare(
        `SELECT kind, label, created_at, last_used_at FROM mfa_factors
         WHERE user_id = ? ORDER BY created_at`,
      )
      .bind(userId),
    db
      .prepare(
        'SELECT COUNT(*) AS unused FROM recovery_codes WHERE user_id = ? AND used_at IS NULL',
      )
      .bind(userId),
    db
      .prepare(
        'SELECT sector, sub, created_at FROM oidc_subjects WHERE user_id = ? ORDER BY created_at',
      )
      .bind(userId),
    db
      .prepare(
        `SELECT o.id, o.name, o.status, m.role, m.joined_at FROM org_members m
         JOIN organizations o ON o.id = m.org_id WHERE m.user_id = ? ORDER BY m.joined_at`,
      )
      .bind(userId),
    db
      .prepare(
        `SELECT i.org_id, i.email, i.role, i.created_at, i.expires_at FROM org_invitations i
         WHERE i.invited_by = ? ORDER BY i.created_at`,
      )
      .bind(userId),
    db
      .prepare(
        `SELECT org_id, user_name, external_id, display_name, given_name, family_name, active,
                  created_at, updated_at
           FROM scim_users WHERE user_id = ? ORDER BY created_at`,
      )
      .bind(userId),
  ]);

  const account = user?.results[0];
  const apps = [];
  let cursor: string | undefined;
  do {
    const page = await oauth.listUserGrants(userId, { limit: 1000, ...(cursor ? { cursor } : {}) });
    for (const grant of page.items) {
      let name: string | null = null;
      try {
        name = (await oauth.lookupClient(grant.clientId))?.clientName ?? null;
      } catch {
        // A client metadata document that can't be fetched now: export the grant without it.
      }
      apps.push({
        clientId: grant.clientId,
        name,
        permissions: grant.scope,
        redirectUri: grant.redirectUri ?? null,
        allowedAt: iso(grant.createdAt),
        expiresAt: iso(grant.expiresAt),
      });
    }
    cursor = page.cursor;
  } while (cursor);

  return {
    format: EXPORT_FORMAT,
    exportedAt: iso(now),
    service: instance(env).issuer,
    privacyPolicy: instance(env).links.privacy || null,
    account: account
      ? {
          id: account.id,
          status: account.status,
          name: account.display_name,
          email: account.primary_email,
          language: account.locale ?? null,
          createdAt: iso(account.created_at as number),
          updatedAt: iso(account.updated_at as number),
        }
      : null,
    // OpenID Connect (DESIGN §4.11): the ID each site you signed in to knows you by.
    siteIds: (subjects?.results ?? []).map((row) => ({
      site: row.sector,
      id: row.sub,
      since: iso(row.created_at as number),
    })),
    // Organizations (DESIGN §4.14): where you're a member, and invitations you sent that are open.
    organizations: (orgs?.results ?? []).map((row) => ({
      id: row.id,
      name: row.name,
      status: row.status,
      role: row.role,
      joinedAt: iso(row.joined_at as number),
    })),
    invitationsSent: (sent?.results ?? []).map((row) => ({
      organization: row.org_id,
      email: row.email,
      role: row.role,
      sentAt: iso(row.created_at as number),
      expiresAt: iso(row.expires_at as number),
    })),
    // What organizations' directories said about you (DESIGN §4.16).
    directoryRecords: (scim?.results ?? []).map((row) => ({
      organization: row.org_id,
      userName: row.user_name,
      externalId: row.external_id,
      displayName: row.display_name,
      givenName: row.given_name,
      familyName: row.family_name,
      active: row.active === 1,
      createdAt: iso(row.created_at as number),
      updatedAt: iso(row.updated_at as number),
    })),
    signInMethods: (identities?.results ?? []).map((row) => ({
      provider: row.provider,
      accountId: row.subject,
      email: row.email,
      emailVerified: row.email_verified === 1,
      linkedAt: iso(row.created_at as number),
      lastSignInAt: iso(row.last_login_at as number),
    })),
    sessions: (sessions?.results ?? []).map((row) => ({
      thisBrowser: row.id_hash === currentSessionHash,
      assurance: row.aal,
      device: row.device ?? null,
      signedInWith: row.method ?? null,
      createdAt: iso(row.created_at as number),
      lastActiveAt: iso(row.last_seen_at as number),
      expiresAt: iso(row.expires_at as number),
      networkPrefix: row.ip_prefix,
      browserFingerprint: row.user_agent_hash,
    })),
    connectedApps: apps,
    secondFactor: {
      factors: (factors?.results ?? []).map((row) => ({
        type: row.kind === 'webauthn' ? 'passkey' : 'authenticator app',
        name: row.label,
        addedAt: iso(row.created_at as number),
        lastUsedAt: iso(row.last_used_at as number | null),
      })),
      recoveryCodesUnused: codes?.results[0]?.unused ?? 0,
    },
    invitation: invitation?.results[0]
      ? {
          addedBy: invitation.results[0].added_by,
          createdAt: iso(invitation.results[0].created_at as number),
        }
      : null,
    securityLog: (events?.results ?? []).map((row) => ({
      at: iso(row.at as number),
      event: row.event,
      clientId: row.client_id,
      networkPrefix: row.ip_prefix,
      detail: typeof row.detail === 'string' ? (JSON.parse(row.detail) as unknown) : null,
    })),
    notes: [
      'Network prefixes are shortened IP addresses (/24 for IPv4, /48 for IPv6). Full IP addresses are never stored.',
      'browserFingerprint is a shortened SHA-256 hash of the browser’s user-agent string, not the string itself.',
      'Session cookies, access tokens, refresh tokens and authorization codes are stored only as hashes and are not included.',
      'Second-factor secrets are not included: passkey public keys, the encrypted authenticator-app secret and hashed recovery codes.',
      'services lists what each other 2earl service (such as the MCP gateway) holds about you, as that service reports it.',
      'Security log entries are kept for 90 days. Sign-in attempts made before you were signed in are not linked to your account and are not included.',
    ],
  };
}
