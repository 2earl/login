import { audit } from './audit';
import { randomToken } from './crypto';
import { authorizationServer } from './oauth';
import { issueLogoutToken, pairwiseSubject, sectorFor } from './oidc';

/**
 * OIDC Back-Channel Logout 1.0: stores per-client `backchannel_logout_uri` and dispatches
 * signed `logout+jwt` tokens when a user's session ends.
 */

export interface BackchannelLogoutConfig {
  clientId: string;
  backchannelLogoutUri: string;
  backchannelLogoutSessionRequired: boolean;
  updatedAt: number;
}

export function isValidLogoutUri(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' || (u.protocol === 'http:' && u.hostname === 'localhost');
  } catch {
    return false;
  }
}

export async function getBackchannelLogout(
  db: D1Database,
  clientId: string,
): Promise<BackchannelLogoutConfig | null> {
  const row = await db
    .prepare(
      'SELECT client_id, backchannel_logout_uri, backchannel_logout_session_required, updated_at FROM oidc_client_logout WHERE client_id = ?',
    )
    .bind(clientId)
    .first<{
      client_id: string;
      backchannel_logout_uri: string;
      backchannel_logout_session_required: number;
      updated_at: number;
    }>();
  if (!row) return null;
  return {
    clientId: row.client_id,
    backchannelLogoutUri: row.backchannel_logout_uri,
    backchannelLogoutSessionRequired: row.backchannel_logout_session_required === 1,
    updatedAt: row.updated_at,
  };
}

export async function setBackchannelLogout(
  db: D1Database,
  now: number,
  clientId: string,
  uri: string,
  sessionRequired = true,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO oidc_client_logout (client_id, backchannel_logout_uri, backchannel_logout_session_required, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (client_id) DO UPDATE SET
         backchannel_logout_uri = excluded.backchannel_logout_uri,
         backchannel_logout_session_required = excluded.backchannel_logout_session_required,
         updated_at = excluded.updated_at`,
    )
    .bind(clientId, uri, sessionRequired ? 1 : 0, now)
    .run();
}

export async function deleteBackchannelLogout(db: D1Database, clientId: string): Promise<void> {
  await db.prepare('DELETE FROM oidc_client_logout WHERE client_id = ?').bind(clientId).run();
}

export function sessionSid(sessionIdHash: string): string {
  return sessionIdHash.slice(0, 24);
}

export async function dispatchBackchannelLogout(
  env: Env,
  fetchFn: typeof fetch,
  params: { now: number; userId: string; sid?: string | null },
): Promise<number> {
  const { results: configs } = await env.DB.prepare(
    'SELECT client_id, backchannel_logout_uri, backchannel_logout_session_required, updated_at FROM oidc_client_logout',
  ).all<{
    client_id: string;
    backchannel_logout_uri: string;
    backchannel_logout_session_required: number;
    updated_at: number;
  }>();
  if (configs.length === 0) return 0;

  const byClient = new Map(configs.map((r) => [r.client_id, r]));
  const oauth = authorizationServer(env).getOAuthApi(env);
  const targets = new Map<string, { sub: string; sid: string | null }>();

  let cursor: string | undefined;
  do {
    const page = await oauth.listUserGrants(params.userId, {
      limit: 1000,
      ...(cursor ? { cursor } : {}),
    });
    for (const grant of page.items) {
      if (!byClient.has(grant.clientId) || targets.has(grant.clientId)) continue;
      if (!grant.scope.includes('openid')) continue;
      const client = await oauth.lookupClient(grant.clientId).catch(() => null);
      const redirectUri = client?.redirectUris[0];
      if (!redirectUri) continue;
      const sub = await pairwiseSubject(
        env.DB,
        params.now,
        params.userId,
        sectorFor(grant.clientId, redirectUri),
      );
      targets.set(grant.clientId, {
        sub,
        sid: params.sid ?? null,
      });
    }
    cursor = page.cursor;
  } while (cursor);

  let sent = 0;
  for (const [clientId, target] of targets) {
    const cfg = byClient.get(clientId);
    if (!cfg) continue;
    const sid = cfg.backchannel_logout_session_required === 1 ? target.sid : null;
    const logoutToken = await issueLogoutToken(env, {
      now: params.now,
      clientId,
      sub: target.sub,
      sid,
      jti: randomToken(16),
    });
    try {
      await fetchFn(cfg.backchannel_logout_uri, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ logout_token: logoutToken }).toString(),
      });
      sent += 1;
    } catch {
      // Best-effort delivery; failures must not block user sign-out.
    }
  }

  if (sent > 0) {
    await audit(env.DB, params.now, 'oidc.backchannel_logout_sent', {
      actorUserId: params.userId,
      detail: { clients: sent },
    });
  }
  return sent;
}

/**
 * Tells every app with an OpenID Connect session for the account that it ended (DESIGN §4.45):
 * on deletion, suspension, deactivation and "sign out everywhere". Never throws. Must run before
 * the account's grants are revoked: the apps to tell are found from them.
 */
export async function logoutEverywhere(
  env: Env,
  fetchFn: typeof fetch,
  now: number,
  userId: string,
): Promise<number> {
  return dispatchBackchannelLogout(env, fetchFn, { now, userId }).catch((error: unknown) => {
    console.error('back-channel logout failed', error instanceof Error ? error.name : 'unknown');
    return 0;
  });
}
