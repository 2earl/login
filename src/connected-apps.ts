import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import type { ConnectedApp } from './pages';
import { resolveScopeLabel } from './service-registry';
import { scopeLabel } from './services';

/** The apps an account allowed to act for it, with their names and what they may do. */
export async function connectedApps(
  oauth: OAuthHelpers,
  userId: string,
  env?: Env,
): Promise<ConnectedApp[]> {
  const { items } = await oauth.listUserGrants(userId);
  return Promise.all(
    items
      .filter((grant) => !(grant.metadata as { sts?: boolean } | undefined)?.sts)
      .map(async (grant) => {
        let name = 'Unknown app';
        try {
          name = (await oauth.lookupClient(grant.clientId))?.clientName ?? name;
        } catch {
          // A CIMD document that can't be fetched right now: still list the grant so it can be
          // disconnected.
        }
        let domain: string | null = null;
        if (grant.clientId.startsWith('https://')) {
          try {
            domain = new URL(grant.clientId).host;
          } catch {
            domain = null;
          }
        }
        const scopes = env
          ? await Promise.all(grant.scope.map((s) => resolveScopeLabel(env, s)))
          : grant.scope.map(scopeLabel);
        return {
          grantId: grant.id,
          clientId: grant.clientId,
          name,
          domain,
          scopes,
          allowedAt: grant.createdAt,
        };
      }),
  );
}
