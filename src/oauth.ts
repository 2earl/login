import { appAllowed } from './app-access';
import { recordServicePerson } from './service-people';
import { teamOnlyBlocked } from './team-only';
import {
  GrantType,
  OAuthAuthorizationServer,
  OAuthError,
} from '@cloudflare/workers-oauth-provider';
import { audit } from './audit';
import { clientScopePolicy, refusedScopes } from './authz/client-policy';
import { dpopOf } from './dpop';
import type { SignInMethod } from './sessions';
import {
  resolveAllResources,
  resolveAllServices,
  resolveServiceForResource,
} from './service-registry';
import { IDENTITY, allResources, allScopes, scopeLabel } from './services';
import { isUserActive } from './users';

/**
 * The OAuth 2.1 authorization server for apps (MCP clients). Built on
 * @cloudflare/workers-oauth-provider in its split authorization-server role
 * (docs/DESIGN.md §5). The library owns metadata, the token endpoint and revocation; this
 * Worker owns /authorize, sign-in and consent.
 */

/** Every scope this server can grant, from the service registry (src/services.ts). */
export { scopeLabel };

/** DESIGN §5.2 */
export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
export const REFRESH_TOKEN_IDLE_TTL_SECONDS = 7 * 24 * 60 * 60;
/**
 * How long the last good copy of a client's metadata document stands in while its host is down.
 * Outages seen so far lasted about half an hour; a client owner who withdraws a document with 404
 * stays usable this long, so it is shorter than the library's 24 hours. 410 withdraws at once.
 */
export const CIMD_FALLBACK_SECONDS = 6 * 60 * 60;
export const GRANT_MAX_AGE_SECONDS = 90 * 24 * 60 * 60;

/** RFC 8693 §4.1 delegation claim: the service acting on behalf of the subject. */
export interface ActorClaim {
  sub: string;
  client_id?: string;
  act?: ActorClaim;
}

/**
 * Stored encrypted with each grant. Kept to an internal user ID and the time of authorization:
 * no email or name (DESIGN §6.2).
 */
export interface GrantProps {
  uid: string;
  authTime: number;
  /**
   * When the user last verified a second factor in the session that approved this grant, or
   * null. Apps that need a recent second factor (`acr_values=urn:2earl:aal2`) check it.
   */
  aal2At: number | null;
  /**
   * When the person signed in to the session that approved this grant, and how (RFC 9470 and
   * OIDC `auth_time`/`amr`). Grants from before phase 8c don't have them.
   */
  signedInAt?: number;
  method?: SignInMethod | null;
  /** The key this grant's refresh tokens are bound to (DPoP, DESIGN §4.15). */
  dpopJkt?: string;
  /** A service account's grant (DESIGN §4.33): `uid` is the account (`sa_…`), not a person. */
  kind?: 'service_account';
  /**
   * The organization the token acts for: a service account's own, or the one a person chose for
   * an app with `organization` on /authorize (DESIGN §4.32). Checked at every exchange.
   */
  org?: string;
  /** RFC 8693 §4.1 delegation chain when issued via STS token exchange. */
  act?: ActorClaim;
  /** STS lifetime cap (Unix seconds): exchanged tokens never outlive their subject token. */
  stsExpiresAt?: number;
  /** Original client ID preserved on self-attenuated STS tokens. */
  stsClientId?: string;
  /** Access tokens only: the key the token is bound to (RFC 9449 §6.1). */
  cnf?: { jkt: string };
  /** OpenID Connect grants only (DESIGN §4.11). */
  oidc?: {
    /** The pairwise subject this app knows the user by (`oidc_subjects`). */
    sub: string;
    /** The app's `nonce`, returned once, in the ID token of the code exchange. */
    nonce: string | null;
    /** Opaque session identifier for OIDC Back-Channel Logout 1.0 (`sid` claim). */
    sid?: string;
    /** Phase 8b grants carried these here; newer grants have them at the top level. */
    signedInAt?: number;
    method?: SignInMethod | null;
  };
}

/**
 * DPoP at the token endpoint (DESIGN §4.15, RFC 9449 §5). The token endpoint checked the proof and
 * put its key in `env` (src/dpop.ts); here the grant and the token are bound to it.
 * - A grant bound to a key (`dpopJkt`) is refreshed only with a proof from that key.
 * - The first proof binds the grant, so its refresh tokens are useless without the key.
 * - The access token is bound (`cnf.jkt`) only for a resource that checks proofs; otherwise the
 *   client gets a bearer token, as RFC 9449 allows.
 */
async function dpopBinding(
  env: Env,
  props: GrantProps,
  resource: string,
): Promise<{ newProps?: GrantProps; accessTokenProps?: GrantProps } | undefined> {
  const dpop = dpopOf(env);
  const bound = props.dpopJkt ?? null;
  if (bound && dpop?.jkt !== bound) {
    throw new OAuthError('invalid_grant', {
      description: 'This grant is bound to a key: send a DPoP proof made with it.',
    });
  }
  if (!dpop) return undefined;
  const result: { newProps?: GrantProps; accessTokenProps?: GrantProps } = {};
  const grantProps = bound ? props : { ...props, dpopJkt: dpop.jkt };
  if (!bound) result.newProps = grantProps;
  if ((await resolveServiceForResource(env, resource))?.dpop) {
    result.accessTokenProps = { ...grantProps, cnf: { jkt: dpop.jkt } };
    dpop.accessTokenBound = true;
  }
  return result;
}

/** `acr_values` an app sends to require a recent second factor before login approves. */
export const ACR_AAL2 = 'urn:2earl:aal2';

/** Unix seconds. The same clock stamps `authTime` (app.ts) and checks it here. */
let clock = (): number => Math.floor(Date.now() / 1000);

/** Tests only: run the authorization server on the app's injected clock. */
export function setOAuthClock(now: () => number): void {
  clock = now;
}

const servers = new Map<string, OAuthAuthorizationServer<Env>>();

function buildServer(
  env: Env,
  resources: string[],
  scopesSupported: string[],
): OAuthAuthorizationServer<Env> {
  const key = `${env.ISSUER}|${resources.join(' ')}|${scopesSupported.join(' ')}`;
  let server = servers.get(key);
  if (!server) {
    server = new OAuthAuthorizationServer<Env>({
      issuer: env.ISSUER,
      resources,
      // An OpenID Connect client that sends no `resource` gets a token for the UserInfo
      // endpoint; every other client must name its resource (app.ts checks that).
      defaultResource: IDENTITY.resource(env),
      scopesSupported,
      // MCP 2026-07-28 client registration. Needs the global_fetch_strictly_public flag
      // (wrangler.jsonc), which keeps metadata fetches off private and same-zone addresses.
      clientIdMetadataDocumentEnabled: true,
      clientIdMetadataDocumentFallback: { maxAgeSeconds: CIMD_FALLBACK_SECONDS },
      accessTokenTTL: ACCESS_TOKEN_TTL_SECONDS,
      refreshTokenTTL: REFRESH_TOKEN_TTL_SECONDS,
      refreshTokenIdleTTL: REFRESH_TOKEN_IDLE_TTL_SECONDS,
      tokenExchangeCallback: async ({
        grantType,
        props,
        userId,
        grantId,
        env,
        resource,
        clientId,
        scope,
      }) => {
        const grantProps = props as GrantProps;
        if (grantProps.stsExpiresAt !== undefined && clock() >= grantProps.stsExpiresAt) {
          await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
          throw new OAuthError('invalid_grant', {
            description: 'This exchanged token has expired.',
          });
        }
        // A service account (DESIGN §4.33): active, with its own client, in an active
        // organization; one code exchange per token, never a refresh token.
        if (grantProps.kind === 'service_account') {
          const active = grantProps.act
            ? await env.DB.prepare(
                `SELECT 1 AS ok FROM service_accounts s
                 JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
                 WHERE s.id = ? AND s.status = 'active'`,
              )
                .bind(userId)
                .first<{ ok: number }>()
            : await env.DB.prepare(
                `SELECT 1 AS ok FROM service_accounts s
                 JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
                 WHERE s.id = ? AND s.client_id = ? AND s.status = 'active'`,
              )
                .bind(userId, clientId)
                .first<{ ok: number }>();
          if (!active || grantType !== GrantType.AUTHORIZATION_CODE) {
            await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
            throw new OAuthError('invalid_grant', {
              description: 'This service account is no longer active.',
            });
          }
          return { ...(await dpopBinding(env, grantProps, resource)), refreshTokenTTL: 0 };
        }
        // Every code exchange and refresh checks that the account still exists and is active.
        // Deletion and suspension revoke grants, but a grant created while that was running (a
        // consent submitted in another tab) is caught here, at the latest 15 minutes later.
        if (!(await isUserActive(env.DB, userId))) {
          await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
          await audit(env.DB, clock(), 'grant.refused', { detail: { reason: 'user_inactive' } });
          throw new OAuthError('invalid_grant', {
            description: 'This account is no longer active.',
          });
        }
        // A grant for an organization lasts while the person is an active member of it.
        const grantOrg = grantProps.org;
        if (grantOrg) {
          const member = await env.DB.prepare(
            `SELECT 1 AS ok FROM org_members m
             JOIN organizations o ON o.id = m.org_id AND o.status = 'active'
             WHERE m.org_id = ? AND m.user_id = ?`,
          )
            .bind(grantOrg, userId)
            .first<{ ok: number }>();
          if (!member) {
            await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
            await audit(env.DB, clock(), 'grant.refused', {
              actorUserId: userId,
              clientId,
              detail: { reason: 'not_a_member', org: grantOrg },
            });
            throw new OAuthError('invalid_grant', {
              description: 'This account is no longer a member of the organization.',
            });
          }
        }
        // For delegated STS tokens (act set), the client is the actor service account; verify it.
        if (grantProps.act) {
          const actorActive = await env.DB.prepare(
            `SELECT 1 AS ok FROM service_accounts s
             JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
             WHERE s.id = ? AND s.client_id = ? AND s.status = 'active'`,
          )
            .bind(grantProps.act.sub, clientId)
            .first<{ ok: number }>();
          if (!actorActive || grantType !== GrantType.AUTHORIZATION_CODE) {
            await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
            throw new OAuthError('invalid_grant', {
              description: 'This service account is no longer active.',
            });
          }
        } else if (
          !(await appAllowed(env.DB, userId, grantProps.stsClientId ?? clientId)).allowed
        ) {
          // The organization that manages the account may allow only some apps (DESIGN §4.22):
          // checked at every exchange and refresh, so access ends within one access token's life.
          await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
          await audit(env.DB, clock(), 'grant.refused', {
            actorUserId: userId,
            clientId,
            detail: { reason: 'app_not_allowed' },
          });
          throw new OAuthError('invalid_grant', {
            description: 'The organization that manages this account doesn’t allow this app.',
          });
        }
        // An app's own sign-in scope is for that app only (DESIGN §4.32): also checked here, so
        // the device flow, pushed requests and grants made before the rule are covered.
        const service = await resolveServiceForResource(env, resource);
        const refused = service ? refusedScopes(env, service, clientId, scope) : [];
        if (refused.length > 0) {
          if ((await clientScopePolicy(env.DB)) === 'enforce') {
            await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
            await audit(env.DB, clock(), 'grant.refused', {
              actorUserId: userId,
              clientId,
              detail: { reason: 'scope_not_for_client', scope: refused.join(' ') },
            });
            throw new OAuthError('invalid_grant', {
              description: 'This app may not use these permissions.',
            });
          }
          if (grantType === GrantType.AUTHORIZATION_CODE) {
            await audit(env.DB, clock(), 'authz.scope_policy_would_refuse', {
              actorUserId: userId,
              clientId,
              detail: { scope: refused.join(' '), at: 'token' },
            });
          }
        }
        // A service only its team may use (DESIGN §4.57): checked at every exchange and refresh,
        // so someone taken off the team loses access within one access token's life.
        if (service && (await teamOnlyBlocked(env, userId, service, scope)).blocked.length > 0) {
          await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
          await audit(env.DB, clock(), 'grant.refused', {
            actorUserId: userId,
            clientId,
            detail: { reason: 'team_only' },
          });
          throw new OAuthError('invalid_grant', {
            description: 'This app is only for its team.',
          });
        }
        // The service's people (DESIGN §4.58): whoever gets a token for it is one of them.
        if (service && service.id !== IDENTITY.id && !grantProps.act) {
          await recordServicePerson(env.DB, service.id, userId, clock());
        }
        const binding = await dpopBinding(env, grantProps, resource);
        if (grantProps.stsExpiresAt !== undefined) {
          if (grantType !== GrantType.AUTHORIZATION_CODE) {
            await authorizationServer(env).getOAuthApi(env).revokeGrant(grantId, userId);
            throw new OAuthError('invalid_grant', {
              description: 'Exchanged tokens cannot be refreshed.',
            });
          }
          return { ...binding, refreshTokenTTL: 0 };
        }
        if (grantType !== GrantType.REFRESH_TOKEN) return binding;
        // Absolute grant lifetime: however often a grant is refreshed, it ends 90 days after
        // the user approved it, and the user signs in again.
        const { authTime } = props as GrantProps;
        const remaining = authTime + GRANT_MAX_AGE_SECONDS - clock();
        if (remaining < 60) {
          throw new OAuthError('invalid_grant', {
            description: 'This authorization has expired. Sign in again.',
          });
        }
        return {
          ...binding,
          refreshTokenIdleTTL: Math.min(REFRESH_TOKEN_IDLE_TTL_SECONDS, remaining),
        };
      },
      onError: ({ code, status, internal }) => {
        // Stable reason codes only; never request data or credentials.
        console.warn('oauth_error', code, status, internal.category, internal.reason);
      },
    });
    servers.set(key, server);
  }
  return server;
}

/** One server per issuer/resource configuration; built once per isolate. */
export function authorizationServer(env: Env): OAuthAuthorizationServer<Env> {
  return buildServer(env, allResources(env), Object.keys(allScopes()));
}

/** Dynamic authorization server including D1-registered services. */
export async function resolveAuthorizationServer(env: Env): Promise<OAuthAuthorizationServer<Env>> {
  const [resources, services] = await Promise.all([
    resolveAllResources(env),
    resolveAllServices(env),
  ]);
  const scopes = [
    ...new Set([
      ...Object.keys(IDENTITY.scopes),
      ...services.flatMap((s) => Object.keys(s.scopes)),
    ]),
  ];
  return buildServer(env, resources, scopes);
}
