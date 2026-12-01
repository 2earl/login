import type { Hono } from 'hono';
import type { Deps } from './app';
import { audit } from './audit';
import { isValidLogoutUri, setBackchannelLogout } from './backchannel-logout';
import { clientIp, type AppEnv } from './http';
import { authorizationServer } from './oauth';

/**
 * OAuth 2.0 Dynamic Client Registration (RFC 7591).
 *
 * Registers public PKCE clients (`token_endpoint_auth_method: 'none'`) and confidential
 * clients (`client_secret_basic`, `client_secret_post`), including optional OIDC
 * `backchannel_logout_uri`.
 */

const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };

function isAllowedRedirectUri(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.hash) return false;
    if (u.protocol === 'https:') return true;
    return u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1');
  } catch {
    return false;
  }
}

export function registerDynamicClientRegistration(app: Hono<AppEnv>, deps: Deps): void {
  app.post('/oauth/register', async (c) => {
    const { success } = await c.env.TOKEN_RATE_LIMITER.limit({ key: clientIp(c) ?? 'unknown' });
    if (!success) return c.json({ error: 'temporarily_unavailable' }, 429, NO_STORE);

    const body = await c.req.json<Record<string, unknown>>().catch(() => null);
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json(
        { error: 'invalid_client_metadata', error_description: 'JSON object body is required' },
        400,
        NO_STORE,
      );
    }

    const redirectUrisRaw = body.redirect_uris;
    if (
      !Array.isArray(redirectUrisRaw) ||
      redirectUrisRaw.length === 0 ||
      redirectUrisRaw.length > 20 ||
      !redirectUrisRaw.every((u): u is string => typeof u === 'string' && isAllowedRedirectUri(u))
    ) {
      return c.json(
        {
          error: 'invalid_redirect_uri',
          error_description: 'redirect_uris must be a non-empty list of https or localhost URIs',
        },
        400,
        NO_STORE,
      );
    }

    const authMethodRaw = body.token_endpoint_auth_method ?? 'none';
    if (
      authMethodRaw !== 'none' &&
      authMethodRaw !== 'client_secret_basic' &&
      authMethodRaw !== 'client_secret_post'
    ) {
      return c.json(
        {
          error: 'invalid_client_metadata',
          error_description: 'Unsupported token_endpoint_auth_method',
        },
        400,
        NO_STORE,
      );
    }

    const clientName =
      typeof body.client_name === 'string' && body.client_name.trim().length > 0
        ? body.client_name.trim().slice(0, 80)
        : 'Registered app';

    const backchannelLogoutUri =
      typeof body.backchannel_logout_uri === 'string' ? body.backchannel_logout_uri.trim() : null;
    if (backchannelLogoutUri !== null && !isValidLogoutUri(backchannelLogoutUri)) {
      return c.json(
        {
          error: 'invalid_client_metadata',
          error_description: 'backchannel_logout_uri must be https or http://localhost',
        },
        400,
        NO_STORE,
      );
    }
    const backchannelSessionRequired = body.backchannel_logout_session_required !== false;

    const now = deps.now();
    const oauth = authorizationServer(c.env).getOAuthApi(c.env);
    const created = await oauth.createClient({
      clientName,
      redirectUris: redirectUrisRaw,
      tokenEndpointAuthMethod: authMethodRaw,
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
    });

    if (backchannelLogoutUri) {
      await setBackchannelLogout(
        c.env.DB,
        now,
        created.clientId,
        backchannelLogoutUri,
        backchannelSessionRequired,
      );
    }

    await audit(c.env.DB, now, 'oauth.client_registered', {
      ipPrefix: clientIp(c),
      detail: { client_id: created.clientId, auth_method: authMethodRaw },
    });

    return c.json(
      {
        client_id: created.clientId,
        client_id_issued_at: now,
        ...(created.clientSecret
          ? { client_secret: created.clientSecret, client_secret_expires_at: 0 }
          : {}),
        client_name: clientName,
        redirect_uris: redirectUrisRaw,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: authMethodRaw,
        ...(backchannelLogoutUri
          ? {
              backchannel_logout_uri: backchannelLogoutUri,
              backchannel_logout_session_required: backchannelSessionRequired,
            }
          : {}),
      },
      201,
      NO_STORE,
    );
  });
}
