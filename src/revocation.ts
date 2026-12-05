import { decodeJwt } from 'jose';
import type { Hono } from 'hono';
import type { Deps } from './app';
import { audit } from './audit';
import { sha256Hex, timingSafeEqual } from './crypto';
import { clientIp, type AppContext, type AppEnv } from './http';
import { authorizationServer, type GrantProps } from './oauth';
import { authenticateServiceAccount } from './service-accounts';
import { revokeStsJwt, verifyStsJwt } from './sts-jwt';

/**
 * OAuth 2.0 Token Revocation (RFC 7009).
 *
 * Revokes opaque access/refresh tokens via the OAuthProvider grant store and revokes RFC 9068
 * STS JWTs by recording their `jti` in `revoked_tokens` until natural expiration.
 */

const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };

function basicAuth(header: string | undefined): { id: string; secret: string } | null {
  if (!header?.startsWith('Basic ')) return null;
  let decoded: string;
  try {
    decoded = atob(header.slice(6).trim());
  } catch {
    return null;
  }
  const colon = decoded.indexOf(':');
  if (colon < 1) return null;
  try {
    return {
      id: decodeURIComponent(decoded.slice(0, colon)),
      secret: decodeURIComponent(decoded.slice(colon + 1)),
    };
  } catch {
    return null;
  }
}

async function authenticateCaller(
  c: AppContext,
  now: number,
  form: FormData,
): Promise<
  | { ok: true; clientId: string }
  | { ok: false; status: 400 | 401; error: 'invalid_request' | 'invalid_client' }
> {
  const basic = basicAuth(c.req.header('Authorization'));
  const formClientId = form.get('client_id');
  const formSecret = form.get('client_secret');
  const hasAssertion =
    typeof form.get('client_assertion') === 'string' ||
    typeof form.get('client_assertion_type') === 'string';

  if (basic && (typeof formClientId === 'string' || typeof formSecret === 'string')) {
    return { ok: false, status: 400, error: 'invalid_request' };
  }

  // Service account credentials (secret or private_key_jwt).
  if (
    hasAssertion ||
    (basic && basic.id.startsWith('sa_')) ||
    (typeof formClientId === 'string' && formClientId.startsWith('sa_'))
  ) {
    const sa = await authenticateServiceAccount(c, now, form);
    if (!sa) return { ok: false, status: 401, error: 'invalid_client' };
    return { ok: true, clientId: sa.row.client_id };
  }

  const clientId = basic?.id ?? (typeof formClientId === 'string' ? formClientId : '');
  if (!clientId) return { ok: false, status: 401, error: 'invalid_client' };

  const oauth = authorizationServer(c.env).getOAuthApi(c.env);
  let client;
  try {
    client = await oauth.lookupClient(clientId);
  } catch {
    client = null;
  }
  if (!client) return { ok: false, status: 401, error: 'invalid_client' };

  if (client.clientSecret) {
    const secret = basic?.secret ?? (typeof formSecret === 'string' ? formSecret : '');
    if (!secret) return { ok: false, status: 401, error: 'invalid_client' };
    const presented = await sha256Hex(secret);
    if (!timingSafeEqual(presented, client.clientSecret)) {
      return { ok: false, status: 401, error: 'invalid_client' };
    }
  }

  return { ok: true, clientId: client.clientId };
}

export function registerRevocation(app: Hono<AppEnv>, deps: Deps): void {
  app.post('/oauth/revoke', async (c) => {
    const { success } = await c.env.TOKEN_RATE_LIMITER.limit({ key: clientIp(c) ?? 'unknown' });
    if (!success) return c.json({ error: 'temporarily_unavailable' }, 429, NO_STORE);

    const form = await c.req.raw.formData().catch(() => null);
    if (!form) return c.json({ error: 'invalid_request' }, 400, NO_STORE);

    const now = deps.now();
    const auth = await authenticateCaller(c, now, form);
    if (!auth.ok) {
      return c.json(
        { error: auth.error },
        auth.status,
        auth.status === 401
          ? {
              ...NO_STORE,
              'WWW-Authenticate': `Basic realm="${new URL(c.env.ISSUER).host}", charset="UTF-8"`,
            }
          : NO_STORE,
      );
    }

    const token = form.get('token');
    if (typeof token !== 'string' || token.length === 0) {
      return c.json({ error: 'invalid_request' }, 400, NO_STORE);
    }

    const oauth = authorizationServer(c.env).getOAuthApi(c.env);
    const summary = await oauth.unwrapToken<GrantProps>(token).catch(() => null);
    if (summary) {
      const ownsToken =
        summary.grant.clientId === auth.clientId ||
        summary.grant.props.stsClientId === auth.clientId;
      if (ownsToken) {
        await oauth.revokeGrant(summary.grantId, summary.userId);
        await audit(c.env.DB, now, 'oauth.token_revoked', {
          actorUserId: summary.userId,
          ipPrefix: clientIp(c),
          detail: { client_id: auth.clientId, token_type: 'opaque' },
        });
      }
      return c.body(null, 200, NO_STORE);
    }

    if (token.split('.').length === 3) {
      let aud: string | null;
      try {
        const decoded = decodeJwt(token);
        aud = typeof decoded.aud === 'string' ? decoded.aud : null;
      } catch {
        aud = null;
      }
      if (aud) {
        const verified = await verifyStsJwt(c.env, now, aud, token);
        if (verified && verified.jti && verified.clientId === auth.clientId) {
          await revokeStsJwt(c.env.DB, now, verified.jti, verified.expiresAt);
          await audit(c.env.DB, now, 'oauth.token_revoked', {
            actorUserId: verified.userId,
            ipPrefix: clientIp(c),
            detail: { client_id: auth.clientId, token_type: 'jwt', jti: verified.jti },
          });
        }
      }
    }

    // RFC 7009 §2.2: unknown, expired, or non-owned tokens still return 200 OK.
    return c.body(null, 200, NO_STORE);
  });
}
