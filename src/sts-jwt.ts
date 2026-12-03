import { SignJWT, decodeProtectedHeader, importJWK, jwtVerify, type JWTPayload } from 'jose';
import { randomToken } from './crypto';
import { ACR_AAL2, type ActorClaim, type GrantProps } from './oauth';
import { acrFor, amrFor, publicKeys, signInOf, signingKey } from './oidc';

/**
 * RFC 9068 JWT access tokens for STS (`requested_token_type=urn:ietf:params:oauth:token-type:jwt`).
 * Signed with login's ES256 key (`OIDC_SIGNING_KEY`, published at /.well-known/jwks.json), so
 * downstream services and partners can verify them offline via JWKS or online via /oauth/introspect
 * and Service Bindings.
 */

export const JWT_ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:jwt';

export interface VerifiedStsJwt {
  props: GrantProps;
  audience: string;
  expiresAt: number;
  scope: string[];
  userId: string;
  clientId: string;
  jti?: string;
}

export async function revokeStsJwt(
  db: D1Database,
  now: number,
  jti: string,
  expiresAt: number,
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO revoked_tokens (jti, expires_at, revoked_at) VALUES (?, ?, ?) ON CONFLICT (jti) DO NOTHING',
    )
    .bind(jti, expiresAt, now)
    .run();
}

export async function issueStsJwt(
  env: Env,
  now: number,
  params: {
    userId: string;
    clientId: string;
    audience: string;
    expiresAt: number;
    scopes: string[];
    props: GrantProps;
    dpopJkt?: string | null;
  },
): Promise<string> {
  const { kid, privateKey } = await signingKey(env);
  const { props } = params;
  const payload: JWTPayload & Record<string, unknown> = {
    iss: env.ISSUER,
    sub: params.userId,
    aud: params.audience,
    exp: params.expiresAt,
    iat: now,
    jti: randomToken(16),
    client_id: params.clientId,
    scope: params.scopes.join(' '),
    sub_type: props.kind === 'service_account' ? 'service_account' : 'user',
    auth_time: signInOf(props).signedInAt,
    acr: acrFor(props),
    amr: amrFor(props),
    ...(props.org ? { org: props.org } : {}),
    ...(props.act ? { act: props.act } : {}),
    ...(params.dpopJkt ? { cnf: { jkt: params.dpopJkt } } : {}),
  };
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid })
    .sign(privateKey);
}

export async function verifyStsJwt(
  env: Env,
  now: number,
  resource: string,
  token: string,
): Promise<VerifiedStsJwt | null> {
  if (token.split('.').length !== 3) return null;
  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(token);
  } catch {
    return null;
  }
  if (header.typ !== 'at+jwt' || header.alg !== 'ES256') return null;

  const keys = await publicKeys(env);
  let payload: (JWTPayload & Record<string, unknown>) | null = null;
  for (const jwk of keys) {
    if (header.kid && jwk.kid && header.kid !== jwk.kid) continue;
    try {
      const key = await importJWK({ ...jwk, alg: 'ES256' }, 'ES256');
      const verified = await jwtVerify(token, key, {
        issuer: env.ISSUER,
        audience: resource,
        algorithms: ['ES256'],
        currentDate: new Date(now * 1000),
        clockTolerance: 5,
      });
      payload = verified.payload;
      break;
    } catch {
      /* try next announced key */
    }
  }
  if (!payload || typeof payload.sub !== 'string' || typeof payload.exp !== 'number') {
    return null;
  }
  const jti = typeof payload.jti === 'string' ? payload.jti : undefined;
  if (jti) {
    const revoked = await env.DB.prepare('SELECT 1 FROM revoked_tokens WHERE jti = ?')
      .bind(jti)
      .first();
    if (revoked) return null;
  }

  const scope = typeof payload.scope === 'string' ? payload.scope.split(' ').filter(Boolean) : [];
  const clientId = typeof payload.client_id === 'string' ? payload.client_id : '';
  const authTime = typeof payload.auth_time === 'number' ? payload.auth_time : now;
  const cnf = payload.cnf as { jkt?: unknown } | undefined;
  const jkt = typeof cnf?.jkt === 'string' ? cnf.jkt : null;
  const props: GrantProps = {
    uid: payload.sub,
    authTime,
    aal2At: payload.acr === ACR_AAL2 ? authTime : null,
    signedInAt: authTime,
    ...(payload.sub_type === 'service_account' ? { kind: 'service_account' as const } : {}),
    ...(typeof payload.org === 'string' ? { org: payload.org } : {}),
    ...(payload.act && typeof payload.act === 'object' ? { act: payload.act as ActorClaim } : {}),
    ...(jkt ? { cnf: { jkt } } : {}),
    stsExpiresAt: payload.exp,
  };

  return {
    props,
    audience: resource,
    expiresAt: payload.exp,
    scope,
    userId: payload.sub,
    clientId,
    ...(jti ? { jti } : {}),
  };
}
