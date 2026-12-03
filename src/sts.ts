import { decodeJwt } from 'jose';
import { audit } from './audit';
import { pkceChallenge, randomToken } from './crypto';
import { dpopOf } from './dpop';
import { workerCtx, type AppContext } from './http';
import {
  ACCESS_TOKEN_TTL_SECONDS,
  authorizationServer,
  type ActorClaim,
  type GrantProps,
} from './oauth';
import {
  authenticateServiceAccount,
  fromAllowedNetwork,
  resourceOnFor,
  serviceAccountCallback,
  toServiceAccount,
  tokenError,
  tokenExchangeResponse as federatedTokenExchangeResponse,
  type ServiceAccount,
  type ServiceAccountRow,
} from './service-accounts';
import { resolveAllResources, resolveServiceForResource } from './service-registry';
import { scopesFor } from './services';
import { JWT_ACCESS_TOKEN_TYPE, issueStsJwt, verifyStsJwt } from './sts-jwt';
import { findStsPolicy } from './sts-policies';
import { boundKey } from './token-check';

/**
 * Security Token Service (STS), RFC 8693:
 *
 * 1. Workload identity federation (`subject_token_type=…:jwt|id_token`): delegated to
 *    `service-accounts.ts` (GitHub Actions, GitLab CI, Google Cloud, Kubernetes).
 * 2. Token attenuation / downscoping (`subject_token_type=…:access_token`, no actor):
 *    narrows scopes (or moves to a narrower endpoint of the same service) on an active 2earl
 *    access token without privilege escalation or refresh tokens. DPoP-bound tokens require a
 *    matching DPoP proof.
 * 3. On-Behalf-Of (OBO) delegation (`subject_token_type=…:access_token` + `actor_token` or
 *    authenticated service account client): exchanges a user's or service's access token for a
 *    target-resource access token carrying the RFC 8693 `act` delegation chain, strictly bounded
 *    by the caller's organization and allowed scopes, and capped to the subject token's remaining
 *    lifetime.
 */

export const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const JWT_TOKEN_TYPES = new Set([
  'urn:ietf:params:oauth:token-type:jwt',
  'urn:ietf:params:oauth:token-type:id_token',
]);
const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };
const MAX_DELEGATION_DEPTH = 5;

interface ResolvedToken {
  props: GrantProps;
  audience: string;
  expiresAt: number;
  scope: string[];
  userId: string;
  clientId: string;
}

/**
 * Validates a 2earl access token across registered resources (trying `preferredResource` first).
 * Enforces `stsExpiresAt` so expired exchanged tokens can never be re-exchanged.
 */
async function resolveAccessToken(
  env: Env,
  now: number,
  token: string,
  preferredResource?: string | null,
): Promise<ResolvedToken | null> {
  const candidates = await resolveAllResources(env);
  const ordered =
    preferredResource && candidates.includes(preferredResource)
      ? [preferredResource, ...candidates.filter((r) => r !== preferredResource)]
      : candidates;
  const server = authorizationServer(env);
  for (const resource of ordered) {
    const validated =
      (await server.validateToken<GrantProps>(resource, token, env)) ??
      (await verifyStsJwt(env, now, resource, token));
    if (!validated) continue;
    const props = validated.props;
    if (props.stsExpiresAt !== undefined && now >= props.stsExpiresAt) return null;
    const expiresAt = Math.min(validated.expiresAt, props.stsExpiresAt ?? validated.expiresAt);
    if (now >= expiresAt) return null;
    return {
      props,
      audience: validated.audience,
      expiresAt,
      scope: validated.scope,
      userId: validated.userId,
      clientId: validated.clientId,
    };
  }
  return null;
}

function actDepth(act: ActorClaim | undefined): number {
  let depth = 0;
  let cur = act;
  while (cur) {
    depth++;
    cur = cur.act;
    if (depth > MAX_DELEGATION_DEPTH + 1) break;
  }
  return depth;
}

function hasClientCredentials(c: AppContext, form: FormData): boolean {
  const auth = c.req.header('Authorization');
  if (auth && /^Basic\s+/i.test(auth.trim())) return true;
  if (typeof form.get('client_assertion') === 'string') return true;
  if (typeof form.get('client_secret') === 'string') return true;
  return false;
}

async function resolveActor(
  c: AppContext,
  now: number,
  form: FormData,
  exchangeEnv: Env,
): Promise<{ ok: true; actor: ServiceAccount | null } | { ok: false; response: Response }> {
  const field = (name: string) => {
    const v = form.get(name);
    return typeof v === 'string' ? v : null;
  };
  const actorToken = field('actor_token');
  const actorTokenType = field('actor_token_type');

  if (actorToken !== null) {
    if (actorTokenType !== ACCESS_TOKEN_TYPE) {
      return {
        ok: false,
        response: tokenError(
          c,
          'invalid_request',
          'actor_token_type must be urn:ietf:params:oauth:token-type:access_token',
        ),
      };
    }
    const resolved = await resolveAccessToken(c.env, now, actorToken);
    if (!resolved || resolved.props.kind !== 'service_account') {
      return {
        ok: false,
        response: tokenError(c, 'invalid_grant', 'The actor token was not accepted'),
      };
    }
    const actorJkt = boundKey(resolved.props);
    if (actorJkt && dpopOf(exchangeEnv)?.jkt !== actorJkt) {
      return {
        ok: false,
        response: tokenError(c, 'invalid_grant', 'The actor token needs a matching DPoP proof'),
      };
    }
    const row = await c.env.DB.prepare('SELECT * FROM service_accounts WHERE id = ?')
      .bind(resolved.userId)
      .first<ServiceAccountRow>();
    if (!row) {
      return {
        ok: false,
        response: tokenError(c, 'invalid_grant', 'The actor service account is not active'),
      };
    }
    const actor = toServiceAccount(row);
    if (actor.status !== 'active') {
      return {
        ok: false,
        response: tokenError(c, 'invalid_grant', 'The actor service account is not active'),
      };
    }
    if (!fromAllowedNetwork(c, actor)) {
      return {
        ok: false,
        response: tokenError(c, 'unauthorized_client', 'Not allowed from this network'),
      };
    }
    return { ok: true, actor };
  }

  if (actorTokenType !== null) {
    return {
      ok: false,
      response: tokenError(c, 'invalid_request', 'actor_token is required with actor_token_type'),
    };
  }

  if (hasClientCredentials(c, form)) {
    const auth = await authenticateServiceAccount(c, now, form);
    if (!auth) {
      return {
        ok: false,
        response: tokenError(c, 'invalid_client', 'Client authentication failed', 401),
      };
    }
    const actor = toServiceAccount(auth.row);
    if (actor.status !== 'active') {
      return {
        ok: false,
        response: tokenError(c, 'invalid_client', 'Client authentication failed', 401),
      };
    }
    if (!fromAllowedNetwork(c, actor)) {
      return {
        ok: false,
        response: tokenError(c, 'unauthorized_client', 'Not allowed from this network'),
      };
    }
    return { ok: true, actor };
  }

  return { ok: true, actor: null };
}

const STS_CLIENT_KEY = 'sts_internal_client_id';

async function ensureStsClientId(env: Env, now: number): Promise<string> {
  const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
    .bind(STS_CLIENT_KEY)
    .first<{ value: string }>();
  if (row?.value) return row.value;
  const created = await authorizationServer(env)
    .getOAuthApi(env)
    .createClient({
      clientName: '2earl STS',
      redirectUris: [serviceAccountCallback(env)],
      tokenEndpointAuthMethod: 'none',
    });
  await env.DB.prepare(
    'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO NOTHING',
  )
    .bind(STS_CLIENT_KEY, created.clientId, now)
    .run();
  const stored = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
    .bind(STS_CLIENT_KEY)
    .first<{ value: string }>();
  return stored?.value ?? created.clientId;
}

export async function stsTokenExchangeResponse(
  c: AppContext,
  now: number,
  form: FormData,
  exchangeEnv: Env = c.env,
): Promise<Response> {
  const field = (name: string) => {
    const v = form.get(name);
    return typeof v === 'string' ? v : null;
  };

  const subjectType = field('subject_token_type');
  const subjectToken = field('subject_token');
  let isOwnStsJwt = false;
  if (subjectType === JWT_ACCESS_TOKEN_TYPE && subjectToken) {
    try {
      isOwnStsJwt = decodeJwt(subjectToken).iss === c.env.ISSUER;
    } catch {
      /* malformed JWT will be rejected by federated or STS validation */
    }
  }
  if (subjectType && JWT_TOKEN_TYPES.has(subjectType) && !isOwnStsJwt) {
    return federatedTokenExchangeResponse(c, now, form, exchangeEnv);
  }
  if (subjectType !== ACCESS_TOKEN_TYPE && !isOwnStsJwt) {
    return tokenError(
      c,
      'invalid_request',
      'subject_token_type must be an access_token or JWT type',
    );
  }

  const requestedType = field('requested_token_type') ?? ACCESS_TOKEN_TYPE;
  if (requestedType !== ACCESS_TOKEN_TYPE && requestedType !== JWT_ACCESS_TOKEN_TYPE) {
    return tokenError(c, 'invalid_request', 'requested_token_type must be access_token or jwt');
  }

  if (!subjectToken) {
    return tokenError(c, 'invalid_request', 'subject_token is required');
  }

  const requestedResource = field('resource');
  const subject = await resolveAccessToken(c.env, now, subjectToken, requestedResource);
  if (!subject) {
    return tokenError(c, 'invalid_grant', 'The subject token was not accepted');
  }

  const actorResult = await resolveActor(c, now, form, exchangeEnv);
  if (!actorResult.ok) return actorResult.response;
  const actor = actorResult.actor;

  const scopeField = field('scope');
  const requestedScopes = scopeField !== null ? scopeField.split(' ').filter(Boolean) : null;

  let targetResource: string;
  let targetClientId: string;
  let redirectUri: string;
  let grantedScopes: string[];
  let nextAct: ActorClaim | undefined = subject.props.act;
  let org: string | undefined = subject.props.org;
  let stsClientId: string | undefined;
  let maxTtlSeconds = ACCESS_TOKEN_TTL_SECONDS;
  let policyId: string | undefined;

  if (!actor) {
    // Mode A: Self-attenuation / downscoping.
    const subjectJkt = boundKey(subject.props);
    if (subjectJkt && dpopOf(exchangeEnv)?.jkt !== subjectJkt) {
      return tokenError(c, 'invalid_grant', 'The subject token needs a matching DPoP proof');
    }
    targetResource = requestedResource ?? subject.audience;
    const subjectService = await resolveServiceForResource(c.env, subject.audience);
    const targetService = await resolveServiceForResource(c.env, targetResource);
    if (!targetService || !subjectService || targetService.id !== subjectService.id) {
      return tokenError(
        c,
        'invalid_target',
        'Cross-service exchange requires an actor_token or service account credentials',
      );
    }
    const allowedOnTarget = scopesFor(targetService, subject.scope);
    grantedScopes = requestedScopes ?? allowedOnTarget;
    if (
      grantedScopes.length === 0 ||
      !grantedScopes.every((s) => subject.scope.includes(s)) ||
      scopesFor(targetService, grantedScopes).length !== grantedScopes.length
    ) {
      return tokenError(c, 'invalid_scope', 'Requested scopes exceed the subject token');
    }
    // A service account's token is not renewed this way once the service is off for its
    // organization (DESIGN §4.40).
    if (
      subject.props.kind === 'service_account' &&
      subject.props.org &&
      !(await resourceOnFor(c.env, subject.props.org, targetResource))
    ) {
      return tokenError(c, 'invalid_target', 'That service is not turned on for the organization');
    }
    targetClientId = await ensureStsClientId(c.env, now);
    redirectUri = serviceAccountCallback(c.env);
    stsClientId = subject.props.stsClientId ?? subject.clientId;
  } else {
    // Mode B: On-Behalf-Of (OBO) delegation, governed by sts_policies when present.
    if (actDepth(subject.props.act) >= MAX_DELEGATION_DEPTH) {
      return tokenError(c, 'invalid_request', 'Delegation depth limit exceeded');
    }
    if (subject.props.org) {
      if (subject.props.org !== actor.orgId) {
        return tokenError(
          c,
          'invalid_grant',
          'The actor service account belongs to a different organization',
        );
      }
    } else if (subject.props.kind === 'service_account') {
      return tokenError(c, 'invalid_grant', 'The subject token has no organization');
    } else {
      const member = await c.env.DB.prepare(
        `SELECT 1 AS ok FROM org_members m
         JOIN organizations o ON o.id = m.org_id AND o.status = 'active'
         WHERE m.org_id = ? AND m.user_id = ?`,
      )
        .bind(actor.orgId, subject.userId)
        .first<{ ok: number }>();
      if (!member) {
        return tokenError(
          c,
          'invalid_grant',
          'The subject is not an active member of the actor organization',
        );
      }
      org = actor.orgId;
    }

    targetResource = requestedResource ?? actor.resource;
    const policy = await findStsPolicy(c.env.DB, actor.id, targetResource);
    if (targetResource !== actor.resource && !policy) {
      return tokenError(
        c,
        'invalid_target',
        'This service account is not authorized to delegate to that resource',
      );
    }
    const targetService = await resolveServiceForResource(c.env, targetResource);
    if (!targetService) {
      return tokenError(c, 'invalid_target', 'Unknown target resource');
    }
    // A policy outlives the day it was made: nothing for a service that is off or suspended
    // for the actor's organization (DESIGN §4.38, §4.40).
    if (!(await resourceOnFor(c.env, actor.orgId, targetResource))) {
      return tokenError(c, 'invalid_target', 'That service is not turned on for the organization');
    }
    if (policy) {
      if (policy.requireAal2 && subject.props.aal2At === null) {
        return tokenError(
          c,
          'invalid_grant',
          'This token exchange requires a second factor (aal2)',
        );
      }
      maxTtlSeconds = Math.min(policy.maxTtlSeconds, ACCESS_TOKEN_TTL_SECONDS);
      policyId = policy.id;
    }

    const allowedByActor = policy ? policy.allowedScopes : actor.scopes;
    const sameAudience = targetResource === subject.audience;
    const defaultScopes = sameAudience
      ? allowedByActor.filter((s) => subject.scope.includes(s))
      : allowedByActor;
    grantedScopes = requestedScopes ?? defaultScopes;
    if (
      grantedScopes.length === 0 ||
      !grantedScopes.every((s) => allowedByActor.includes(s)) ||
      (sameAudience && !grantedScopes.every((s) => subject.scope.includes(s))) ||
      scopesFor(targetService, grantedScopes).length !== grantedScopes.length
    ) {
      return tokenError(c, 'invalid_scope', 'Requested scopes are not permitted for delegation');
    }

    nextAct = {
      sub: actor.id,
      client_id: actor.clientId,
      ...(subject.props.act ? { act: subject.props.act } : {}),
    };
    targetClientId = actor.clientId;
    redirectUri = serviceAccountCallback(c.env);
  }

  const stsExpiresAt = Math.min(now + maxTtlSeconds, subject.expiresAt);
  const remaining = stsExpiresAt - now;
  if (remaining < 1) {
    return tokenError(c, 'invalid_grant', 'The subject token has expired');
  }

  const props: GrantProps = {
    uid: subject.props.uid,
    authTime: subject.props.authTime,
    aal2At: subject.props.aal2At,
    ...(subject.props.signedInAt !== undefined ? { signedInAt: subject.props.signedInAt } : {}),
    ...(subject.props.method !== undefined ? { method: subject.props.method } : {}),
    ...(subject.props.kind ? { kind: subject.props.kind } : {}),
    ...(org ? { org } : {}),
    ...(nextAct ? { act: nextAct } : {}),
    ...(stsClientId ? { stsClientId } : {}),
    stsExpiresAt,
    ...(subject.props.oidc ? { oidc: subject.props.oidc } : {}),
  };

  if (requestedType === JWT_ACCESS_TOKEN_TYPE) {
    const targetService = await resolveServiceForResource(c.env, targetResource);
    const dpop = dpopOf(exchangeEnv);
    const bindKey = dpop && targetService?.dpop ? dpop.jkt : null;
    const jwt = await issueStsJwt(c.env, now, {
      userId: subject.userId,
      clientId: stsClientId ?? targetClientId,
      audience: targetResource,
      expiresAt: stsExpiresAt,
      scopes: grantedScopes,
      props,
      dpopJkt: bindKey,
    });
    await audit(c.env.DB, now, 'sts.token_exchanged', {
      ...(subject.props.kind !== 'service_account' ? { actorUserId: subject.userId } : {}),
      clientId: targetClientId,
      detail: {
        mode: actor ? 'delegate' : 'attenuate',
        token_type: 'jwt',
        ...(actor ? { actor_id: actor.id } : {}),
        ...(policyId ? { policy: policyId } : {}),
        ...(org ? { org } : {}),
        resource: targetResource,
        scope: grantedScopes.join(' '),
      },
    });
    return c.json(
      {
        access_token: jwt,
        issued_token_type: JWT_ACCESS_TOKEN_TYPE,
        token_type: bindKey ? 'DPoP' : 'Bearer',
        expires_in: remaining,
        scope: grantedScopes.join(' '),
      },
      200,
      NO_STORE,
    );
  }

  const oauth = authorizationServer(c.env).getOAuthApi(c.env);
  const verifier = randomToken(48);
  const { redirectTo } = await oauth.completeAuthorization({
    request: {
      responseType: 'code',
      clientId: targetClientId,
      redirectUri,
      scope: grantedScopes,
      state: randomToken(16),
      codeChallenge: await pkceChallenge(verifier),
      codeChallengeMethod: 'S256',
      resource: targetResource,
    },
    userId: subject.userId,
    metadata: { sts: true },
    scope: grantedScopes,
    props,
  });
  const code = new URL(redirectTo).searchParams.get('code');
  if (!code) throw new Error('no authorization code for STS exchange');

  const exchanged = await authorizationServer(c.env).fetch(
    new Request(`${c.env.ISSUER}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: targetClientId,
        code_verifier: verifier,
        resource: targetResource,
      }),
    }),
    exchangeEnv,
    workerCtx(c),
  );
  if (!exchanged.ok) return exchanged;
  const body = await exchanged.json<Record<string, unknown>>();

  // Clean up expired ephemeral STS grants so they don't accumulate on the user.
  const older = await oauth.listUserGrants(subject.userId, { limit: 100 });
  for (const grant of older.items) {
    if (
      (grant.metadata as { sts?: boolean } | undefined)?.sts &&
      grant.createdAt < now - ACCESS_TOKEN_TTL_SECONDS - 60
    ) {
      await oauth.revokeGrant(grant.id, subject.userId);
    }
  }

  await audit(c.env.DB, now, 'sts.token_exchanged', {
    ...(subject.props.kind !== 'service_account' ? { actorUserId: subject.userId } : {}),
    clientId: targetClientId,
    detail: {
      mode: actor ? 'delegate' : 'attenuate',
      token_type: 'access_token',
      ...(actor ? { actor_id: actor.id } : {}),
      ...(policyId ? { policy: policyId } : {}),
      ...(org ? { org } : {}),
      resource: targetResource,
      scope: grantedScopes.join(' '),
    },
  });

  return c.json(
    {
      access_token: body.access_token,
      issued_token_type: ACCESS_TOKEN_TYPE,
      token_type: body.token_type,
      expires_in: Math.min(
        typeof body.expires_in === 'number' ? body.expires_in : remaining,
        remaining,
      ),
      scope: body.scope,
    },
    200,
    NO_STORE,
  );
}
