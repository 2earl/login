import { randomToken } from './crypto';
import { ACCESS_TOKEN_TTL_SECONDS } from './oauth';
import { orgServiceAccountResources, serviceAccountScopesFor } from './service-accounts';
import { resolveServiceForResource } from './service-registry';
import { setting } from './config';

/**
 * Per-service-account STS delegation policies (migrations/0038_sts_policies.sql).
 *
 * Each policy authorizes an organization's service account (`actor_account_id`) to perform
 * RFC 8693 On-Behalf-Of (OBO) token exchange for a specific `target_resource`, capping:
 * - the scopes it may request on that target (`allowed_scopes`),
 * - the exchanged token's maximum lifetime (`max_ttl_seconds`, 60..900s), and
 * - whether the subject user's token must carry a recent second factor (`require_aal2`).
 */

export const MIN_STS_TTL_SECONDS = 60;

export interface StsPolicy {
  id: string;
  orgId: string;
  actorAccountId: string;
  targetResource: string;
  allowedScopes: string[];
  maxTtlSeconds: number;
  requireAal2: boolean;
  createdAt: number;
}

interface Row {
  id: string;
  org_id: string;
  actor_account_id: string;
  target_resource: string;
  allowed_scopes: string;
  max_ttl_seconds: number;
  require_aal2: number;
  created_at: number;
}

const toPolicy = (row: Row): StsPolicy => ({
  id: row.id,
  orgId: row.org_id,
  actorAccountId: row.actor_account_id,
  targetResource: row.target_resource,
  allowedScopes: row.allowed_scopes.split(' ').filter(Boolean),
  maxTtlSeconds: row.max_ttl_seconds,
  requireAal2: row.require_aal2 === 1,
  createdAt: row.created_at,
});

export async function listStsPolicies(
  db: D1Database,
  actorAccountId: string,
): Promise<StsPolicy[]> {
  const { results } = await db
    .prepare(
      `SELECT id, org_id, actor_account_id, target_resource, allowed_scopes,
              max_ttl_seconds, require_aal2, created_at
       FROM sts_policies
       WHERE actor_account_id = ?
       ORDER BY created_at, target_resource`,
    )
    .bind(actorAccountId)
    .all<Row>();
  return results.map(toPolicy);
}

export async function findStsPolicy(
  db: D1Database,
  actorAccountId: string,
  targetResource: string,
): Promise<StsPolicy | null> {
  const row = await db
    .prepare(
      `SELECT id, org_id, actor_account_id, target_resource, allowed_scopes,
              max_ttl_seconds, require_aal2, created_at
       FROM sts_policies
       WHERE actor_account_id = ? AND target_resource = ?`,
    )
    .bind(actorAccountId, targetResource)
    .first<Row>();
  return row ? toPolicy(row) : null;
}

export type PolicyRefusal =
  'invalid_resource' | 'invalid_scopes' | 'invalid_ttl' | 'too_many_policies';

export async function upsertStsPolicy(
  env: Env,
  now: number,
  input: {
    orgId: string;
    actorAccountId: string;
    targetResource: string;
    allowedScopes: string[];
    maxTtlSeconds?: number;
    requireAal2?: boolean;
    createdBy: string | null;
  },
): Promise<{ ok: true; policy: StsPolicy } | { ok: false; reason: PolicyRefusal }> {
  const service = await resolveServiceForResource(env, input.targetResource);
  const validScopes = serviceAccountScopesFor(service);
  if (!service || validScopes.length === 0) {
    return { ok: false, reason: 'invalid_resource' };
  }
  const granted = await orgServiceAccountResources(env, env.DB, input.orgId);
  if (!granted.some((g) => g.resource === input.targetResource)) {
    return { ok: false, reason: 'invalid_resource' };
  }
  const scopes = [...new Set(input.allowedScopes.filter((s) => validScopes.includes(s)))];
  if (scopes.length === 0 || scopes.length !== input.allowedScopes.length) {
    return { ok: false, reason: 'invalid_scopes' };
  }
  const maxTtl = input.maxTtlSeconds ?? ACCESS_TOKEN_TTL_SECONDS;
  if (
    !Number.isInteger(maxTtl) ||
    maxTtl < MIN_STS_TTL_SECONDS ||
    maxTtl > ACCESS_TOKEN_TTL_SECONDS
  ) {
    return { ok: false, reason: 'invalid_ttl' };
  }

  const existing = await findStsPolicy(env.DB, input.actorAccountId, input.targetResource);
  if (!existing) {
    const countRow = await env.DB.prepare(
      'SELECT COUNT(*) AS n FROM sts_policies WHERE actor_account_id = ?',
    )
      .bind(input.actorAccountId)
      .first<{ n: number }>();
    if ((countRow?.n ?? 0) >= setting('machines.max_sts_policies')) {
      return { ok: false, reason: 'too_many_policies' };
    }
  }

  const id = existing?.id ?? `stsp_${randomToken(12)}`;
  const requireAal2 = input.requireAal2 ? 1 : 0;
  await env.DB.prepare(
    `INSERT INTO sts_policies
       (id, org_id, actor_account_id, target_resource, allowed_scopes, max_ttl_seconds,
        require_aal2, created_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT (actor_account_id, target_resource) DO UPDATE SET
       allowed_scopes = excluded.allowed_scopes,
       max_ttl_seconds = excluded.max_ttl_seconds,
       require_aal2 = excluded.require_aal2`,
  )
    .bind(
      id,
      input.orgId,
      input.actorAccountId,
      input.targetResource,
      scopes.join(' '),
      maxTtl,
      requireAal2,
      input.createdBy,
      existing?.createdAt ?? now,
    )
    .run();

  const saved = await findStsPolicy(env.DB, input.actorAccountId, input.targetResource);
  if (!saved) throw new Error('STS policy not stored');
  return { ok: true, policy: saved };
}

export async function deleteStsPolicy(
  db: D1Database,
  orgId: string,
  actorAccountId: string,
  policyId: string,
): Promise<boolean> {
  const res = await db
    .prepare('DELETE FROM sts_policies WHERE id = ? AND org_id = ? AND actor_account_id = ?')
    .bind(policyId, orgId, actorAccountId)
    .run();
  return res.meta.changes > 0;
}
