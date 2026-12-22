import { randomToken } from '../crypto';
import {
  conditionHolds,
  parseCondition,
  type Condition,
  type ConditionContext,
} from './conditions';
import { setting } from '../config';

/**
 * Full IAM Policy Store & Evaluator:
 * - Explicit `allow` and `deny` policy statements (`effect`, `actions`, `resources`, `condition`).
 * - Wildcard action & resource matching (`*`, `kyc:sessions.*`, `case:123/*`).
 * - Permission boundaries (`is_boundary = 1`) capping maximum allowed permissions.
 * - Unified attachments for `user`, `group`, and `service_account` principals.
 * - Time-bound / JIT elevation (`expires_at`).
 * - Evaluation rule: Explicit `deny` always wins; if boundaries are attached, at least one
 *   boundary must match; otherwise `allow` grants access.
 */

export const MAX_IAM_ATTACHMENTS = 50;

export type IamEffect = 'allow' | 'deny';
export type IamPrincipalType = 'user' | 'group' | 'service_account';

export interface IamPolicy {
  id: string;
  orgId: string | null;
  name: string;
  description: string | null;
  effect: IamEffect;
  actions: string[];
  resources: string[];
  condition: Condition | null;
  createdBy: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface IamAttachment {
  id: string;
  policyId: string;
  policyName: string;
  effect: IamEffect;
  actions: string[];
  resources: string[];
  orgId: string | null;
  principalType: IamPrincipalType;
  principalId: string;
  isBoundary: boolean;
  expiresAt: number | null;
  createdBy: string | null;
  createdAt: number;
}

interface IamPolicyRow {
  id: string;
  org_id: string | null;
  name: string;
  description: string | null;
  effect: string;
  actions: string;
  resources: string;
  condition: string | null;
  created_by: string | null;
  created_at: number;
  updated_at: number;
}

interface IamAttachmentJoinRow {
  id: string;
  policy_id: string;
  policy_name: string;
  effect: string;
  actions: string;
  resources: string;
  condition: string | null;
  org_id: string | null;
  principal_type: string;
  principal_id: string;
  is_boundary: number;
  expires_at: number | null;
  created_by: string | null;
  created_at: number;
}

function parseList(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed)
      ? parsed.filter((v): v is string => typeof v === 'string' && v.length > 0)
      : [];
  } catch {
    return [];
  }
}

function toPolicy(row: IamPolicyRow): IamPolicy {
  let cond: Condition | null = null;
  if (row.condition) {
    try {
      cond = parseCondition(JSON.parse(row.condition));
    } catch {
      cond = null;
    }
  }
  return {
    id: row.id,
    orgId: row.org_id,
    name: row.name,
    description: row.description,
    effect: row.effect === 'deny' ? 'deny' : 'allow',
    actions: parseList(row.actions),
    resources: parseList(row.resources),
    condition: cond,
    createdBy: row.created_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/** Safe O(n) glob matcher supporting `*` wildcards without regex backtracking. */
export function matchPattern(pattern: string, value: string): boolean {
  if (pattern === '*') return true;
  if (!pattern.includes('*')) return pattern === value;
  const parts = pattern.split('*');
  let pos = 0;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i] ?? '';
    if (part.length === 0) continue;
    if (i === 0) {
      if (!value.startsWith(part)) return false;
      pos = part.length;
    } else if (i === parts.length - 1) {
      if (!value.endsWith(part) || value.length - part.length < pos) return false;
      pos = value.length;
    } else {
      const idx = value.indexOf(part, pos);
      if (idx === -1) return false;
      pos = idx + part.length;
    }
  }
  return true;
}

function matchesAny(patterns: readonly string[], value: string): boolean {
  return patterns.some((p) => matchPattern(p, value));
}

export async function listIamPolicies(db: D1Database, orgId: string | null): Promise<IamPolicy[]> {
  const { results } =
    orgId === null
      ? await db
          .prepare('SELECT * FROM iam_policies WHERE org_id IS NULL ORDER BY created_at DESC')
          .all<IamPolicyRow>()
      : await db
          .prepare('SELECT * FROM iam_policies WHERE org_id = ? ORDER BY created_at DESC')
          .bind(orgId)
          .all<IamPolicyRow>();
  return results.map(toPolicy);
}

export async function getIamPolicy(db: D1Database, id: string): Promise<IamPolicy | null> {
  const row = await db
    .prepare('SELECT * FROM iam_policies WHERE id = ?')
    .bind(id)
    .first<IamPolicyRow>();
  return row ? toPolicy(row) : null;
}

export async function createIamPolicy(
  db: D1Database,
  now: number,
  input: {
    orgId: string | null;
    name: string;
    description?: string | null;
    effect: IamEffect;
    actions: string[];
    resources: string[];
    condition?: Condition | null;
    createdBy?: string | null;
  },
): Promise<
  | { ok: true; policy: IamPolicy }
  | { ok: false; reason: 'invalid_name' | 'invalid_actions' | 'invalid_resources' | 'too_many' }
> {
  const name = input.name.trim().slice(0, 80);
  if (!name) return { ok: false, reason: 'invalid_name' };
  const actions = [...new Set(input.actions.map((a) => a.trim()).filter(Boolean))];
  if (actions.length === 0 || actions.length > 50) return { ok: false, reason: 'invalid_actions' };
  const resources = [...new Set(input.resources.map((r) => r.trim()).filter(Boolean))];
  if (resources.length === 0 || resources.length > 50) {
    return { ok: false, reason: 'invalid_resources' };
  }

  const countRow =
    input.orgId === null
      ? await db
          .prepare('SELECT COUNT(*) AS n FROM iam_policies WHERE org_id IS NULL')
          .first<{ n: number }>()
      : await db
          .prepare('SELECT COUNT(*) AS n FROM iam_policies WHERE org_id = ?')
          .bind(input.orgId)
          .first<{ n: number }>();
  if ((countRow?.n ?? 0) >= setting('access.max_iam_policies'))
    return { ok: false, reason: 'too_many' };

  const id = `pol_${randomToken(12)}`;
  const description = input.description?.trim().slice(0, 200) || null;
  const condJson = input.condition ? JSON.stringify(input.condition) : null;

  await db
    .prepare(
      `INSERT INTO iam_policies (id, org_id, name, description, effect, actions, resources, condition, created_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      input.orgId,
      name,
      description,
      input.effect,
      JSON.stringify(actions),
      JSON.stringify(resources),
      condJson,
      input.createdBy ?? null,
      now,
      now,
    )
    .run();

  const policy = await getIamPolicy(db, id);
  if (!policy) return { ok: false, reason: 'invalid_name' };
  return { ok: true, policy };
}

export async function deleteIamPolicy(
  db: D1Database,
  orgId: string | null,
  policyId: string,
): Promise<boolean> {
  const res =
    orgId === null
      ? await db
          .prepare('DELETE FROM iam_policies WHERE id = ? AND org_id IS NULL')
          .bind(policyId)
          .run()
      : await db
          .prepare('DELETE FROM iam_policies WHERE id = ? AND org_id = ?')
          .bind(policyId, orgId)
          .run();
  return res.meta.changes > 0;
}

/** Whether a principal (`user`, `group`, or `service_account`) belongs to `orgId` and is active. */
export async function principalBelongsToOrg(
  db: D1Database,
  orgId: string,
  principalType: IamPrincipalType,
  principalId: string,
): Promise<boolean> {
  if (principalType === 'user') {
    const row = await db
      .prepare(
        `SELECT 1 AS ok FROM org_members m
         JOIN users u ON u.id = m.user_id AND u.status = 'active'
         WHERE m.org_id = ? AND m.user_id = ?`,
      )
      .bind(orgId, principalId)
      .first<{ ok: number }>();
    return row !== null;
  }
  if (principalType === 'group') {
    const row = await db
      .prepare(
        `SELECT 1 AS ok FROM org_groups WHERE org_id = ? AND id = ?
         UNION ALL
         SELECT 1 AS ok FROM scim_groups WHERE org_id = ? AND id = ?
         LIMIT 1`,
      )
      .bind(orgId, principalId, orgId, principalId)
      .first<{ ok: number }>();
    return row !== null;
  }
  const row = await db
    .prepare(
      "SELECT 1 AS ok FROM service_accounts WHERE org_id = ? AND id = ? AND status = 'active'",
    )
    .bind(orgId, principalId)
    .first<{ ok: number }>();
  return row !== null;
}

export async function attachIamPolicy(
  db: D1Database,
  now: number,
  input: {
    policyId: string;
    orgId: string | null;
    principalType: IamPrincipalType;
    principalId: string;
    isBoundary?: boolean;
    expiresAt?: number | null;
    createdBy?: string | null;
  },
): Promise<
  { ok: true; id: string } | { ok: false; reason: 'not_found' | 'invalid_expiry' | 'too_many' }
> {
  const policy = await getIamPolicy(db, input.policyId);
  if (!policy || policy.orgId !== input.orgId) return { ok: false, reason: 'not_found' };
  if (input.expiresAt !== undefined && input.expiresAt !== null && input.expiresAt <= now) {
    return { ok: false, reason: 'invalid_expiry' };
  }
  const isBoundary = input.isBoundary ? 1 : 0;
  if (isBoundary === 1 && policy.effect === 'deny') {
    return { ok: false, reason: 'not_found' };
  }

  const existing = await db
    .prepare(
      `SELECT 1 AS ok FROM iam_policy_attachments
       WHERE policy_id = ? AND principal_type = ? AND principal_id = ? AND is_boundary = ?`,
    )
    .bind(input.policyId, input.principalType, input.principalId, isBoundary)
    .first<{ ok: number }>();
  if (!existing) {
    const countRow =
      input.orgId === null
        ? await db
            .prepare(
              `SELECT COUNT(*) AS n FROM iam_policy_attachments
               WHERE org_id IS NULL AND principal_type = ? AND principal_id = ?`,
            )
            .bind(input.principalType, input.principalId)
            .first<{ n: number }>()
        : await db
            .prepare(
              `SELECT COUNT(*) AS n FROM iam_policy_attachments
               WHERE org_id = ? AND principal_type = ? AND principal_id = ?`,
            )
            .bind(input.orgId, input.principalType, input.principalId)
            .first<{ n: number }>();
    if ((countRow?.n ?? 0) >= MAX_IAM_ATTACHMENTS) {
      return { ok: false, reason: 'too_many' };
    }
  }

  const id = `att_${randomToken(12)}`;
  await db
    .prepare(
      `INSERT INTO iam_policy_attachments (id, policy_id, org_id, principal_type, principal_id, is_boundary, expires_at, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (policy_id, principal_type, principal_id, is_boundary) DO UPDATE SET
         expires_at = excluded.expires_at,
         created_by = excluded.created_by,
         created_at = excluded.created_at`,
    )
    .bind(
      id,
      input.policyId,
      input.orgId,
      input.principalType,
      input.principalId,
      isBoundary,
      input.expiresAt ?? null,
      input.createdBy ?? null,
      now,
    )
    .run();

  return { ok: true, id };
}

export async function detachIamPolicy(
  db: D1Database,
  orgId: string | null,
  attachmentId: string,
): Promise<boolean> {
  const res =
    orgId === null
      ? await db
          .prepare('DELETE FROM iam_policy_attachments WHERE id = ? AND org_id IS NULL')
          .bind(attachmentId)
          .run()
      : await db
          .prepare('DELETE FROM iam_policy_attachments WHERE id = ? AND org_id = ?')
          .bind(attachmentId, orgId)
          .run();
  return res.meta.changes > 0;
}

export async function listIamAttachments(
  db: D1Database,
  orgId: string | null,
  now?: number,
): Promise<IamAttachment[]> {
  const query =
    orgId === null
      ? `SELECT a.id, a.policy_id, p.name AS policy_name, p.effect, p.actions, p.resources, p.condition,
                a.org_id, a.principal_type, a.principal_id, a.is_boundary, a.expires_at, a.created_by, a.created_at
         FROM iam_policy_attachments a
         JOIN iam_policies p ON p.id = a.policy_id
         WHERE a.org_id IS NULL
         ORDER BY a.created_at DESC`
      : `SELECT a.id, a.policy_id, p.name AS policy_name, p.effect, p.actions, p.resources, p.condition,
                a.org_id, a.principal_type, a.principal_id, a.is_boundary, a.expires_at, a.created_by, a.created_at
         FROM iam_policy_attachments a
         JOIN iam_policies p ON p.id = a.policy_id
         WHERE a.org_id = ?
         ORDER BY a.created_at DESC`;
  const { results } =
    orgId === null
      ? await db.prepare(query).all<IamAttachmentJoinRow>()
      : await db.prepare(query).bind(orgId).all<IamAttachmentJoinRow>();

  return results
    .filter((r) => now === undefined || r.expires_at === null || r.expires_at > now)
    .map((r) => ({
      id: r.id,
      policyId: r.policy_id,
      policyName: r.policy_name,
      effect: r.effect === 'deny' ? 'deny' : 'allow',
      actions: parseList(r.actions),
      resources: parseList(r.resources),
      orgId: r.org_id,
      principalType: r.principal_type as IamPrincipalType,
      principalId: r.principal_id,
      isBoundary: r.is_boundary === 1,
      expiresAt: r.expires_at,
      createdBy: r.created_by,
      createdAt: r.created_at,
    }));
}

export interface IamEvaluation {
  /** `deny` = explicit deny matched; `allow` = explicit allow matched; `neutral` = no explicit allow/deny. */
  decision: 'allow' | 'deny' | 'neutral';
  /** True when at least one permission boundary is attached and none matched `(action, resource)`. */
  boundaryBlocked: boolean;
  matchedPolicies: { id: string; name: string; effect: IamEffect; isBoundary: boolean }[];
}

export async function evaluateIamDecision(
  db: D1Database,
  query: {
    subject: { type: 'user' | 'service_account'; id: string };
    orgId: string | null;
    action: string;
    resourceKey: string;
    context: ConditionContext;
  },
): Promise<IamEvaluation> {
  const { now } = query.context;
  const principalPairs: Array<[IamPrincipalType, string]> = [
    [query.subject.type, query.subject.id],
  ];

  if (query.subject.type === 'user' && query.orgId !== null) {
    const { results: groups } = await db
      .prepare(
        `SELECT ogm.group_id FROM org_group_members ogm
         JOIN org_groups og ON og.id = ogm.group_id
         WHERE og.org_id = ?1 AND ogm.user_id = ?2
         UNION
         SELECT gm.group_id FROM scim_group_members gm
         JOIN scim_users su ON su.id = gm.scim_user_id
         WHERE su.org_id = ?1 AND su.user_id = ?2 AND su.active = 1`,
      )
      .bind(query.orgId, query.subject.id)
      .all<{ group_id: string }>();
    for (const g of groups) principalPairs.push(['group', g.group_id]);
  }

  const allAttachments = await listIamAttachments(db, query.orgId, now);
  const relevant = allAttachments.filter((a) =>
    principalPairs.some(([t, id]) => a.principalType === t && a.principalId === id),
  );
  if (relevant.length === 0) {
    return { decision: 'neutral', boundaryBlocked: false, matchedPolicies: [] };
  }

  const policyCache = new Map<string, IamPolicy | null>();
  let hasBoundary = false;
  let boundaryMatched = false;
  let explicitDeny = false;
  let explicitAllow = false;
  const matchedPolicies: IamEvaluation['matchedPolicies'] = [];

  for (const att of relevant) {
    let policy = policyCache.get(att.policyId);
    if (policy === undefined) {
      policy = await getIamPolicy(db, att.policyId);
      policyCache.set(att.policyId, policy);
    }
    if (!policy) continue;

    if (att.isBoundary) hasBoundary = true;

    if (policy.condition && !conditionHolds(policy.condition, query.context)) continue;

    const actionOk = matchesAny(policy.actions, query.action);
    const resourceOk = matchesAny(policy.resources, query.resourceKey);
    if (!actionOk || !resourceOk) continue;

    matchedPolicies.push({
      id: policy.id,
      name: policy.name,
      effect: policy.effect,
      isBoundary: att.isBoundary,
    });

    if (att.isBoundary) {
      boundaryMatched = true;
    } else if (policy.effect === 'deny') {
      explicitDeny = true;
    } else {
      explicitAllow = true;
    }
  }

  const boundaryBlocked = hasBoundary && !boundaryMatched;
  const decision: IamEvaluation['decision'] = explicitDeny
    ? 'deny'
    : explicitAllow
      ? 'allow'
      : 'neutral';

  return { decision, boundaryBlocked, matchedPolicies };
}
