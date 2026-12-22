import { staffRoleOf } from '../staff';
import { resolveAuthzOf, resolveService, resolveSystemRole } from '../service-registry';
import { conditionHolds, parseCondition } from './conditions';
import { evaluateIamDecision, type IamEffect } from './iam';
import { NEVER_ASSIGNABLE } from './login-manifest';
import {
  CUSTOM_ROLE_PATTERN,
  scopedPermissions,
  serviceOf,
  type BaseOrgRole,
  type BaseStaffRole,
} from './types';

/**
 * How a decision is made (DESIGN §4.32). Read live from D1 on every call; nothing is cached, and
 * tokens never carry the result.
 *
 * In one service, a principal's permissions are:
 * - **in an organization**: the role its base role (`org_members.role`) implies, plus its
 *   assignments in that organization, held directly or through a directory group it is an active
 *   member of;
 * - **across 2earl** (no organization): the role its staff role implies, plus its platform
 *   assignments, plus what it holds in the app's team (an internal organization, §4.35): the
 *   role its base role there implies and the platform roles given to it there.
 *
 * In an app whose organizations are its customers (`customers`), an organization holds nothing
 * until 2earl has enrolled it, and nothing while that is suspended.
 *
 * The two never mix: staff hold nothing inside an organization because they are staff, and an
 * organization role gives nothing across 2earl. Inactive accounts and organizations hold nothing;
 * assignments that expired or carry a condition (phase 13e) give nothing.
 */

export interface Subject {
  type: 'user' | 'service_account';
  id: string;
}

export interface Resource {
  type: string;
  id: string;
}

export interface Context {
  /**
   * The scopes of the access token the request came with. When given, the answer is limited to
   * what they allow (`scopeGrants`): an app never does more than the person let it.
   */
  scopes?: readonly string[];
  /** When the person last verified a second factor (the token's `aal2At`), for conditions. */
  aal2At?: number | null;
  /** The request's address, for conditions on networks. */
  ip?: string | null;
  /** Unix seconds; tests only. */
  now?: number;
}

export interface Effective {
  /** Permissions held for every resource. */
  permissions: Set<string>;
  /** Permission → the resources (`<type>:<id>`) it is held for, beyond the ones above. */
  scoped: Map<string, Set<string>>;
  /** System role IDs and custom role IDs the permissions came from. */
  roles: string[];
  /** The base role the defaults came from, or null. */
  baseRole: BaseOrgRole | BaseStaffRole | null;
}

export class AuthzError extends Error {
  override name = 'AuthzError';
}

const empty = (): Effective => ({
  permissions: new Set(),
  scoped: new Map(),
  roles: [],
  baseRole: null,
});

const MAX_RESOURCE_LENGTH = 200;
const RESOURCE_TYPE = /^[a-z][a-z0-9_-]{0,39}$/;

/** `<type>:<id>`, or null if the resource can't be named. */
export function resourceKey(resource: Resource | undefined): string | null {
  if (!resource) return null;
  if (!RESOURCE_TYPE.test(resource.type)) return null;
  if (resource.id.length === 0 || resource.id.length > MAX_RESOURCE_LENGTH) return null;
  return `${resource.type}:${resource.id}`;
}

/** Pure RBAC/ABAC effective permissions for `subject` in `service`. */
async function effectiveRbac(
  env: Env,
  query: { subject: Subject; service: string; orgId?: string | null; context?: Context },
): Promise<Effective> {
  const manifest = await resolveAuthzOf(env, query.service);
  if (!manifest) throw new AuthzError(`unknown service: ${query.service}`);
  const { subject } = query;
  const orgId = query.orgId ?? null;
  const now = query.context?.now ?? Math.floor(Date.now() / 1000);
  const db = env.DB;
  const result = empty();
  const roleIds: { role: string; resource: string }[] = [];
  // The app's team the subject acts through, across 2earl (DESIGN §4.35).
  let team: string | null = null;
  // The service's staff side is for its team, and this person is not on it (DESIGN §4.58).
  let closed = false;

  // Every service but login itself is used by an organization only once it is turned on there.
  if (orgId !== null && query.service !== 'login') {
    const enrolled = await db
      .prepare(
        "SELECT 1 AS ok FROM org_services WHERE org_id = ? AND service = ? AND status = 'active'",
      )
      .bind(orgId, query.service)
      .first<{ ok: number }>();
    if (!enrolled) return empty();
  }

  if (subject.type === 'service_account') {
    // A service account (DESIGN §4.33) holds only what it was given, in its own organization,
    // or across 2earl when that organization is the app's team.
    const account = await db
      .prepare(
        `SELECT s.org_id, o.kind, o.internal_service FROM service_accounts s
         JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
         WHERE s.id = ? AND s.status = 'active'`,
      )
      .bind(subject.id)
      .first<{ org_id: string; kind: string; internal_service: string | null }>();
    if (!account) return empty();
    if (orgId === null) {
      if (account.kind !== 'internal' || account.internal_service !== query.service) {
        return empty();
      }
      team = account.org_id;
    } else if (account.org_id !== orgId) {
      return empty();
    }
  } else {
    const user = await db
      .prepare('SELECT status FROM users WHERE id = ?')
      .bind(subject.id)
      .first<{ status: string }>();
    if (user?.status !== 'active') return empty();
  }

  if (subject.type === 'service_account') {
    // No base role.
  } else if (orgId !== null) {
    const member = await db
      .prepare(
        `SELECT m.role FROM org_members m
         JOIN organizations o ON o.id = m.org_id AND o.status = 'active'
         WHERE m.org_id = ? AND m.user_id = ?`,
      )
      .bind(orgId, subject.id)
      .first<{ role: BaseOrgRole }>();
    if (member) {
      result.baseRole = member.role;
      const implied = manifest.orgDefaults?.[member.role];
      if (implied) roleIds.push({ role: implied, resource: '' });
    } else {
      // Only members hold anything in an organization, except 2earl staff an owner let in to
      // help (support access, src/authz/requests.ts): then the app's support role, nothing more.
      const support = manifest.supportRole
        ? await db
            .prepare(
              `SELECT s.id FROM support_access s
               JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
               WHERE s.org_id = ? AND s.service = ? AND s.ended_at IS NULL AND s.expires_at > ?`,
            )
            .bind(orgId, query.service, now)
            .first<{ id: string }>()
        : null;
      if (!support || !manifest.supportRole || !(await staffRoleOf(env, subject.id))) {
        return empty();
      }
      // In the organization's activity as "2earl staff" (admin.* events), at most hourly.
      await db
        .prepare(
          `INSERT INTO audit_events (id, at, event, actor_user_id, detail)
           SELECT ?1, ?2, 'admin.support_access_used', ?3, ?4
           WHERE NOT EXISTS (SELECT 1 FROM audit_events
             WHERE event = 'admin.support_access_used' AND actor_user_id = ?3 AND at > ?2 - 3600
               AND json_extract(detail, '$.org') = ?5 AND json_extract(detail, '$.service') = ?6)`,
        )
        .bind(
          crypto.randomUUID(),
          now,
          subject.id,
          JSON.stringify({ org: orgId, service: query.service, support: support.id }),
          orgId,
          query.service,
        )
        .run();
      result.roles = [manifest.supportRole];
      const role = manifest.roles[manifest.supportRole];
      for (const permission of role?.permissions ?? []) result.permissions.add(permission);
      return limitToScopes(result, manifest.scopeGrants, query.context);
    }
  } else {
    const staff = await staffRoleOf(env, subject.id);
    result.baseRole = staff;
    // A service whose staff side is only for its team (DESIGN §4.58): a 2earl staff role
    // carries nothing there, except the owner's.
    const catalog = await resolveService(env, query.service);
    closed = (catalog?.teamOnly === true || catalog?.staffTeamOnly === true) && staff !== 'owner';
    const implied = staff && !closed ? manifest.staffDefaults?.[staff] : undefined;
    if (implied) roleIds.push({ role: implied, resource: '' });
    const member = await db
      .prepare(
        `SELECT o.id, m.role FROM organizations o
         JOIN org_members m ON m.org_id = o.id AND m.user_id = ?2
         WHERE o.kind = 'internal' AND o.internal_service = ?1 AND o.status = 'active'`,
      )
      .bind(query.service, subject.id)
      .first<{ id: string; role: BaseOrgRole }>();
    if (member) {
      team = member.id;
      closed = false;
      result.baseRole ??= member.role;
      const fromTeam = manifest.teamDefaults?.[member.role];
      if (fromTeam) roleIds.push({ role: fromTeam, resource: '' });
    }
  }

  const { results: assigned } = await db
    .prepare(
      `SELECT a.role, a.resource, a.condition, a.scope_kind FROM authz_assignments a
       WHERE a.service = ?1
         AND (a.expires_at IS NULL OR a.expires_at > ?2)
         AND ((?3 IS NULL AND a.scope_kind = 'platform')
              OR (a.scope_kind = 'org' AND a.org_id = ?3)
              OR (?3 IS NULL AND a.scope_kind = 'org' AND a.org_id = ?6))
         AND ((a.principal_kind = ?5 AND a.principal_id = ?4)
              OR (?5 = 'user' AND a.principal_kind = 'group' AND a.scope_kind = 'org' AND a.principal_id IN (
                SELECT gm.group_id FROM scim_group_members gm
                JOIN scim_users su ON su.id = gm.scim_user_id
                WHERE su.user_id = ?4 AND su.active = 1 AND su.org_id = a.org_id
                UNION
                SELECT ogm.group_id FROM org_group_members ogm
                JOIN org_groups og ON og.id = ogm.group_id AND og.org_id = a.org_id
                WHERE ogm.user_id = ?4)))
       ORDER BY a.role, a.resource
       LIMIT 500`,
    )
    .bind(query.service, now, orgId, subject.id, subject.type, team)
    .all<{ role: string; resource: string; condition: string; scope_kind: string }>();
  // Conditions (src/authz/conditions.ts): a role with one counts only when it holds now.
  let managed: boolean | undefined;
  for (const row of assigned) {
    // Given across 2earl to someone who is not on the team of a service that is for its team.
    if (closed && row.scope_kind === 'platform') continue;
    if (row.condition !== '') {
      let condition;
      try {
        condition = parseCondition(JSON.parse(row.condition));
      } catch {
        condition = null;
      }
      if (!condition) continue;
      if (condition.managedOnly && managed === undefined) {
        managed =
          subject.type === 'user' &&
          orgId !== null &&
          (await db
            .prepare('SELECT 1 AS ok FROM users WHERE id = ? AND managed_by = ?')
            .bind(subject.id, orgId)
            .first<{ ok: number }>()) !== null;
      }
      const holds = conditionHolds(condition, {
        now,
        aal2At: query.context?.aal2At ?? null,
        ip: query.context?.ip ?? null,
        ...(managed === undefined ? {} : { managed }),
      });
      if (!holds) continue;
    }
    roleIds.push({ role: row.role, resource: row.resource });
  }

  // Custom roles: only the organization's own, of this service.
  const customIds = [
    ...new Set(roleIds.map((r) => r.role).filter((r) => CUSTOM_ROLE_PATTERN.test(r))),
  ];
  const custom = new Map<string, string[]>();
  if (customIds.length > 0 && orgId !== null) {
    const { results } = await db
      .prepare(
        `SELECT p.role_id, p.permission FROM authz_role_permissions p
         JOIN authz_roles r ON r.id = p.role_id
         WHERE r.org_id = ?1 AND r.service = ?2
           AND r.id IN (SELECT value FROM json_each(?3))`,
      )
      .bind(orgId, query.service, JSON.stringify(customIds))
      .all<{ role_id: string; permission: string }>();
    for (const row of results) {
      const list = custom.get(row.role_id) ?? [];
      list.push(row.permission);
      custom.set(row.role_id, list);
    }
  }

  const orgAllowed = orgId !== null ? scopedPermissions(manifest, 'org') : null;
  const roles = new Set<string>();
  for (const { role, resource } of roleIds) {
    let permissions: readonly string[] | undefined;
    const isCustom = CUSTOM_ROLE_PATTERN.test(role);
    if (isCustom) {
      permissions = custom.get(role);
    } else if (serviceOf(role) === query.service) {
      const system = await resolveSystemRole(env, role);
      // A role held in the wrong kind of scope gives nothing.
      if (system && system.assignable === (orgId === null ? 'platform' : 'org')) {
        permissions = system.permissions;
      }
    }
    if (!permissions) continue;
    roles.add(role);
    for (const permission of permissions) {
      // A permission the code no longer declares gives nothing; custom roles never grant
      // platform-only or never-assignable permissions.
      if (!Object.hasOwn(manifest.permissions, permission)) continue;
      if (isCustom && (NEVER_ASSIGNABLE.has(permission) || !orgAllowed?.has(permission))) continue;
      if (resource === '') {
        result.permissions.add(permission);
      } else {
        const set = result.scoped.get(permission) ?? new Set<string>();
        set.add(resource);
        result.scoped.set(permission, set);
      }
    }
  }
  result.roles = [...roles];
  for (const permission of result.permissions) result.scoped.delete(permission);
  return limitToScopes(result, manifest.scopeGrants, query.context);
}

/**
 * Whether `subject` is an active member / active service account of active `orgId`, and (for
 * non-login services) whether `orgId` is actively enrolled in `service`. IAM `allow` policies
 * never bypass organization status, service enrollment, user status, or membership.
 */
async function subjectEligibleInOrg(
  env: Env,
  query: { subject: Subject; service: string; orgId: string },
): Promise<boolean> {
  const db = env.DB;
  if (query.service !== 'login') {
    const enrolled = await db
      .prepare(
        `SELECT 1 AS ok FROM org_services s
         JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
         WHERE s.org_id = ? AND s.service = ? AND s.status = 'active'`,
      )
      .bind(query.orgId, query.service)
      .first<{ ok: number }>();
    if (!enrolled) return false;
  } else {
    const activeOrg = await db
      .prepare("SELECT 1 AS ok FROM organizations WHERE id = ? AND status = 'active'")
      .bind(query.orgId)
      .first<{ ok: number }>();
    if (!activeOrg) return false;
  }
  if (query.subject.type === 'service_account') {
    const account = await db
      .prepare(
        "SELECT 1 AS ok FROM service_accounts WHERE id = ? AND org_id = ? AND status = 'active'",
      )
      .bind(query.subject.id, query.orgId)
      .first<{ ok: number }>();
    return account !== null;
  }
  const member = await db
    .prepare(
      `SELECT 1 AS ok FROM org_members m
       JOIN users u ON u.id = m.user_id AND u.status = 'active'
       WHERE m.org_id = ? AND m.user_id = ?`,
    )
    .bind(query.orgId, query.subject.id)
    .first<{ ok: number }>();
  return member !== null;
}

/** Everything `subject` may do in `service` (RBAC/ABAC + IAM policies/boundaries), in `orgId` or across 2earl. */
export async function effective(
  env: Env,
  query: { subject: Subject; service: string; orgId?: string | null; context?: Context },
): Promise<Effective> {
  const rbac = await effectiveRbac(env, query);
  const orgId = query.orgId ?? null;
  if (orgId === null) return rbac;
  const eligible = await subjectEligibleInOrg(env, {
    subject: query.subject,
    service: query.service,
    orgId,
  });
  if (!eligible) return rbac;
  const hasIam = await env.DB.prepare(
    'SELECT 1 AS ok FROM iam_policy_attachments WHERE org_id = ? LIMIT 1',
  )
    .bind(orgId)
    .first<{ ok: number }>();
  if (!hasIam) return rbac;

  const manifest = await resolveAuthzOf(env, query.service);
  if (!manifest) return rbac;
  const now = query.context?.now ?? Math.floor(Date.now() / 1000);
  let managed = false;
  if (query.subject.type === 'user') {
    const row = await env.DB.prepare('SELECT 1 AS ok FROM users WHERE id = ? AND managed_by = ?')
      .bind(query.subject.id, orgId)
      .first<{ ok: number }>();
    managed = row !== null;
  }
  const iamCtx = {
    now,
    aal2At: query.context?.aal2At ?? null,
    ip: query.context?.ip ?? null,
    managed,
  };
  const orgAllowed = scopedPermissions(manifest, 'org');
  for (const permission of Object.keys(manifest.permissions)) {
    const iam = await evaluateIamDecision(env.DB, {
      subject: query.subject,
      orgId,
      action: permission,
      resourceKey: '*',
      context: iamCtx,
    });
    if (iam.decision === 'deny' || iam.boundaryBlocked) {
      rbac.permissions.delete(permission);
      rbac.scoped.delete(permission);
    } else if (
      iam.decision === 'allow' &&
      query.service !== 'login' &&
      orgAllowed.has(permission) &&
      !NEVER_ASSIGNABLE.has(permission)
    ) {
      rbac.permissions.add(permission);
      rbac.scoped.delete(permission);
    }
  }
  return limitToScopes(rbac, manifest.scopeGrants, query.context);
}

/** The answer, limited to what the token's scopes allow, when the caller passed them. */
function limitToScopes(
  result: Effective,
  scopeGrants: Readonly<Record<string, readonly string[] | '*'>>,
  context: Context | undefined,
): Effective {
  if (!context?.scopes) return result;
  const allowed = new Set<string>();
  for (const scope of context.scopes) {
    const grants = scopeGrants[scope];
    if (grants === '*') return result;
    for (const permission of grants ?? []) allowed.add(permission);
  }
  for (const permission of [...result.permissions]) {
    if (!allowed.has(permission)) result.permissions.delete(permission);
  }
  for (const permission of [...result.scoped.keys()]) {
    if (!allowed.has(permission)) result.scoped.delete(permission);
  }
  return result;
}

export interface CheckExplanation {
  allowed: boolean;
  reason:
    | 'explicit_deny'
    | 'boundary_blocked'
    | 'scope_limited'
    | 'rbac_allow'
    | 'iam_allow'
    | 'not_granted';
  rbacAllowed: boolean;
  iamDecision: 'allow' | 'deny' | 'neutral';
  boundaryBlocked: boolean;
  matchedPolicies: { id: string; name: string; effect: IamEffect; isBoundary: boolean }[];
  roles: string[];
}

async function scopesAllowAction(
  env: Env,
  service: string,
  scopes: readonly string[] | undefined,
  action: string,
): Promise<boolean> {
  if (!scopes) return true;
  const manifest = await resolveAuthzOf(env, service);
  if (!manifest) return false;
  for (const s of scopes) {
    const granted = manifest.scopeGrants[s];
    if (granted === '*') return true;
    if (granted?.includes(action)) return true;
  }
  return false;
}

/** Evaluates RBAC/ABAC + IAM policies/boundaries and returns the decision with explanation. */
export async function explainCheck(
  env: Env,
  query: {
    subject: Subject;
    action: string;
    orgId?: string | null;
    resource?: Resource;
    context?: Context;
  },
): Promise<CheckExplanation> {
  const service = serviceOf(query.action);
  const manifest = await resolveAuthzOf(env, service);
  if (!Object.hasOwn(manifest?.permissions ?? {}, query.action)) {
    throw new AuthzError(`unknown permission: ${query.action}`);
  }
  const now = query.context?.now ?? Math.floor(Date.now() / 1000);
  const orgId = query.orgId ?? null;
  const found = await effectiveRbac(env, {
    subject: query.subject,
    service,
    orgId,
    ...(query.context ? { context: query.context } : {}),
  });
  const key = resourceKey(query.resource);
  const rbacAllowed =
    found.permissions.has(query.action) ||
    (key !== null && (found.scoped.get(query.action)?.has(key) ?? false));

  let managed = false;
  if (orgId !== null && query.subject.type === 'user') {
    const row = await env.DB.prepare('SELECT 1 AS ok FROM users WHERE id = ? AND managed_by = ?')
      .bind(query.subject.id, orgId)
      .first<{ ok: number }>();
    managed = row !== null;
  }

  const iam = await evaluateIamDecision(env.DB, {
    subject: query.subject,
    orgId,
    action: query.action,
    resourceKey: key ?? '*',
    context: {
      now,
      aal2At: query.context?.aal2At ?? null,
      ip: query.context?.ip ?? null,
      managed,
    },
  });

  if (iam.decision === 'deny') {
    return {
      allowed: false,
      reason: 'explicit_deny',
      rbacAllowed,
      iamDecision: iam.decision,
      boundaryBlocked: iam.boundaryBlocked,
      matchedPolicies: iam.matchedPolicies,
      roles: found.roles,
    };
  }
  if (iam.boundaryBlocked) {
    return {
      allowed: false,
      reason: 'boundary_blocked',
      rbacAllowed,
      iamDecision: iam.decision,
      boundaryBlocked: true,
      matchedPolicies: iam.matchedPolicies,
      roles: found.roles,
    };
  }
  if (!(await scopesAllowAction(env, service, query.context?.scopes, query.action))) {
    return {
      allowed: false,
      reason: 'scope_limited',
      rbacAllowed,
      iamDecision: iam.decision,
      boundaryBlocked: false,
      matchedPolicies: iam.matchedPolicies,
      roles: found.roles,
    };
  }
  if (rbacAllowed) {
    return {
      allowed: true,
      reason: 'rbac_allow',
      rbacAllowed: true,
      iamDecision: iam.decision,
      boundaryBlocked: false,
      matchedPolicies: iam.matchedPolicies,
      roles: found.roles,
    };
  }
  const canIamAllow =
    iam.decision === 'allow' &&
    service !== 'login' &&
    !NEVER_ASSIGNABLE.has(query.action) &&
    (orgId === null
      ? query.subject.type === 'user'
        ? (await env.DB.prepare("SELECT 1 AS ok FROM users WHERE id = ? AND status = 'active'")
            .bind(query.subject.id)
            .first<{ ok: number }>()) !== null
        : (await env.DB.prepare(
            "SELECT 1 AS ok FROM service_accounts WHERE id = ? AND status = 'active'",
          )
            .bind(query.subject.id)
            .first<{ ok: number }>()) !== null
      : manifest !== undefined &&
        scopedPermissions(manifest, 'org').has(query.action) &&
        (await subjectEligibleInOrg(env, { subject: query.subject, service, orgId })));
  if (canIamAllow) {
    return {
      allowed: true,
      reason: 'iam_allow',
      rbacAllowed: false,
      iamDecision: 'allow',
      boundaryBlocked: false,
      matchedPolicies: iam.matchedPolicies,
      roles: found.roles,
    };
  }
  return {
    allowed: false,
    reason: 'not_granted',
    rbacAllowed: false,
    iamDecision: 'neutral',
    boundaryBlocked: false,
    matchedPolicies: iam.matchedPolicies,
    roles: found.roles,
  };
}

/** Whether `subject` may do `action` (for `resource`, if given). Unknown permissions throw. */
export async function check(
  env: Env,
  query: {
    subject: Subject;
    action: string;
    orgId?: string | null;
    resource?: Resource;
    context?: Context;
  },
): Promise<boolean> {
  return (await explainCheck(env, query)).allowed;
}

/**
 * The accounts that hold `action` in an organization, for every resource: their base role's
 * default or an assignment, directly or through a group. Up to 1,000.
 */
export async function subjectsWith(
  env: Env,
  query: { action: string; orgId: string; context?: Context },
): Promise<Subject[]> {
  const service = serviceOf(query.action);
  const manifest = await resolveAuthzOf(env, service);
  if (!manifest || !Object.hasOwn(manifest.permissions, query.action)) {
    throw new AuthzError(`unknown permission: ${query.action}`);
  }
  if (service !== 'login') {
    const enrolled = await env.DB.prepare(
      "SELECT 1 AS ok FROM org_services WHERE org_id = ? AND service = ? AND status = 'active'",
    )
      .bind(query.orgId, service)
      .first<{ ok: number }>();
    if (!enrolled) return [];
  }
  const now = query.context?.now ?? Math.floor(Date.now() / 1000);
  const holding = (role: string) =>
    manifest.roles[role]?.permissions.includes(query.action) ?? false;
  const baseRoles = Object.entries(manifest.orgDefaults ?? {})
    .filter(([, role]) => holding(role))
    .map(([base]) => base);
  const systemRoles = Object.keys(manifest.roles).filter(
    (role) => manifest.roles[role]?.assignable === 'org' && holding(role),
  );
  const { results } = await env.DB.prepare(
    `WITH active_members AS (
       SELECT m.user_id, m.role FROM org_members m
       JOIN organizations o ON o.id = m.org_id AND o.status = 'active'
       JOIN users u ON u.id = m.user_id AND u.status = 'active'
       WHERE m.org_id = ?1
     ),
     granting AS (
       SELECT a.principal_kind, a.principal_id FROM authz_assignments a
       WHERE a.scope_kind = 'org' AND a.org_id = ?1 AND a.service = ?2 AND a.resource = ''
         AND a.condition = '' AND (a.expires_at IS NULL OR a.expires_at > ?3)
         AND (a.role IN (SELECT value FROM json_each(?4))
              OR a.role IN (SELECT p.role_id FROM authz_role_permissions p
                            JOIN authz_roles r ON r.id = p.role_id
                            WHERE r.org_id = ?1 AND r.service = ?2 AND p.permission = ?5))
     )
     SELECT user_id FROM active_members WHERE role IN (SELECT value FROM json_each(?6))
     UNION
     SELECT m.user_id FROM active_members m JOIN granting g
       ON g.principal_kind = 'user' AND g.principal_id = m.user_id
     UNION
     SELECT m.user_id FROM active_members m
       JOIN scim_users su ON su.user_id = m.user_id AND su.org_id = ?1 AND su.active = 1
       JOIN scim_group_members gm ON gm.scim_user_id = su.id
       JOIN granting g ON g.principal_kind = 'group' AND g.principal_id = gm.group_id
     UNION
     SELECT m.user_id FROM active_members m
       JOIN org_group_members ogm ON ogm.user_id = m.user_id
       JOIN org_groups og ON og.id = ogm.group_id AND og.org_id = ?1
       JOIN granting g ON g.principal_kind = 'group' AND g.principal_id = ogm.group_id
     ORDER BY 1 LIMIT 1000`,
  )
    .bind(
      query.orgId,
      service,
      now,
      JSON.stringify(systemRoles),
      query.action,
      JSON.stringify(baseRoles),
    )
    .all<{ user_id: string }>();
  return results.map((r) => ({ type: 'user', id: r.user_id }));
}
