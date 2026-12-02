import {
  PERMISSION_PATTERN,
  SYSTEM_ROLE_PATTERN,
  serviceOf,
  type ServiceAuthz,
  type SystemRole,
} from './authz/types';
import { ALL_SCOPES, IDENTITY, SERVICES, authzOf, serviceById, type Service } from './services';

const SERVICE_ID = /^[a-z][a-z0-9_-]{1,30}$/;

export interface RegisteredServiceRecord {
  id: string;
  name: string;
  resource: string;
  endpoints: { name: string; resource: string; scopes: string[] }[];
  scopes: Record<string, string>;
  firstPartyClients: Record<string, string[]>;
  dpop: boolean;
  organizationEvents: boolean;
  deletionBinding: string;
  deletionWebhookUrl: string | null;
  authz: ServiceAuthz | null;
  enabled: boolean;
  requireOrgGrant: boolean;
  createdAt: number;
  updatedAt: number;
  createdBy: string | null;
}

interface Row {
  id: string;
  name: string;
  resource: string;
  endpoints_json: string | null;
  scopes_json: string;
  first_party_clients_json: string | null;
  dpop: number;
  organization_events: number;
  deletion_binding: string;
  deletion_webhook_url: string | null;
  authz_json: string | null;
  enabled: number;
  require_org_grant?: number;
  created_at: number;
  updated_at: number;
  created_by: string | null;
}

function parseJson<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function toRecord(row: Row): RegisteredServiceRecord {
  return {
    id: row.id,
    name: row.name,
    resource: row.resource,
    endpoints: parseJson(row.endpoints_json, []),
    scopes: parseJson(row.scopes_json, {}),
    firstPartyClients: parseJson(row.first_party_clients_json, {}),
    dpop: row.dpop === 1,
    organizationEvents: row.organization_events === 1,
    deletionBinding: row.deletion_binding,
    deletionWebhookUrl: row.deletion_webhook_url,
    authz: parseJson<ServiceAuthz | null>(row.authz_json, null),
    enabled: row.enabled === 1,
    requireOrgGrant: row.require_org_grant === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    createdBy: row.created_by,
  };
}

export function toService(rec: RegisteredServiceRecord): Service {
  const firstParty: Record<string, (env: Env) => readonly string[]> = {};
  for (const [scope, clients] of Object.entries(rec.firstPartyClients)) {
    firstParty[scope] = () => clients;
  }
  return {
    id: rec.id,
    name: rec.name,
    resource: () => rec.resource,
    scopes: rec.scopes,
    deletionBinding: rec.deletionBinding,
    ...(rec.organizationEvents ? { organizationEvents: true } : {}),
    ...(rec.dpop ? { dpop: true } : {}),
    ...(rec.requireOrgGrant ? { requireOrgGrant: true } : {}),
    ...(rec.endpoints.length > 0
      ? {
          endpoints: rec.endpoints.map((ep) => ({
            name: ep.name,
            resource: () => ep.resource,
            scopes: ep.scopes,
          })),
        }
      : {}),
    ...(rec.authz ? { authz: rec.authz } : {}),
    ...(Object.keys(firstParty).length > 0 ? { firstPartyClients: firstParty } : {}),
  };
}

function isHttpsUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && !u.username && !u.password;
  } catch {
    return false;
  }
}

export function validateAuthzManifest(serviceId: string, raw: unknown): ServiceAuthz | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Partial<ServiceAuthz>;
  if (!obj.permissions || typeof obj.permissions !== 'object') return null;
  if (!obj.roles || typeof obj.roles !== 'object') return null;
  if (!obj.scopeGrants || typeof obj.scopeGrants !== 'object') return null;

  const permissions: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj.permissions)) {
    if (
      !PERMISSION_PATTERN.test(k) ||
      serviceOf(k) !== serviceId ||
      typeof v !== 'string' ||
      !v.trim()
    ) {
      return null;
    }
    permissions[k] = v.trim();
  }

  const roles: Record<string, SystemRole> = {};
  for (const [id, rawRole] of Object.entries(obj.roles)) {
    const r = rawRole as Partial<SystemRole> | null | undefined;
    if (
      !SYSTEM_ROLE_PATTERN.test(id) ||
      serviceOf(id) !== serviceId ||
      !r ||
      typeof r !== 'object'
    ) {
      return null;
    }
    if (r.assignable !== 'org' && r.assignable !== 'platform') return null;
    if (typeof r.name !== 'string' || !r.name.trim()) return null;
    if (!Array.isArray(r.permissions) || r.permissions.length === 0) return null;
    if (!r.permissions.every((p) => typeof p === 'string' && Object.hasOwn(permissions, p))) {
      return null;
    }
    roles[id] = {
      name: r.name.trim(),
      assignable: r.assignable,
      permissions: [...new Set(r.permissions)],
      ...(r.privileged ? { privileged: true } : {}),
    };
  }

  const scopeGrants: Record<string, readonly string[] | '*'> = {};
  for (const [scope, grants] of Object.entries(obj.scopeGrants)) {
    if (!scope.startsWith(`${serviceId}:`)) return null;
    if (grants === '*') {
      scopeGrants[scope] = '*';
    } else if (
      Array.isArray(grants) &&
      grants.every((p) => typeof p === 'string' && Object.hasOwn(permissions, p))
    ) {
      scopeGrants[scope] = [...new Set(grants)];
    } else {
      return null;
    }
  }

  const validDefaults = (rawDefaults: unknown): Record<string, string> | undefined => {
    if (!rawDefaults || typeof rawDefaults !== 'object') return undefined;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawDefaults as Record<string, unknown>)) {
      if (typeof v === 'string' && Object.hasOwn(roles, v)) {
        out[k] = v;
      }
    }
    return Object.keys(out).length > 0 ? out : undefined;
  };

  const orgDefaults = validDefaults(obj.orgDefaults);
  const staffDefaults = validDefaults(obj.staffDefaults);
  const teamDefaults = validDefaults(obj.teamDefaults);

  let exclusive: readonly (readonly [string, string])[] | undefined;
  if (Array.isArray(obj.exclusive)) {
    const pairs: [string, string][] = [];
    for (const item of obj.exclusive) {
      if (
        Array.isArray(item) &&
        item.length === 2 &&
        typeof item[0] === 'string' &&
        typeof item[1] === 'string' &&
        item[0] !== item[1] &&
        Object.hasOwn(roles, item[0]) &&
        Object.hasOwn(roles, item[1])
      ) {
        pairs.push([item[0], item[1]]);
      }
    }
    if (pairs.length > 0) exclusive = pairs;
  }

  let resourceTypes: readonly string[] | undefined;
  if (Array.isArray(obj.resourceTypes)) {
    const types = [
      ...new Set(
        obj.resourceTypes.filter((t): t is string => typeof t === 'string' && t.trim().length > 0),
      ),
    ];
    if (types.length > 0) resourceTypes = types;
  }

  return {
    permissions,
    roles,
    scopeGrants,
    ...(orgDefaults ? { orgDefaults } : {}),
    ...(staffDefaults ? { staffDefaults } : {}),
    ...(teamDefaults ? { teamDefaults } : {}),
    ...(exclusive ? { exclusive } : {}),
    ...(resourceTypes ? { resourceTypes } : {}),
    ...(obj.supportRole && Object.hasOwn(roles, obj.supportRole)
      ? { supportRole: obj.supportRole }
      : {}),
    ...(obj.customers ? { customers: true } : {}),
    ...(obj.enrolPermission && Object.hasOwn(permissions, obj.enrolPermission)
      ? { enrolPermission: obj.enrolPermission }
      : {}),
    ...(obj.enrolOnInvite ? { enrolOnInvite: true } : {}),
  };
}

export async function listDynamicServices(
  db: D1Database,
  includeDisabled = false,
): Promise<RegisteredServiceRecord[]> {
  try {
    const sql = includeDisabled
      ? 'SELECT * FROM registered_services ORDER BY created_at ASC'
      : 'SELECT * FROM registered_services WHERE enabled = 1 ORDER BY created_at ASC';
    const { results } = await db.prepare(sql).all<Row>();
    return results.map(toRecord);
  } catch {
    // Table may not exist in older test schemas before migration runs.
    return [];
  }
}

export async function getDynamicService(
  db: D1Database,
  id: string,
): Promise<RegisteredServiceRecord | null> {
  try {
    const row = await db
      .prepare('SELECT * FROM registered_services WHERE id = ?')
      .bind(id)
      .first<Row>();
    return row ? toRecord(row) : null;
  } catch {
    return null;
  }
}

export type RegisterServiceResult =
  | { ok: true; service: RegisteredServiceRecord }
  | {
      ok: false;
      reason:
        | 'invalid_id'
        | 'builtin_conflict'
        | 'invalid_name'
        | 'invalid_resource'
        | 'invalid_scopes'
        | 'invalid_webhook'
        | 'invalid_authz';
    };

export async function upsertDynamicService(
  db: D1Database,
  now: number,
  input: {
    id: string;
    name: string;
    resource: string;
    scopes: Record<string, string>;
    endpoints?: { name: string; resource: string; scopes: string[] }[];
    firstPartyClients?: Record<string, string[]>;
    dpop?: boolean;
    organizationEvents?: boolean;
    requireOrgGrant?: boolean;
    deletionBinding?: string;
    deletionWebhookUrl?: string | null;
    authz?: unknown;
  },
  actorId: string,
): Promise<RegisterServiceResult> {
  const id = input.id.trim().toLowerCase();
  if (!SERVICE_ID.test(id)) return { ok: false, reason: 'invalid_id' };
  if (id === IDENTITY.id) {
    return { ok: false, reason: 'builtin_conflict' };
  }
  const name = input.name.replace(/\s+/g, ' ').trim().slice(0, 80);
  if (!name) return { ok: false, reason: 'invalid_name' };
  const resource = input.resource.trim();
  if (!isHttpsUrl(resource)) return { ok: false, reason: 'invalid_resource' };

  const scopes: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.scopes)) {
    const scope = k.trim();
    const label = v.trim();
    if (!scope.startsWith(`${id}:`) || !label) return { ok: false, reason: 'invalid_scopes' };
    scopes[scope] = label;
  }

  let webhook: string | null = null;
  if (input.deletionWebhookUrl && input.deletionWebhookUrl.trim()) {
    const w = input.deletionWebhookUrl.trim();
    if (!isHttpsUrl(w)) return { ok: false, reason: 'invalid_webhook' };
    webhook = w;
  }

  let authz: ServiceAuthz | null = null;
  if (input.authz !== undefined && input.authz !== null) {
    authz = validateAuthzManifest(id, input.authz);
    if (!authz) return { ok: false, reason: 'invalid_authz' };
  }

  const endpoints = (input.endpoints ?? []).filter(
    (ep) =>
      ep.name.trim() && isHttpsUrl(ep.resource) && ep.scopes.every((s) => Object.hasOwn(scopes, s)),
  );

  // Preserve existing firstPartyClients / deletionBinding if omitted on partial edit.
  const existing = await getDynamicService(db, id);
  const firstPartyClients =
    input.firstPartyClients !== undefined
      ? input.firstPartyClients
      : (existing?.firstPartyClients ?? {});
  const deletionBinding =
    input.deletionBinding !== undefined
      ? input.deletionBinding.trim()
      : (existing?.deletionBinding ?? '');

  await db
    .prepare(
      `INSERT INTO registered_services
         (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events, deletion_binding, deletion_webhook_url, authz_json, enabled, require_org_grant, created_at, updated_at, created_by)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?13, ?13, ?14)
       ON CONFLICT(id) DO UPDATE SET
         name = excluded.name,
         resource = excluded.resource,
         endpoints_json = excluded.endpoints_json,
         scopes_json = excluded.scopes_json,
         first_party_clients_json = excluded.first_party_clients_json,
         dpop = excluded.dpop,
         organization_events = excluded.organization_events,
         deletion_binding = excluded.deletion_binding,
         deletion_webhook_url = excluded.deletion_webhook_url,
         authz_json = excluded.authz_json,
         require_org_grant = excluded.require_org_grant,
         updated_at = excluded.updated_at`,
    )
    .bind(
      id,
      name,
      resource,
      endpoints.length > 0 ? JSON.stringify(endpoints) : null,
      JSON.stringify(scopes),
      Object.keys(firstPartyClients).length > 0 ? JSON.stringify(firstPartyClients) : null,
      input.dpop ? 1 : 0,
      input.organizationEvents ? 1 : 0,
      deletionBinding,
      webhook,
      authz ? JSON.stringify(authz) : null,
      input.requireOrgGrant ? 1 : 0,
      now,
      actorId,
    )
    .run();

  const saved = await getDynamicService(db, id);
  if (!saved) throw new Error('registered service not stored');
  return { ok: true, service: saved };
}

export async function setDynamicServiceEnabled(
  db: D1Database,
  now: number,
  id: string,
  enabled: boolean,
): Promise<boolean> {
  const res = await db
    .prepare('UPDATE registered_services SET enabled = ?, updated_at = ? WHERE id = ?')
    .bind(enabled ? 1 : 0, now, id)
    .run();
  return res.meta.changes > 0;
}

export async function deleteDynamicService(db: D1Database, id: string): Promise<boolean> {
  const res = await db.prepare('DELETE FROM registered_services WHERE id = ?').bind(id).run();
  return res.meta.changes > 0;
}

/**
 * Resolves all enabled services from D1 (`registered_services`).
 * Falls back to static `SERVICES` only if the table has not been populated yet.
 */
export async function resolveAllServices(env: Env): Promise<readonly Service[]> {
  const allRows = await listDynamicServices(env.DB, true);
  if (allRows.length === 0) return SERVICES;
  return allRows.filter((r) => r.enabled).map(toService);
}

export async function resolveService(env: Env, id: string): Promise<Service | undefined> {
  if (id === IDENTITY.id) return IDENTITY;
  const allRows = await listDynamicServices(env.DB, true);
  if (allRows.length === 0) return SERVICES.find((s) => s.id === id);
  const rec = allRows.find((r) => r.id === id);
  return rec && rec.enabled ? toService(rec) : undefined;
}

/**
 * Checks whether `userId` belongs to an active organization (or app team) with permission
 * (`org_services.status = 'active'`) to use `serviceId` and any MCP sub-services implied by
 * `requestedScopes` (e.g. `mcp:books.read` → `books`).
 */
export async function userHasOrgGrantForService(
  db: D1Database,
  userId: string,
  serviceId: string,
  requestedScopes: readonly string[],
): Promise<{ allowed: boolean; deniedService?: string }> {
  const targets = new Set<string>([serviceId]);
  if (serviceId === 'mcp') {
    for (const sc of requestedScopes) {
      if (!sc.startsWith('mcp:')) continue;
      const rest = sc.slice(4);
      const dot = rest.indexOf('.');
      if (dot > 0) {
        const sub = rest.slice(0, dot);
        if (sub !== 'tools') targets.add(sub);
      }
    }
  }

  for (const targetId of targets) {
    const rec = await getDynamicService(db, targetId);
    if (!rec || !rec.enabled || !rec.requireOrgGrant) continue;

    const granted = await db
      .prepare(
        `SELECT 1 AS ok
         FROM org_members m
         JOIN organizations o ON o.id = m.org_id
         LEFT JOIN org_services s
           ON s.org_id = o.id AND s.service = ?2 AND s.status = 'active'
         WHERE m.user_id = ?1
           AND o.status = 'active'
           AND (
             (o.kind = 'customer' AND s.org_id IS NOT NULL)
             OR (o.kind = 'internal' AND o.internal_service = ?2)
           )
         LIMIT 1`,
      )
      .bind(userId, targetId)
      .first<{ ok: number }>();

    if (!granted) {
      return { allowed: false, deniedService: targetId };
    }
  }

  return { allowed: true };
}

export async function resolveServiceForResource(
  env: Env,
  resource: string | undefined,
): Promise<Service | undefined> {
  if (resource === undefined) return undefined;
  if (resource === IDENTITY.resource(env)) return IDENTITY;
  const all = await resolveAllServices(env);
  for (const service of all) {
    if (service.resource(env) === resource) return service;
    const endpoint = service.endpoints?.find((e) => e.resource(env) === resource);
    if (endpoint) {
      return {
        id: service.id,
        name: endpoint.name,
        resource: (e: Env) => endpoint.resource(e),
        scopes: Object.fromEntries(
          endpoint.scopes.map((scope) => [scope, service.scopes[scope] ?? scope]),
        ),
        deletionBinding: service.deletionBinding,
        ...(service.dpop ? { dpop: true } : {}),
        ...(service.authz ? { authz: service.authz } : {}),
        ...(service.firstPartyClients ? { firstPartyClients: service.firstPartyClients } : {}),
      };
    }
  }
  return undefined;
}

export async function resolveAllResources(env: Env): Promise<string[]> {
  const all = await resolveAllServices(env);
  return [
    ...all.flatMap((s) => [s.resource(env), ...(s.endpoints ?? []).map((e) => e.resource(env))]),
    IDENTITY.resource(env),
  ];
}

export async function resolveAuthzServices(
  env: Env,
): Promise<(Service & { authz: ServiceAuthz })[]> {
  const all = await resolveAllServices(env);
  return [IDENTITY, ...all].filter(
    (s): s is Service & { authz: ServiceAuthz } => s.authz !== undefined,
  );
}

export async function resolveAuthzOf(
  env: Env,
  serviceId: string,
): Promise<ServiceAuthz | undefined> {
  const svc = await resolveService(env, serviceId);
  return svc?.authz;
}

export async function resolveSystemRole(env: Env, roleId: string): Promise<SystemRole | undefined> {
  const service = roleId.slice(0, Math.max(0, roleId.indexOf(':')));
  return (await resolveAuthzOf(env, service))?.roles[roleId];
}

export async function resolvePermissionExists(env: Env, permission: string): Promise<boolean> {
  const service = permission.slice(0, Math.max(0, permission.indexOf(':')));
  return Object.hasOwn((await resolveAuthzOf(env, service))?.permissions ?? {}, permission);
}

export async function resolveCustomerServices(
  env: Env,
): Promise<(Service & { authz: ServiceAuthz })[]> {
  return (await resolveAuthzServices(env)).filter((s) => s.authz.customers === true);
}

export async function resolveTeamServices(
  env: Env,
): Promise<(Service & { authz: ServiceAuthz })[]> {
  return (await resolveAuthzServices(env)).filter(
    (s) =>
      s.id !== 'login' &&
      Object.values(s.authz.roles).some((role) => role.assignable === 'platform'),
  );
}

export async function resolveServiceName(env: Env, serviceId: string): Promise<string> {
  return (await resolveService(env, serviceId))?.name ?? serviceId;
}

export async function resolveScopeLabel(env: Env, scope: string): Promise<string> {
  if (Object.hasOwn(IDENTITY.scopes, scope)) return IDENTITY.scopes[scope] ?? scope;
  const all = await resolveAllServices(env);
  for (const s of all) {
    if (Object.hasOwn(s.scopes, scope)) return s.scopes[scope] ?? scope;
  }
  return scope;
}

export async function resolveDeletionWebhook(
  db: D1Database,
  serviceId: string,
): Promise<string | null> {
  const rec = await getDynamicService(db, serviceId);
  return rec?.enabled ? rec.deletionWebhookUrl : null;
}

export async function resolveAllScopes(env: Env): Promise<Record<string, string>> {
  const out: Record<string, string> = { ...ALL_SCOPES };
  const all = await resolveAllServices(env);
  for (const s of all) {
    Object.assign(out, s.scopes);
  }
  return out;
}

export async function resolveServiceNames(env: Env): Promise<Record<string, string>> {
  const out: Record<string, string> = { [IDENTITY.id]: IDENTITY.name };
  const all = await resolveAllServices(env);
  for (const s of all) {
    out[s.id] = s.name;
  }
  return out;
}

export async function resolveAuthzOfDb(
  db: D1Database,
  serviceId: string,
): Promise<ServiceAuthz | undefined> {
  if (serviceId === IDENTITY.id) return IDENTITY.authz;
  const rec = await getDynamicService(db, serviceId);
  if (rec) return rec.enabled ? (rec.authz ?? undefined) : undefined;
  return authzOf(serviceId);
}

export async function resolveSystemRoleDb(
  db: D1Database,
  roleId: string,
): Promise<SystemRole | undefined> {
  const service = roleId.slice(0, Math.max(0, roleId.indexOf(':')));
  return (await resolveAuthzOfDb(db, service))?.roles[roleId];
}

export async function resolveServiceNameDb(db: D1Database, serviceId: string): Promise<string> {
  if (serviceId === IDENTITY.id) return IDENTITY.name;
  const rec = await getDynamicService(db, serviceId);
  if (rec) return rec.name;
  const builtin = serviceById(serviceId);
  return builtin ? builtin.name : serviceId;
}

export async function resolveIsCustomerServiceDb(
  db: D1Database,
  serviceId: string,
): Promise<boolean> {
  return (await resolveAuthzOfDb(db, serviceId))?.customers === true;
}
