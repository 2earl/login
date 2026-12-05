import { EVENT_GROUPS, groupsOf, type EventGroup } from './account-events';
import {
  PERMISSION_PATTERN,
  SYSTEM_ROLE_PATTERN,
  serviceOf,
  type ServiceAuthz,
  type SystemRole,
} from './authz/types';
import {
  IDENTITY,
  allResources,
  allScopes,
  authzOf,
  authzServices,
  serviceById,
  serviceForResource,
  services,
  setCatalog,
  type Service,
} from './services';

/**
 * The service catalog (DESIGN §4.38): every 2earl service is a row of `registered_services`,
 * written on /admin/services. Nothing here knows a service by name.
 *
 * `ensureCatalog` keeps the isolate's copy (src/services.ts) current: one small query says
 * whether any row changed, and only then are the rows read again. Every `resolve…` function
 * calls it, and so do the Worker's entry points, so the synchronous readers in src/services.ts
 * always see a catalog at most one request old.
 */

const SERVICE_ID = /^[a-z][a-z0-9_-]{1,30}$/;

/** What a service may ask the people directory (`Directory` entrypoint, DESIGN §4.48). */
export interface DirectoryCapabilities {
  /** The one active account with a verified address. */
  findByEmail: boolean;
  /** Accounts by ID: address, name, active. */
  profiles: boolean;
  /** Accounts whose address or name contains a query. */
  search: boolean;
  /** Customer organizations by name, ID or owner's address. */
  searchOrganizations: boolean;
}

export const NO_DIRECTORY: DirectoryCapabilities = {
  findByEmail: false,
  profiles: false,
  search: false,
  searchOrganizations: false,
};

export function directoryOf(raw: unknown): DirectoryCapabilities {
  if (!raw || typeof raw !== 'object') return { ...NO_DIRECTORY };
  const r = raw as Record<string, unknown>;
  return {
    findByEmail: r.findByEmail === true,
    profiles: r.profiles === true,
    search: r.search === true,
    searchOrganizations: r.searchOrganizations === true,
  };
}

export interface RegisteredServiceRecord {
  id: string;
  name: string;
  resource: string;
  endpoints: { name: string; resource: string; scopes: string[] }[];
  scopes: Record<string, string>;
  firstPartyClients: Record<string, string[]>;
  dpop: boolean;
  organizationEvents: boolean;
  /** Only its team may use it (DESIGN §4.57). */
  teamOnly: boolean;
  /** Its staff side is only for its team (DESIGN §4.58). */
  staffTeamOnly: boolean;
  deletionBinding: string;
  deletionWebhookUrl: string | null;
  authz: ServiceAuthz | null;
  /** What the service may ask the people directory (DESIGN §4.48). */
  directory: DirectoryCapabilities;
  /** The account events it hears (DESIGN §4.51). */
  events: EventGroup[];
  /** Its icon, set by staff; without one its site's icon is used (DESIGN §4.56). */
  iconUrl: string | null;
  enabled: boolean;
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
  team_only: number;
  staff_team_only: number;
  deletion_binding: string;
  deletion_webhook_url: string | null;
  authz_json: string | null;
  directory_json: string | null;
  events_json: string | null;
  icon_url: string | null;
  enabled: number;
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
    teamOnly: row.team_only === 1,
    staffTeamOnly: row.staff_team_only === 1,
    deletionBinding: row.deletion_binding,
    deletionWebhookUrl: row.deletion_webhook_url,
    authz: parseJson<ServiceAuthz | null>(row.authz_json, null),
    directory: directoryOf(parseJson<unknown>(row.directory_json, null)),
    events: groupsOf(row.events_json),
    iconUrl: row.icon_url,
    enabled: row.enabled === 1,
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
    ...(rec.teamOnly ? { teamOnly: true } : {}),
    ...(rec.staffTeamOnly ? { staffTeamOnly: true } : {}),
    ...(rec.dpop ? { dpop: true } : {}),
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
    ...(obj.selfService ? { selfService: true } : {}),
  };
}

/** What `ensureCatalog` last saw: rows, their versions and newest change. */
let stamp: string | null = null;

/** Forgets the isolate's copy, so the next reader sees what was just written. */
function changed(): void {
  stamp = null;
}

/** Reads the catalog again if any service changed since this isolate last looked. */
export async function ensureCatalog(db: D1Database): Promise<readonly Service[]> {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS n, COALESCE(SUM(version), 0) AS v,
              COALESCE(MAX(updated_at), 0) AS u, COALESCE(MAX(created_at), 0) AS c
       FROM registered_services`,
    )
    .first<{ n: number; v: number; u: number; c: number }>();
  const next = row ? `${String(row.n)}:${String(row.v)}:${String(row.u)}:${String(row.c)}` : '';
  if (stamp === null || stamp !== next) {
    setCatalog((await listServices(db)).map(toService));
    stamp = next;
  }
  return services();
}

export async function listServices(
  db: D1Database,
  includeDisabled = false,
): Promise<RegisteredServiceRecord[]> {
  const sql = includeDisabled
    ? 'SELECT * FROM registered_services ORDER BY created_at ASC, id ASC'
    : 'SELECT * FROM registered_services WHERE enabled = 1 ORDER BY created_at ASC, id ASC';
  const { results } = await db.prepare(sql).all<Row>();
  return results.map(toRecord);
}

export async function getService(
  db: D1Database,
  id: string,
): Promise<RegisteredServiceRecord | null> {
  const row = await db
    .prepare('SELECT * FROM registered_services WHERE id = ?')
    .bind(id)
    .first<Row>();
  return row ? toRecord(row) : null;
}

export type RegisterServiceResult =
  | { ok: true; service: RegisteredServiceRecord }
  | {
      ok: false;
      reason:
        | 'invalid_id'
        | 'reserved_id'
        | 'invalid_name'
        | 'invalid_resource'
        | 'resource_taken'
        | 'invalid_scopes'
        | 'invalid_endpoints'
        | 'invalid_clients'
        | 'invalid_binding'
        | 'invalid_webhook'
        | 'invalid_icon'
        | 'invalid_authz';
    };

export interface ServiceInput {
  id: string;
  name: string;
  resource: string;
  scopes: Record<string, string>;
  endpoints?: { name: string; resource: string; scopes: string[] }[];
  firstPartyClients?: Record<string, string[]>;
  dpop?: boolean;
  organizationEvents?: boolean;
  /** Only its team may use it. Left as it is when not given. */
  teamOnly?: boolean;
  /** Its staff side is only for its team. Left as it is when not given. */
  staffTeamOnly?: boolean;
  deletionBinding?: string;
  deletionWebhookUrl?: string | null;
  authz?: unknown;
  directory?: Partial<DirectoryCapabilities>;
  events?: EventGroup[];
  /** Its icon (https, an image): '' removes it, absent keeps it (DESIGN §4.56). */
  iconUrl?: string | null;
}

const BINDING_NAME = /^[A-Z][A-Z0-9_]{0,62}$/;

/** Registers a service, or replaces everything about one that exists (its ID never changes). */
export async function upsertService(
  db: D1Database,
  now: number,
  input: ServiceInput,
  actorId: string | null,
): Promise<RegisterServiceResult> {
  const id = input.id.trim().toLowerCase();
  if (!SERVICE_ID.test(id)) return { ok: false, reason: 'invalid_id' };
  if (id === IDENTITY.id) return { ok: false, reason: 'reserved_id' };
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
  if (Object.keys(scopes).length === 0) return { ok: false, reason: 'invalid_scopes' };

  // An endpoint that is silently dropped would lose its tokens' audience: refuse instead.
  const endpoints: { name: string; resource: string; scopes: string[] }[] = [];
  for (const ep of input.endpoints ?? []) {
    const epName = typeof ep.name === 'string' ? ep.name.trim() : '';
    if (
      !epName ||
      typeof ep.resource !== 'string' ||
      !isHttpsUrl(ep.resource.trim()) ||
      !Array.isArray(ep.scopes) ||
      !ep.scopes.every((sc) => typeof sc === 'string' && Object.hasOwn(scopes, sc))
    ) {
      return { ok: false, reason: 'invalid_endpoints' };
    }
    endpoints.push({ name: epName, resource: ep.resource.trim(), scopes: [...new Set(ep.scopes)] });
  }

  const firstPartyClients: Record<string, string[]> = {};
  for (const [scope, clients] of Object.entries(input.firstPartyClients ?? {})) {
    if (
      !Object.hasOwn(scopes, scope) ||
      !Array.isArray(clients) ||
      clients.length === 0 ||
      !clients.every((c) => typeof c === 'string' && isHttpsUrl(c))
    ) {
      return { ok: false, reason: 'invalid_clients' };
    }
    firstPartyClients[scope] = [...new Set(clients)];
  }

  const deletionBinding = input.deletionBinding?.trim() ?? '';
  if (deletionBinding && !BINDING_NAME.test(deletionBinding)) {
    return { ok: false, reason: 'invalid_binding' };
  }

  let webhook: string | null = null;
  if (input.deletionWebhookUrl && input.deletionWebhookUrl.trim()) {
    const w = input.deletionWebhookUrl.trim();
    if (!isHttpsUrl(w)) return { ok: false, reason: 'invalid_webhook' };
    webhook = w;
  }

  const iconUrl = input.iconUrl?.trim() ?? null;
  if (iconUrl && (!isHttpsUrl(iconUrl) || iconUrl.length > 500)) {
    return { ok: false, reason: 'invalid_icon' };
  }

  let authz: ServiceAuthz | null = null;
  if (input.authz !== undefined && input.authz !== null) {
    authz = validateAuthzManifest(id, input.authz);
    if (!authz) return { ok: false, reason: 'invalid_authz' };
  }

  // No two services answer at one address: a token's audience names exactly one.
  const mine = [resource, ...endpoints.map((e) => e.resource)];
  if (new Set(mine).size !== mine.length) return { ok: false, reason: 'resource_taken' };
  for (const other of await listServices(db, true)) {
    if (other.id === id) continue;
    const theirs = new Set([other.resource, ...other.endpoints.map((e) => e.resource)]);
    if (mine.some((r) => theirs.has(r))) return { ok: false, reason: 'resource_taken' };
  }

  await db
    .prepare(
      `INSERT INTO registered_services
         (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events, deletion_binding, deletion_webhook_url, authz_json, enabled, created_at, updated_at, created_by, directory_json, events_json, icon_url, team_only, staff_team_only)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?12, ?13, ?14, ?15, ?16, COALESCE(?18, 0), COALESCE(?19, 0))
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
         directory_json = COALESCE(excluded.directory_json, registered_services.directory_json),
         events_json = COALESCE(excluded.events_json, registered_services.events_json),
         icon_url = CASE WHEN ?17 = 1 THEN excluded.icon_url ELSE registered_services.icon_url END,
         team_only = COALESCE(?18, registered_services.team_only),
         staff_team_only = COALESCE(?19, registered_services.staff_team_only),
         updated_at = excluded.updated_at,
         version = registered_services.version + 1`,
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
      now,
      actorId,
      input.directory ? JSON.stringify(directoryOf(input.directory)) : null,
      input.events ? JSON.stringify(EVENT_GROUPS.filter((g) => input.events?.includes(g))) : null,
      iconUrl || null,
      input.iconUrl === undefined ? 0 : 1,
      input.teamOnly === undefined ? null : input.teamOnly ? 1 : 0,
      input.staffTeamOnly === undefined ? null : input.staffTeamOnly ? 1 : 0,
    )
    .run();
  changed();

  const saved = await getService(db, id);
  if (!saved) throw new Error('registered service not stored');
  return { ok: true, service: saved };
}

/**
 * Switches a service off or on for everyone. Off: no new tokens for it, its roles give nothing,
 * and no organization sees it; what organizations set up stays for when it is switched on again.
 */
export async function setServiceEnabled(
  db: D1Database,
  now: number,
  id: string,
  enabled: boolean,
): Promise<boolean> {
  const res = await db
    .prepare(
      `UPDATE registered_services SET enabled = ?1, updated_at = ?2, version = version + 1
       WHERE id = ?3 AND enabled <> ?1`,
    )
    .bind(enabled ? 1 : 0, now, id)
    .run();
  changed();
  return res.meta.changes > 0;
}

export interface ServiceUse {
  organizations: number;
  serviceAccounts: number;
  team: boolean;
  /** Its team's organization, and how many people are on it. */
  teamId: string | null;
  teamMembers: number;
}

/** Who depends on a service: organizations it is on for, their service accounts, its team. */
export async function serviceUse(db: D1Database, id: string): Promise<ServiceUse> {
  const rec = await getService(db, id);
  const resources = rec ? [rec.resource, ...rec.endpoints.map((e) => e.resource)] : [];
  const marks = resources.map(() => '?').join(', ');
  const [orgs, team, accounts] = await Promise.all([
    db
      .prepare('SELECT COUNT(*) AS n FROM org_services WHERE service = ?')
      .bind(id)
      .first<{ n: number }>(),
    db
      .prepare(
        `SELECT o.id, (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id) AS n
         FROM organizations o WHERE o.internal_service = ? ORDER BY o.created_at LIMIT 1`,
      )
      .bind(id)
      .first<{ id: string; n: number }>(),
    resources.length > 0
      ? db
          .prepare(`SELECT COUNT(*) AS n FROM service_accounts WHERE resource IN (${marks})`)
          .bind(...resources)
          .first<{ n: number }>()
      : Promise.resolve({ n: 0 }),
  ]);
  return {
    organizations: orgs?.n ?? 0,
    serviceAccounts: accounts?.n ?? 0,
    team: team !== null,
    teamId: team?.id ?? null,
    teamMembers: team?.n ?? 0,
  };
}

export type DeleteServiceResult = { ok: true } | { ok: false; reason: 'unknown' | 'in_use' };

/**
 * Removes a service from the catalog. Only one nothing depends on: while an organization has it
 * on, holds a service account for it or is its team, switch it off instead.
 */
export async function deleteService(db: D1Database, id: string): Promise<DeleteServiceResult> {
  const use = await serviceUse(db, id);
  if (use.organizations > 0 || use.serviceAccounts > 0 || use.team) {
    return { ok: false, reason: 'in_use' };
  }
  const res = await db.prepare('DELETE FROM registered_services WHERE id = ?').bind(id).run();
  changed();
  return res.meta.changes > 0 ? { ok: true } : { ok: false, reason: 'unknown' };
}

export async function resolveAllServices(env: Env): Promise<readonly Service[]> {
  return ensureCatalog(env.DB);
}

export async function resolveService(env: Env, id: string): Promise<Service | undefined> {
  if (id === IDENTITY.id) return IDENTITY;
  await ensureCatalog(env.DB);
  return serviceById(id);
}

export async function resolveServiceForResource(
  env: Env,
  resource: string | undefined,
): Promise<Service | undefined> {
  if (resource === undefined) return undefined;
  await ensureCatalog(env.DB);
  return serviceForResource(env, resource);
}

export async function resolveAllResources(env: Env): Promise<string[]> {
  await ensureCatalog(env.DB);
  return allResources(env);
}

export async function resolveAuthzServices(
  env: Env,
): Promise<(Service & { authz: ServiceAuthz })[]> {
  await ensureCatalog(env.DB);
  return authzServices();
}

export async function resolveAuthzOf(
  env: Env,
  serviceId: string,
): Promise<ServiceAuthz | undefined> {
  return resolveAuthzOfDb(env.DB, serviceId);
}

export async function resolveSystemRole(env: Env, roleId: string): Promise<SystemRole | undefined> {
  return resolveSystemRoleDb(env.DB, roleId);
}

export async function resolvePermissionExists(env: Env, permission: string): Promise<boolean> {
  const service = permission.slice(0, Math.max(0, permission.indexOf(':')));
  return Object.hasOwn((await resolveAuthzOf(env, service))?.permissions ?? {}, permission);
}

/** Apps whose organizations are their customers: the app itself may turn itself on for one. */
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
  return resolveServiceNameDb(env.DB, serviceId);
}

export async function resolveScopeLabel(env: Env, scope: string): Promise<string> {
  await ensureCatalog(env.DB);
  return allScopes()[scope] ?? scope;
}

export async function resolveDeletionWebhook(
  db: D1Database,
  serviceId: string,
): Promise<string | null> {
  const rec = await getService(db, serviceId);
  return rec?.enabled ? rec.deletionWebhookUrl : null;
}

export async function resolveAllScopes(env: Env): Promise<Record<string, string>> {
  await ensureCatalog(env.DB);
  return { ...allScopes() };
}

export async function resolveServiceNames(env: Env): Promise<Record<string, string>> {
  const out: Record<string, string> = { [IDENTITY.id]: IDENTITY.name };
  for (const s of await ensureCatalog(env.DB)) out[s.id] = s.name;
  return out;
}

export async function resolveAuthzOfDb(
  db: D1Database,
  serviceId: string,
): Promise<ServiceAuthz | undefined> {
  await ensureCatalog(db);
  return authzOf(serviceId);
}

export async function resolveSystemRoleDb(
  db: D1Database,
  roleId: string,
): Promise<SystemRole | undefined> {
  const service = roleId.slice(0, Math.max(0, roleId.indexOf(':')));
  return (await resolveAuthzOfDb(db, service))?.roles[roleId];
}

/** A service's name, also for one that is switched off (notices and history still name it). */
export async function resolveServiceNameDb(db: D1Database, serviceId: string): Promise<string> {
  if (serviceId === IDENTITY.id) return IDENTITY.name;
  await ensureCatalog(db);
  return serviceById(serviceId)?.name ?? (await getService(db, serviceId))?.name ?? serviceId;
}

export async function resolveIsCustomerServiceDb(
  db: D1Database,
  serviceId: string,
): Promise<boolean> {
  return (await resolveAuthzOfDb(db, serviceId))?.customers === true;
}
