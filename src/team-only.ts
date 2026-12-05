import { staffRoleOf } from './staff';
import { resolveAllServices } from './service-registry';
import type { Service } from './services';

/**
 * Services only their team may use (DESIGN §4.58). A service marked `teamOnly` in the catalog is
 * for the members of its app team (the internal organization of §4.35) and the 2earl owner, and
 * for nobody else: no other account can sign in to it or give an app its permissions.
 *
 * A service marked `staffTeamOnly` is for everyone, but its staff side (Emanet Merkez, the KYC
 * back office) is for its team alone: `staffScopes` are refused to anyone else here, and the
 * permission engine gives its staff roles to nobody else (src/authz/engine.ts).
 *
 * The same holds for its permissions on the MCP gateway. A gateway permission is named
 * `mcp:<service>.<permission>`, so a scope whose second part is the ID of a team-only service is
 * that service's too.
 */

/** Whether the account is on the service's team: a member of its active team, or the owner. */
export async function onTeam(env: Env, userId: string, serviceId: string): Promise<boolean> {
  if ((await staffRoleOf(env, userId)) === 'owner') return true;
  const member = await env.DB.prepare(
    `SELECT 1 AS ok FROM organizations o
     JOIN org_members m ON m.org_id = o.id AND m.user_id = ?2
     WHERE o.kind = 'internal' AND o.internal_service = ?1 AND o.status = 'active'`,
  )
    .bind(serviceId, userId)
    .first();
  return member !== null;
}

/** `mcp:books.read` → `books`: the service a gateway-style scope belongs to, if it names one. */
function serviceInScope(scope: string): string | null {
  return /^[a-z][a-z0-9-]*:([a-z][a-z0-9-]*)\./.exec(scope)?.[1] ?? null;
}

/**
 * The scopes of a service that are its staff side: each carries only permissions that no
 * organization role has, so only someone holding the service's roles across 2earl could use it
 * (`emanet:control`, the sign-in of Emanet Merkez). A scope that carries everything (`'*'`) or
 * nothing is not one: customers sign in with it too.
 */
export function staffScopes(service: Service): string[] {
  const authz = service.authz;
  if (!authz) return [];
  const ofOrganizations = new Set<string>();
  const ofStaff = new Set<string>();
  for (const role of Object.values(authz.roles)) {
    for (const permission of role.permissions) {
      (role.assignable === 'org' ? ofOrganizations : ofStaff).add(permission);
    }
  }
  return Object.entries(authz.scopeGrants)
    .filter(
      ([scope, grants]) =>
        Object.hasOwn(service.scopes, scope) &&
        grants !== '*' &&
        grants.length > 0 &&
        grants.every((p) => ofStaff.has(p) && !ofOrganizations.has(p)),
    )
    .map(([scope]) => scope);
}

export interface TeamOnlyResult {
  /** Scopes this account may not have, because their service is only for its team. */
  blocked: string[];
  /** The team-only service that blocks them (the first, for the message). */
  service: Service | null;
}

/**
 * Which of the requested scopes the account may not have. `service` is the one the request's
 * resource belongs to; if it is team-only and the account is not on its team, all of them.
 */
export async function teamOnlyBlocked(
  env: Env,
  userId: string,
  service: Service,
  scopes: readonly string[],
): Promise<TeamOnlyResult> {
  if (service.teamOnly && !(await onTeam(env, userId, service.id))) {
    return { blocked: [...scopes], service };
  }
  // Its staff side only: the scopes that carry nothing but staff permissions.
  if (service.staffTeamOnly) {
    const staffSide = new Set(staffScopes(service));
    const asked = scopes.filter((scope) => staffSide.has(scope));
    if (asked.length > 0 && !(await onTeam(env, userId, service.id))) {
      return { blocked: asked, service };
    }
  }
  const teamOnly = (await resolveAllServices(env)).filter((s) => s.teamOnly && s.id !== service.id);
  if (teamOnly.length === 0) return { blocked: [], service: null };
  const allowed = new Map<string, boolean>();
  const blocked: string[] = [];
  let first: Service | null = null;
  for (const scope of scopes) {
    const owner = teamOnly.find((s) => s.id === serviceInScope(scope));
    if (!owner) continue;
    let ok = allowed.get(owner.id);
    if (ok === undefined) {
      ok = await onTeam(env, userId, owner.id);
      allowed.set(owner.id, ok);
    }
    if (!ok) {
      blocked.push(scope);
      first ??= owner;
    }
  }
  return { blocked, service: first };
}
