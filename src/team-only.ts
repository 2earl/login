import { staffRoleOf } from './staff';
import { resolveAllServices } from './service-registry';
import type { Service } from './services';

/**
 * Services only their team may use (DESIGN §4.57). A service marked `teamOnly` in the catalog is
 * for the members of its app team (the internal organization of §4.35) and the 2earl owner, and
 * for nobody else: no other account can sign in to it or give an app its permissions.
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
