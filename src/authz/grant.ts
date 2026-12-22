import { orgRoleCan, type OrgRole } from '../orgs';
import { resolveAuthzOf, resolveAuthzServices, resolveSystemRole } from '../service-registry';
import { effective } from './engine';
import { NEVER_ASSIGNABLE } from './login-manifest';
import { customRole, teamServiceOf, type Principal } from './store';
import { CUSTOM_ROLE_PATTERN, scopedPermissions, serviceOf } from './types';

/**
 * Who may give what (DESIGN §4.32). One place, asked by every route and the API before they
 * change roles or assignments:
 * - giving a role needs `login:access.assign`, and every permission in the role held by the
 *   person giving it, in the same organization: nobody hands out more than they have;
 * - a privileged role needs an owner;
 * - nobody gives themselves a role;
 * - defining a role needs `login:roles.manage`, and every permission in it held the same way.
 *
 * login's own permissions aren't given by roles in apps: its rules for owners, admins, auditors
 * and members stay the base roles of §4.14.
 */

export type GrantRefusal = 'not_allowed' | 'privileged' | 'self' | 'exceeds' | 'unknown_role';

async function isAssignableService(env: Env, service: string): Promise<boolean> {
  if (service === 'login') return false;
  return (await resolveAuthzServices(env)).some((s) => s.id === service);
}

async function holdsAll(
  env: Env,
  actorId: string,
  orgId: string | null,
  service: string,
  permissions: readonly string[],
): Promise<boolean> {
  const held = await effective(env, {
    subject: { type: 'user', id: actorId },
    service,
    orgId,
  });
  return permissions.every((p) => held.permissions.has(p));
}

export async function mayGrant(
  env: Env,
  actor: { userId: string; role: OrgRole },
  orgId: string,
  input: { role: string; principal: Principal },
): Promise<{ ok: true } | { ok: false; reason: GrantRefusal }> {
  if (!orgRoleCan(actor.role, 'login:access.assign')) return { ok: false, reason: 'not_allowed' };
  if (input.principal.kind === 'user' && input.principal.id === actor.userId) {
    return { ok: false, reason: 'self' };
  }
  let service: string;
  let permissions: readonly string[];
  let privileged = false;
  // Where the giver's own permissions are counted: the organization, or across 2earl in a team.
  let scope: string | null = orgId;
  if (CUSTOM_ROLE_PATTERN.test(input.role)) {
    const custom = await customRole(env.DB, orgId, input.role);
    if (!custom) return { ok: false, reason: 'unknown_role' };
    service = custom.service;
    permissions = custom.permissions;
  } else {
    // In an app's team (DESIGN §4.35), the roles given are that app's platform roles, and what
    // the giver holds is counted across 2earl.
    const team = await teamServiceOf(env.DB, orgId);
    const system = await resolveSystemRole(env, input.role);
    if (system?.assignable !== (team === null ? 'org' : 'platform')) {
      return { ok: false, reason: 'unknown_role' };
    }
    service = serviceOf(input.role);
    if (team !== null && service !== team) return { ok: false, reason: 'unknown_role' };
    permissions = system.permissions;
    privileged = system.privileged === true;
    if (team !== null) scope = null;
  }
  if (!(await isAssignableService(env, service))) return { ok: false, reason: 'unknown_role' };
  if (permissions.some((p) => NEVER_ASSIGNABLE.has(p))) return { ok: false, reason: 'privileged' };
  if (privileged && actor.role !== 'owner') return { ok: false, reason: 'privileged' };
  if (!(await holdsAll(env, actor.userId, scope, service, permissions))) {
    return { ok: false, reason: 'exceeds' };
  }
  return { ok: true };
}

/** Taking a role back: the same rules as giving it, so an admin can't remove an owner's grant. */
export const mayRevoke = mayGrant;

export async function mayDefineRole(
  env: Env,
  actor: { userId: string; role: OrgRole },
  orgId: string,
  service: string,
  permissions: readonly string[],
): Promise<{ ok: true } | { ok: false; reason: GrantRefusal }> {
  if (!orgRoleCan(actor.role, 'login:roles.manage')) return { ok: false, reason: 'not_allowed' };
  // A team gives its app's built-in platform roles only; it defines none of its own.
  if ((await teamServiceOf(env.DB, orgId)) !== null) return { ok: false, reason: 'unknown_role' };
  if (!(await isAssignableService(env, service))) {
    return { ok: false, reason: 'unknown_role' };
  }
  const manifest = await resolveAuthzOf(env, service);
  if (!manifest) return { ok: false, reason: 'unknown_role' };
  const orgAllowed = scopedPermissions(manifest, 'org');
  if (permissions.some((p) => NEVER_ASSIGNABLE.has(p) || !orgAllowed.has(p))) {
    return { ok: false, reason: 'privileged' };
  }
  if (!(await holdsAll(env, actor.userId, orgId, service, permissions))) {
    return { ok: false, reason: 'exceeds' };
  }
  return { ok: true };
}
