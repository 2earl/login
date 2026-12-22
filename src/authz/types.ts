/**
 * The authorization model's vocabulary (DESIGN §4.32). Each service that keeps data people share
 * declares its permissions and system roles here, in code: a permission means nothing without the
 * code that enforces it, so both ship in the same change.
 *
 * Names:
 * - a permission is `<service>:<object>.<action>`, e.g. `emanet:cases.write`;
 * - a system role is `<service>:<name>`, e.g. `emanet:partner_admin`, with no dot;
 * - a custom role (an organization's own, phase 13b) is `rol_…`.
 */

/** An organization member's base role (DESIGN §4.14). */
export type BaseOrgRole = 'owner' | 'admin' | 'auditor' | 'member';
/** A 2earl staff member's base role (DESIGN §4.29). */
export type BaseStaffRole = 'owner' | 'admin' | 'support';

export interface SystemRole {
  /** How the role reads on pages, in English; the Turkish is in the catalog. */
  name: string;
  /** Permissions of the same service. */
  permissions: readonly string[];
  /** Where it can be held: in one organization, or across 2earl (staff). */
  assignable: 'org' | 'platform';
  /** Only owners may give it, and giving it alerts the owners (DESIGN §4.27). */
  privileged?: boolean;
}

export interface ServiceAuthz {
  /** Permission → what it lets someone do, in English; the Turkish is in the catalog. */
  permissions: Readonly<Record<string, string>>;
  /** System roles, keyed by their full ID (`<service>:<name>`). */
  roles: Readonly<Record<string, SystemRole>>;
  /** The system role each organization base role implies in this service. Unlisted: none. */
  orgDefaults?: Readonly<Partial<Record<BaseOrgRole, string>>>;
  /** The system role each staff base role implies, at platform scope. Unlisted: none. */
  staffDefaults?: Readonly<Partial<Record<BaseStaffRole, string>>>;
  /** Pairs of roles one principal may not hold together in one scope (separation of duties). */
  exclusive?: readonly (readonly [string, string])[];
  /**
   * OAuth scope → the permissions a token with it can use. A scope that isn't listed carries
   * none; `'*'` carries every permission. Effective access is always scopes ∩ permissions.
   */
  scopeGrants: Readonly<Record<string, readonly string[] | '*'>>;
  /** Kinds of the service's own objects a role can be given for one of (`case`, `branch`). */
  resourceTypes?: readonly string[];
  /**
   * The organization role 2earl staff hold while an owner lets them help (support access,
   * phase 13e). None: staff can't be let in to this service.
   */
  supportRole?: string;
  /**
   * Organizations are this app's customers (DESIGN §4.35): one holds the app's permissions only
   * while 2earl has enrolled it (`org_services`). Unset: every organization may use the app.
   */
  customers?: true;
  /**
   * Who may turn the app on for an organization from the app's own back office (DESIGN §4.35):
   * someone holding this permission across 2earl. Unset: only on /admin.
   */
  enrolPermission?: string;
  /**
   * An organization the app creates through OrganizationProvisioning.create (its own staff's
   * invitation) is its customer at once. Unset: it waits for the app's approval (`enrol`) or
   * /admin. Self-service sign-up (`createSelfService`) always makes a customer of the app.
   */
  enrolOnInvite?: true;
  /**
   * Customers may sign up at the app by themselves (DESIGN §4.35; owner, 2026-11-28: KYC
   * customers register and choose a plan): the app makes the organization with the signed-in
   * account as its owner and is turned on for it, without an invitation or 2earl staff. Unset:
   * organizations for this app come by invitation or from /admin only.
   */
  selfService?: true;
  /**
   * The app's team (an internal organization, DESIGN §4.35): the platform role each of its base
   * roles implies across 2earl. Unlisted: none, until a role is given in the team.
   */
  teamDefaults?: Readonly<Partial<Record<BaseOrgRole, string>>>;
}

export const PERMISSION_PATTERN = /^[a-z][a-z0-9-]*:[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
export const SYSTEM_ROLE_PATTERN = /^[a-z][a-z0-9-]*:[a-z][a-z0-9_]*$/;
export const CUSTOM_ROLE_PATTERN = /^rol_[A-Za-z0-9_-]{8,40}$/;

/** The service a permission or system role belongs to: the part before the first colon. */
export function serviceOf(name: string): string {
  const colon = name.indexOf(':');
  return colon > 0 ? name.slice(0, colon) : '';
}

/**
 * Permissions that belong to at least one system role of the given scope ('org' or 'platform').
 * Keeps platform/staff-only permissions (e.g. Emanet Merkez) out of customer organizations'
 * custom roles, IAM allow policies, and UI pickers.
 */
export function scopedPermissions(manifest: ServiceAuthz, scope: 'org' | 'platform'): Set<string> {
  const allowed = new Set<string>();
  for (const role of Object.values(manifest.roles)) {
    if (role.assignable !== scope) continue;
    for (const permission of role.permissions) {
      if (Object.hasOwn(manifest.permissions, permission)) allowed.add(permission);
    }
  }
  return allowed;
}
