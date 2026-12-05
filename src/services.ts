import { LOGIN_AUTHZ } from './authz/login-manifest';
import type { ServiceAuthz, SystemRole } from './authz/types';

/**
 * The 2earl services that accept tokens from this server (DESIGN §4.8). Each declares its own
 * resource URL, its own permissions and where it receives account-deletion notices.
 *
 * The catalog lives in the database (`registered_services`, DESIGN §4.38): nothing about a
 * service is written in this code. Staff add and change services on /admin/services; each one is
 * then turned on per organization (`org_services`). This module holds the catalog as the isolate
 * last read it (`setCatalog`, called by `ensureCatalog` in service-registry.ts at the start of
 * every request, scheduled run and entrypoint call), so code that can't wait reads it here.
 *
 * A service that takes account deletions over a Service Binding still needs that binding in
 * wrangler.jsonc (`deletionBinding`); one that takes them at a webhook needs nothing deployed.
 */

export interface Service {
  /** Short, stable identifier. Every scope of the service starts with `${id}:`. */
  id: string;
  /** How the service reads on the consent page and in /admin. */
  name: string;
  /** Canonical resource URL (RFC 8707): the only audience its tokens are issued for. */
  resource(env: Env): string;
  /** Scope → what the user is agreeing to, in their words. */
  scopes: Readonly<Record<string, string>>;
  /**
   * Service Binding to the service's `AccountEvents` entrypoint: `deleteUser(userId)` when an
   * account is deleted, `exportUser(userId)` for "Download your data".
   */
  deletionBinding: string;
  /**
   * Whether the service keeps data for organizations (DESIGN §4.14). If so, deleting an
   * organization reaches its `AccountEvents.deleteOrganization(orgId)` too, like account deletion.
   */
  organizationEvents?: boolean;
  /**
   * Whether the resource checks DPoP proofs (DESIGN §4.15). Only then are its access tokens bound
   * to the client's key; for any other resource a client with a proof gets a bearer token
   * (`token_type: bearer`, RFC 9449 §5), and its refresh token is bound all the same.
   */
  dpop?: boolean;
  /**
   * Only the service's team may use it (DESIGN §4.57): the members of its app team and the 2earl
   * owner. Nobody else can sign in to it or give an app its permissions (src/team-only.ts).
   */
  teamOnly?: boolean;
  /**
   * Anyone may use the service, but its staff side is only for its team (DESIGN §4.58): what
   * 2earl staff roles and roles given across 2earl would carry counts only for members of its
   * app team and the 2earl owner, and a scope that carries nothing else is refused to the rest.
   */
  staffTeamOnly?: boolean;
  /**
   * Narrower addresses of the same service, each its own resource with a subset of its scopes.
   * The MCP gateway serves every 2earl service at `/mcp` and each one alone at `/<service>`
   * (2earl/mcp docs/DESIGN.md §3): a token for one address is useless at another.
   */
  endpoints?: readonly { name: string; resource(env: Env): string; scopes: readonly string[] }[];
  /**
   * The service's permissions and system roles (DESIGN §4.32), for services whose data people
   * share and that ask login what someone may do. Services without one aren't in the
   * authorization API.
   */
  authz?: ServiceAuthz;
  /**
   * Scopes only some clients may ask for (DESIGN §4.32, phase 13c): an app's own sign-in scope is
   * for that app, not for any app that knows its name. Scope → the client IDs allowed. Scopes
   * not listed: any client, after the person's consent.
   */
  firstPartyClients?: Readonly<Record<string, (env: Env) => readonly string[]>>;
}

/**
 * login itself, as an OpenID Connect provider (DESIGN §4.11): "Sign in with 2earl" for any site
 * or app. Not a 2earl service: no data of its own to delete or export, so it is not in
 * the catalog: the one service this code defines. Its resource is the UserInfo endpoint, the one place its tokens are accepted, and it
 * is the default audience when an OpenID Connect client sends no `resource`.
 */
export const IDENTITY: Service = {
  id: 'login',
  name: 'Your 2earl account',
  resource: (env) => `${env.ISSUER}/userinfo`,
  scopes: {
    openid: 'Sign you in with your 2earl account, with an ID only this app gets',
    profile: 'See your name',
    email: 'See your email address',
    organizations: 'See which organizations you belong to, and your role in each',
  },
  deletionBinding: '',
  // /userinfo checks proofs (src/token-check.ts).
  dpop: true,
  // login's own rules for organizations and staff (DESIGN §4.32).
  authz: LOGIN_AUTHZ,
};

// ---- The catalog as this isolate last read it ----------------------------------------------------

let catalog: readonly Service[] | null = null;

/** Whether this isolate has read the catalog at least once. */
export function catalogLoaded(): boolean {
  return catalog !== null;
}

/** Replaces the catalog (service-registry.ts `ensureCatalog`, after reading the database). */
export function setCatalog(services: readonly Service[] | null): void {
  catalog = services;
}

/**
 * Every 2earl service that is switched on, in the order they were registered. Throws when the
 * catalog was never read in this isolate: a caller forgot `ensureCatalog`, and answering "no
 * services" instead would quietly refuse every token.
 */
export function services(): readonly Service[] {
  if (catalog === null) throw new Error('service catalog not loaded: await ensureCatalog first');
  return catalog;
}

/** Every scope of every service, with its consent wording. */
export function allScopes(): Readonly<Record<string, string>> {
  return Object.assign(
    {},
    IDENTITY.scopes,
    ...services().map((service) => service.scopes),
  ) as Record<string, string>;
}

/** A service seen as one of its narrower endpoints: named and scoped as that endpoint. */
function asEndpoint(
  service: Service,
  endpoint: NonNullable<Service['endpoints']>[number],
): Service {
  return {
    id: service.id,
    name: endpoint.name,
    resource: (e: Env) => endpoint.resource(e),
    scopes: Object.fromEntries(
      endpoint.scopes.map((scope) => [scope, service.scopes[scope] ?? scope]),
    ),
    deletionBinding: service.deletionBinding,
    ...(service.dpop ? { dpop: true } : {}),
    ...(service.teamOnly ? { teamOnly: true } : {}),
    ...(service.staffTeamOnly ? { staffTeamOnly: true } : {}),
    ...(service.authz ? { authz: service.authz } : {}),
    ...(service.firstPartyClients ? { firstPartyClients: service.firstPartyClients } : {}),
  };
}

/**
 * The service a resource belongs to. For one of its narrower endpoints: the same service, named
 * and scoped as that endpoint, so consent offers and tokens carry only the endpoint's scopes.
 */
export function serviceForResource(env: Env, resource: string | undefined): Service | undefined {
  if (resource === undefined) return undefined;
  if (resource === IDENTITY.resource(env)) return IDENTITY;
  for (const service of services()) {
    if (service.resource(env) === resource) return service;
    const endpoint = service.endpoints?.find((e) => e.resource(env) === resource);
    if (endpoint) return asEndpoint(service, endpoint);
  }
  return undefined;
}

/** Every resource tokens may be issued for: each service's, and each of its endpoints'. */
export function allResources(env: Env): string[] {
  return [
    ...services().flatMap((s) => [
      s.resource(env),
      ...(s.endpoints ?? []).map((e) => e.resource(env)),
    ]),
    IDENTITY.resource(env),
  ];
}

export function serviceById(id: string): Service | undefined {
  return services().find((s) => s.id === id);
}

/** Plain-language label for a scope; unknown scopes are shown as they are. */
export function scopeLabel(scope: string): string {
  return allScopes()[scope] ?? scope;
}

/** Only the scopes that belong to `service`: a token for one service never carries another's. */
export function scopesFor(service: Service, scopes: readonly string[]): string[] {
  return scopes.filter((scope) => Object.hasOwn(service.scopes, scope));
}

// ---- Authorization (DESIGN §4.32) ---------------------------------------------------------------

/** The services in the authorization API: login itself, and every service with a manifest. */
export function authzServices(): (Service & { authz: ServiceAuthz })[] {
  return [IDENTITY, ...services()].filter(
    (s): s is Service & { authz: ServiceAuthz } => s.authz !== undefined,
  );
}

/** A service's manifest by its ID, or undefined if it has none. */
export function authzOf(serviceId: string): ServiceAuthz | undefined {
  return authzServices().find((s) => s.id === serviceId)?.authz;
}

/** A system role by its full ID (`<service>:<name>`). */
export function systemRole(roleId: string): SystemRole | undefined {
  const service = roleId.slice(0, Math.max(0, roleId.indexOf(':')));
  return authzOf(service)?.roles[roleId];
}

/** Whether a service declares this permission. */
export function permissionExists(permission: string): boolean {
  const service = permission.slice(0, Math.max(0, permission.indexOf(':')));
  return Object.hasOwn(authzOf(service)?.permissions ?? {}, permission);
}
