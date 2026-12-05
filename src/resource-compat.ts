import { resolveAllResources, resolveServiceForResource } from './service-registry';

/**
 * Resource indicators from MCP clients that don't follow RFC 8707 exactly (DESIGN §4.41).
 *
 * MCP requires one `resource`, the server's canonical URL, on `/authorize` and `/oauth/token`.
 * Clients in the wild differ, and the library refuses all of these with `invalid_target`:
 * - several values, the server's origin beside its URL (Codex, ChatGPT);
 * - a trailing slash after the URL;
 * - none at all, with only scopes saying what the token is for.
 *
 * This maps such a request to the one registered resource it means, and leaves alone anything
 * it can't map unambiguously, so the library's error still answers. The audience is always a
 * registered resource, and only one: a token is never broader than what the client asked for.
 */

const STANDARD_SCOPES = new Set(['offline_access']);

function withoutTrailingSlash(value: string): string {
  try {
    const url = new URL(value);
    if (url.pathname.length > 1 && url.pathname.endsWith('/') && !url.search && !url.hash) {
      return value.replace(/\/+$/, '');
    }
  } catch {
    // not a URL: compared as given
  }
  return value;
}

/** The registered resource each requested value names, or undefined for none. */
function registeredFor(value: string, registered: readonly string[]): string | undefined {
  if (registered.includes(value)) return value;
  const trimmed = withoutTrailingSlash(value);
  return registered.includes(trimmed) ? trimmed : undefined;
}

/**
 * The one resource a request means, or null when it should go through unchanged: it already
 * names exactly one registered resource, names none that is registered, is ambiguous, or is an
 * OpenID Connect sign-in without a resource (its default is UserInfo).
 */
export async function intendedResource(
  env: Env,
  values: readonly string[],
  scopes: readonly string[],
): Promise<string | null> {
  const registered = await resolveAllResources(env);
  if (values.length > 0) {
    const named = [
      ...new Set(
        values.map((v) => registeredFor(v, registered)).filter((v): v is string => v !== undefined),
      ),
    ];
    if (named.length !== 1) return null;
    const [only] = named;
    return values.length === 1 && values[0] === only ? null : (only ?? null);
  }

  // No resource: the narrowest registered resource whose permissions cover every scope asked for.
  if (scopes.includes('openid')) return null;
  const wanted = scopes.filter((s) => !STANDARD_SCOPES.has(s));
  if (wanted.length === 0) return null;
  const covering: { resource: string; size: number }[] = [];
  for (const resource of registered) {
    const service = await resolveServiceForResource(env, resource);
    if (!service || service.id === 'login') continue;
    if (wanted.every((s) => Object.hasOwn(service.scopes, s))) {
      covering.push({ resource, size: Object.keys(service.scopes).length });
    }
  }
  covering.sort((a, b) => a.size - b.size);
  const [first, second] = covering;
  if (!first || (second && second.size === first.size)) return null;
  return first.resource;
}

/** The same parameters with `resource` replaced by the one resource they mean, or null. */
export async function canonicalResourceParams(
  env: Env,
  params: URLSearchParams,
): Promise<URLSearchParams | null> {
  const values = params.getAll('resource');
  const scopes = (params.get('scope') ?? '').split(' ').filter(Boolean);
  const resource = await intendedResource(env, values, scopes);
  if (resource === null) return null;
  const rewritten = new URLSearchParams(params);
  rewritten.delete('resource');
  rewritten.set('resource', resource);
  return rewritten;
}

/** A token request whose form `resource` values name one registered resource only. */
export async function withCanonicalTokenResource(env: Env, request: Request): Promise<Request> {
  if (!(request.headers.get('Content-Type') ?? '').includes('application/x-www-form-urlencoded')) {
    return request;
  }
  const body = new TextDecoder().decode(await request.clone().arrayBuffer());
  const params = new URLSearchParams(body);
  const values = params.getAll('resource');
  // At the token endpoint the grant already fixes the audience: only fix values that were sent.
  if (values.length === 0) return request;
  const resource = await intendedResource(env, values, []);
  if (resource === null) return request;
  params.delete('resource');
  params.set('resource', resource);
  return new Request(request, { body: params.toString() });
}
