import type { Hono } from 'hono';
import type { Deps } from '../app';
import { clientIp, type AppContext, type AppEnv } from '../http';
import { authenticate } from '../introspection';
import { resolveAuthzOf, resolveServiceForResource } from '../service-registry';
import {
  AuthzError,
  check,
  subjectsWith,
  type Context,
  type Resource,
  type Subject,
} from './engine';
import { serviceOf } from './types';

/**
 * The authorization API over HTTP, OpenID AuthZEN Authorization API 1.0 (DESIGN §4.34, phase 13e),
 * for apps that can't use a Service Binding. Off until the owner turns it on (/admin/apps).
 *
 * - Authenticated like introspection: HTTP Basic with a resource server's ID and secret
 *   (/admin/apps). A resource server asks only about its own service's permissions.
 * - `action.name` is a permission (`emanet:cases.write`).
 * - The organization: `resource` of type `organization` (its `id`), or `resource.properties
 *   .organization` for one of its objects (`{ "type": "case", "id": "42", "properties":
 *   { "organization": "org_…" } }`). `{ "type": "platform", "id": "2earl" }` asks about staff.
 * - `context`: `scopes`, `aal2At`, `ip`, as for the Service Binding.
 * - A deny is `200 { "decision": false }`; malformed requests are 400.
 */

const JSON_HEADERS = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
const ORG = /^org_[A-Za-z0-9_-]{1,60}$/;
const ID = /^[A-Za-z0-9_.:@-]{1,100}$/;

export async function authzenEnabled(db: D1Database): Promise<boolean> {
  const row = await db
    .prepare("SELECT value FROM settings WHERE key = 'authzen_http'")
    .first<{ value: string }>();
  return row?.value === 'on';
}

export async function setAuthzenEnabled(db: D1Database, now: number, on: boolean) {
  await db
    .prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES ('authzen_http', ?, ?)
       ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    )
    .bind(on ? 'on' : 'off', now)
    .run();
}

class Bad extends Error {}

type Entity = {
  type?: unknown;
  id?: unknown;
  name?: unknown;
  properties?: Record<string, unknown>;
};

function subjectOf(raw: unknown): Subject {
  const s = raw as Entity | undefined;
  if (
    (s?.type !== 'user' && s?.type !== 'service_account') ||
    typeof s.id !== 'string' ||
    !ID.test(s.id)
  ) {
    throw new Bad('subject must be { type: "user" | "service_account", id }');
  }
  return { type: s.type, id: s.id };
}

async function actionOf(env: Env, raw: unknown, service: string): Promise<string> {
  const name = (raw as Entity | undefined)?.name;
  if (typeof name !== 'string') throw new Bad('action must be { name }');
  if (serviceOf(name) !== service)
    throw new Bad('action.name must be a permission of your service');
  const authz = await resolveAuthzOf(env, service);
  if (!Object.hasOwn(authz?.permissions ?? {}, name)) throw new Bad('unknown permission');
  return name;
}

/** The organization (null: across 2earl) and, for one of its objects, the object. */
function scopeOf(raw: unknown): { orgId: string | null; resource?: Resource } {
  const r = raw as Entity | undefined;
  if (typeof r?.type !== 'string' || typeof r.id !== 'string')
    throw new Bad('resource must be { type, id }');
  if (r.type === 'platform') return { orgId: null };
  if (r.type === 'organization') {
    if (!ORG.test(r.id)) throw new Bad('an organization resource has an org_… id');
    return { orgId: r.id };
  }
  const org = r.properties?.organization;
  if (typeof org !== 'string' || !ORG.test(org)) {
    throw new Bad('resource.properties.organization must name the organization');
  }
  return { orgId: org, resource: { type: r.type, id: r.id } };
}

function contextOf(raw: unknown): Context {
  const c = (raw ?? {}) as { scopes?: unknown; aal2At?: unknown; ip?: unknown };
  const out: Context = {};
  if (
    Array.isArray(c.scopes) &&
    c.scopes.length <= 50 &&
    c.scopes.every((s) => typeof s === 'string')
  ) {
    out.scopes = c.scopes;
  }
  if (Number.isInteger(c.aal2At)) out.aal2At = c.aal2At as number;
  if (typeof c.ip === 'string' && /^[0-9a-fA-F:.]{2,45}$/.test(c.ip)) out.ip = c.ip;
  return out;
}

export function registerAuthzen(app: Hono<AppEnv>, deps: Deps): void {
  app.get('/.well-known/authzen-configuration', async (c) => {
    if (!(await authzenEnabled(c.env.DB))) return c.json({ error: 'not_found' }, 404);
    const base = c.env.ISSUER;
    return c.json(
      {
        policy_decision_point: base,
        access_evaluation_endpoint: `${base}/access/v1/evaluation`,
        access_evaluations_endpoint: `${base}/access/v1/evaluations`,
        search_subject_endpoint: `${base}/access/v1/search/subject`,
      },
      200,
      { 'Cache-Control': 'public, max-age=300' },
    );
  });

  /** The calling resource server's service, or the response to send. */
  async function caller(c: AppContext): Promise<string | Response> {
    if (!(await authzenEnabled(c.env.DB))) return c.json({ error: 'not_found' }, 404);
    const { success } = await c.env.TOKEN_RATE_LIMITER.limit({
      key: `authzen:${clientIp(c) ?? 'unknown'}`,
    });
    if (!success) return c.text('Too many requests', 429);
    const server = await authenticate(c, deps.now());
    if (!server) {
      return c.text('Unauthorized', 401, {
        'WWW-Authenticate': `Basic realm="${new URL(c.env.ISSUER).host}"`,
      });
    }
    const service = (await resolveServiceForResource(c.env, server.resource))?.id;
    if (!service || !(await resolveAuthzOf(c.env, service)))
      return c.text('This resource server has no permissions', 403);
    return service;
  }

  async function evaluate(c: AppContext, service: string, body: Record<string, unknown>) {
    const { orgId, resource } = scopeOf(body.resource);
    return check(c.env, {
      subject: subjectOf(body.subject),
      action: await actionOf(c.env, body.action, service),
      orgId,
      ...(resource ? { resource } : {}),
      context: contextOf(body.context),
    });
  }

  const read = async (c: AppContext) =>
    (await c.req.json().catch(() => null)) as Record<string, unknown> | null;

  app.post('/access/v1/evaluation', async (c) => {
    const service = await caller(c);
    if (service instanceof Response) return service;
    const body = await read(c);
    if (!body) return c.text('Bad Request', 400);
    try {
      return c.json({ decision: await evaluate(c, service, body) }, 200, JSON_HEADERS);
    } catch (error) {
      if (error instanceof Bad || error instanceof AuthzError) return c.text(error.message, 400);
      throw error;
    }
  });

  app.post('/access/v1/evaluations', async (c) => {
    const service = await caller(c);
    if (service instanceof Response) return service;
    const body = await read(c);
    if (!body) return c.text('Bad Request', 400);
    const list = Array.isArray(body.evaluations)
      ? (body.evaluations as Record<string, unknown>[])
      : [];
    if (list.length > 50) return c.text('At most 50 evaluations', 400);
    const semantic =
      (body.options as { evaluations_semantic?: unknown } | undefined)?.evaluations_semantic ??
      'execute_all';
    if (list.length === 0) {
      try {
        return c.json({ decision: await evaluate(c, service, body) }, 200, JSON_HEADERS);
      } catch (error) {
        if (error instanceof Bad || error instanceof AuthzError) return c.text(error.message, 400);
        throw error;
      }
    }
    const results: { decision: boolean; context?: { error: string } }[] = [];
    for (const entry of list) {
      const merged = {
        subject: entry.subject ?? body.subject,
        action: entry.action ?? body.action,
        resource: entry.resource ?? body.resource,
        context: entry.context ?? body.context,
      };
      let result: { decision: boolean; context?: { error: string } };
      try {
        result = { decision: await evaluate(c, service, merged) };
      } catch (error) {
        if (!(error instanceof Bad || error instanceof AuthzError)) throw error;
        result = { decision: false, context: { error: error.message } };
      }
      results.push(result);
      if (semantic === 'deny_on_first_deny' && !result.decision) break;
      if (semantic === 'permit_on_first_permit' && result.decision) break;
    }
    return c.json({ evaluations: results }, 200, JSON_HEADERS);
  });

  app.post('/access/v1/search/subject', async (c) => {
    const service = await caller(c);
    if (service instanceof Response) return service;
    const body = await read(c);
    if (!body) return c.text('Bad Request', 400);
    try {
      if ((body.subject as Entity | undefined)?.type !== 'user') {
        throw new Bad('subject.type must be "user"');
      }
      const action = await actionOf(c.env, body.action, service);
      const { orgId, resource } = scopeOf(body.resource);
      if (orgId === null || resource) {
        throw new Bad('search an organization: resource { type: "organization", id }');
      }
      const results = await subjectsWith(c.env, { action, orgId });
      return c.json(
        { page: { next_token: '', count: results.length, total: results.length }, results },
        200,
        JSON_HEADERS,
      );
    } catch (error) {
      if (error instanceof Bad || error instanceof AuthzError) return c.text(error.message, 400);
      throw error;
    }
  });
}
