import { WorkerEntrypoint } from 'cloudflare:workers';
import { loadConfig } from '../config';
import { resolveAuthzOf, resolveService } from '../service-registry';
import {
  check,
  effective,
  explainCheck,
  subjectsWith,
  type CheckExplanation,
  type Context,
  type Resource,
  type Subject,
} from './engine';
import { serviceOf } from './types';
import { evaluateIamDecision, type IamEvaluation } from './iam';
import { customersOf, enrol } from '../customers';
import { audit } from '../audit';

/**
 * The authorization API for 2earl's apps (DESIGN §4.34): what a person may do, read live. A named
 * entrypoint for Service Bindings only; the public Internet can't reach it. Each app binds it
 * with its own service ID as props, and may only ask about that service's permissions:
 *
 * ```jsonc
 * { "binding": "AUTHZ", "service": "login", "entrypoint": "Authorization",
 *   "props": { "service": "emanet" } }
 * ```
 *
 * Shaped like the OpenID AuthZEN Authorization API 1.0 (subject, action, resource, context).
 * Wrong questions throw (an unknown permission, another service's permission, malformed input),
 * so a misconfigured app fails loudly instead of quietly denying everyone. See AUTHORIZATION.md.
 */

export interface AuthorizationProps {
  service: string;
}

export interface CheckQuery {
  subject: Subject;
  action: string;
  /** The organization the question is about; omit for 2earl-wide (staff) permissions. */
  orgId?: string | null;
  resource?: Resource;
  context?: CallerContext;
}

/** What an app may tell login about the request: the token's scopes. */
export interface CallerContext {
  scopes?: readonly string[];
  /** The token's `props.aal2At`, for roles that need a recent second factor. */
  aal2At?: number | null;
  /** The request's address (`CF-Connecting-IP`), for roles limited to networks. */
  ip?: string | null;
}

const MAX_EVALUATIONS = 50;
const ID = /^[A-Za-z0-9_.:@-]{1,100}$/;
const ORG_ID = /^org_[A-Za-z0-9_-]{1,60}$/;
const SCOPE = /^[\x21-\x7e]{1,200}$/;

class BadQuery extends Error {
  override name = 'AuthorizationQueryError';
}

function subjectOf(raw: unknown): Subject {
  const s = raw as Partial<Subject> | null;
  if (
    !s ||
    (s.type !== 'user' && s.type !== 'service_account') ||
    typeof s.id !== 'string' ||
    !ID.test(s.id)
  ) {
    throw new BadQuery('subject must be { type: "user" | "service_account", id }');
  }
  return { type: s.type, id: s.id };
}

function orgOf(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string' || !ORG_ID.test(raw)) throw new BadQuery('orgId must be an org_… ID');
  return raw;
}

function resourceOf(raw: unknown): Resource | undefined {
  if (raw === undefined || raw === null) return undefined;
  const r = raw as Partial<Resource>;
  if (typeof r.type !== 'string' || typeof r.id !== 'string') {
    throw new BadQuery('resource must be { type, id }');
  }
  return { type: r.type, id: r.id };
}

/** Only the token's scopes, its second-factor time and the address cross over. */
function contextOf(raw: unknown): Context | undefined {
  if (raw === undefined || raw === null) return undefined;
  const { scopes, aal2At, ip } = raw as CallerContext;
  const context: Context = {};
  if (scopes !== undefined) {
    if (
      !Array.isArray(scopes) ||
      scopes.length > 50 ||
      !scopes.every((s) => SCOPE.test(String(s)))
    ) {
      throw new BadQuery('context.scopes must be a list of up to 50 scopes');
    }
    context.scopes = scopes.map(String);
  }
  if (aal2At !== undefined && aal2At !== null) {
    if (!Number.isInteger(aal2At) || aal2At < 0) {
      throw new BadQuery('context.aal2At must be Unix seconds or null');
    }
    context.aal2At = aal2At;
  }
  if (ip !== undefined && ip !== null) {
    if (typeof ip !== 'string' || !/^[0-9a-fA-F:.]{2,45}$/.test(ip)) {
      throw new BadQuery('context.ip must be an IP address');
    }
    context.ip = ip;
  }
  return context;
}

export class Authorization extends WorkerEntrypoint<Env, AuthorizationProps> {
  /** The calling app's service, from its binding's props. */
  private async caller(requireAuthz = true): Promise<string> {
    await loadConfig(this.env.DB);
    const service = (this.ctx.props as Partial<AuthorizationProps> | undefined)?.service;
    const resolved =
      typeof service === 'string' ? await resolveService(this.env, service) : undefined;
    if (!resolved || (requireAuthz && !resolved.authz)) {
      throw new BadQuery('bind Authorization with props: { service: "<your service ID>" }');
    }
    return resolved.id;
  }

  private async ownAction(action: unknown): Promise<string> {
    if (typeof action !== 'string') throw new BadQuery('action must be a permission');
    const caller = await this.caller(true);
    if (serviceOf(action) !== caller) {
      throw new BadQuery(`${caller} may only ask about its own permissions`);
    }
    return action;
  }

  /** One decision. */
  async check(query: CheckQuery): Promise<{ decision: boolean }> {
    const context = contextOf(query.context);
    const resource = resourceOf(query.resource);
    const decision = await check(this.env, {
      subject: subjectOf(query.subject),
      action: await this.ownAction(query.action),
      orgId: orgOf(query.orgId),
      ...(resource ? { resource } : {}),
      ...(context ? { context } : {}),
    });
    return { decision };
  }

  /** Several decisions for one subject, in order; at most 50. */
  async checkMany(query: {
    subject: Subject;
    orgId?: string | null;
    evaluations: { action: string; resource?: Resource }[];
    context?: CallerContext;
  }): Promise<{ decision: boolean }[]> {
    if (!Array.isArray(query.evaluations) || query.evaluations.length > MAX_EVALUATIONS) {
      throw new BadQuery(`evaluations must be a list of up to ${String(MAX_EVALUATIONS)}`);
    }
    const subject = subjectOf(query.subject);
    const orgId = orgOf(query.orgId);
    const context = contextOf(query.context);
    const actions = await Promise.all(
      query.evaluations.map(async (e) => ({
        action: await this.ownAction(e.action),
        resource: resourceOf(e.resource),
      })),
    );
    return Promise.all(
      actions.map(async ({ action, resource }) => ({
        decision: await check(this.env, {
          subject,
          action,
          orgId,
          ...(resource ? { resource } : {}),
          ...(context ? { context } : {}),
        }),
      })),
    );
  }

  /** Evaluates a decision and explains which RBAC roles or IAM policies allowed/denied it. */
  async explain(query: CheckQuery): Promise<CheckExplanation> {
    const action = await this.ownAction(query.action);
    const resource = resourceOf(query.resource);
    const context = contextOf(query.context);
    return explainCheck(this.env, {
      subject: subjectOf(query.subject),
      action,
      orgId: orgOf(query.orgId),
      ...(resource ? { resource } : {}),
      ...(context ? { context } : {}),
    });
  }

  /** Evaluates IAM policies & boundaries for any service action (including mcp / promptshare). */
  async checkIam(query: CheckQuery): Promise<IamEvaluation> {
    const caller = await this.caller(false);
    if (typeof query.action !== 'string' || !query.action.startsWith(`${caller}:`)) {
      throw new BadQuery(`action must belong to ${caller}`);
    }
    const resource = resourceOf(query.resource);
    const context = contextOf(query.context);
    const key = resource ? `${resource.type}:${resource.id}` : '*';
    return evaluateIamDecision(this.env.DB, {
      subject: subjectOf(query.subject),
      orgId: orgOf(query.orgId),
      action: query.action,
      resourceKey: key,
      context: {
        now: context?.now ?? Math.floor(Date.now() / 1000),
        aal2At: context?.aal2At ?? null,
        ip: context?.ip ?? null,
      },
    });
  }

  /**
   * Everything the subject may do in the calling service, in one organization or (without
   * `orgId`) across 2earl: what a page needs to decide what to show. `scoped` lists permissions
   * held only for some resources.
   */
  async permissionsOf(query: {
    subject: Subject;
    orgId?: string | null;
    context?: CallerContext;
  }): Promise<{
    permissions: string[];
    scoped: Record<string, string[]>;
    roles: string[];
    baseRole: string | null;
  }> {
    const context = contextOf(query.context);
    const found = await effective(this.env, {
      subject: subjectOf(query.subject),
      service: await this.caller(true),
      orgId: orgOf(query.orgId),
      ...(context ? { context } : {}),
    });
    return {
      permissions: [...found.permissions].sort(),
      scoped: Object.fromEntries(
        [...found.scoped].map(([permission, resources]) => [permission, [...resources].sort()]),
      ),
      roles: found.roles,
      baseRole: found.baseRole,
    };
  }

  /** Who in an organization holds a permission for all of its resources; up to 1,000. */
  async subjectsWith(query: { action: string; orgId: string }): Promise<Subject[]> {
    const orgId = orgOf(query.orgId);
    if (orgId === null) throw new BadQuery('orgId is required');
    return subjectsWith(this.env, { action: await this.ownAction(query.action), orgId });
  }

  /**
   * Whether an organization is the calling app's customer (DESIGN §4.35): its enrolment status,
   * or null when it isn't enrolled. An organization 2earl suspended reads as suspended.
   */
  async customer(query: {
    orgId: string;
  }): Promise<{ status: 'active' | 'suspended'; name: string; since: number } | null> {
    const orgId = orgOf(query.orgId);
    if (orgId === null) throw new BadQuery('orgId is required');
    const row = await this.env.DB.prepare(
      `SELECT s.status, o.status AS org_status, o.name, s.enrolled_at FROM org_services s
       JOIN organizations o ON o.id = s.org_id WHERE s.org_id = ? AND s.service = ?`,
    )
      .bind(orgId, await this.caller(true))
      .first<{
        status: 'active' | 'suspended';
        org_status: string;
        name: string;
        enrolled_at: number;
      }>();
    if (!row) return null;
    return {
      status: row.status === 'active' && row.org_status === 'active' ? 'active' : 'suspended',
      name: row.name,
      since: row.enrolled_at,
    };
  }

  /**
   * Turns the calling app on for an organization from the app's own back office (DESIGN §4.35):
   * when Merkez approves a company, say. `by` must hold the app's `enrolPermission` across 2earl,
   * read live. An organization already enrolled keeps its state: a suspension isn't lifted here.
   */
  async enrol(query: {
    orgId: string;
    by: string;
  }): Promise<{ status: 'active' | 'suspended'; enrolled: boolean }> {
    const service = await this.caller(true);
    const orgId = orgOf(query.orgId);
    if (orgId === null) throw new BadQuery('orgId is required');
    if (typeof query.by !== 'string' || query.by.length === 0 || query.by.length > 100) {
      throw new BadQuery('by must be the user who decided');
    }
    const permission = (await resolveAuthzOf(this.env, service))?.enrolPermission;
    if (!permission) throw new BadQuery(`${service} is enrolled on /admin only`);
    const held = await effective(this.env, {
      subject: { type: 'user', id: query.by },
      service,
      orgId: null,
    });
    if (!held.permissions.has(permission)) throw new BadQuery(`by doesn’t hold ${permission}`);
    const now = Math.floor(Date.now() / 1000);
    const result = await enrol(this.env.DB, now, orgId, service, query.by);
    if (result.ok) {
      await audit(this.env.DB, now, 'admin.org_app_enrolled', {
        actorUserId: query.by,
        detail: { org: orgId, service, via: 'app' },
      });
      return { status: 'active', enrolled: true };
    }
    if (result.reason !== 'enrolled') throw new BadQuery('not a customer organization');
    const current = await this.customer({ orgId });
    return { status: current?.status ?? 'suspended', enrolled: false };
  }

  /** The calling app's customer organizations, by name; up to 1,000. */
  async customers(): Promise<{ orgId: string; name: string; status: 'active' | 'suspended' }[]> {
    return (await customersOf(this.env.DB, await this.caller(true))).map((c) => ({
      orgId: c.orgId,
      name: c.name,
      status: c.status === 'active' && c.orgActive ? 'active' : 'suspended',
    }));
  }
}
