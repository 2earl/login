import type { AuditEvent } from './audit';
import {
  DEAD_AFTER_SECONDS,
  accountEventsBinding,
  nextAttempt,
  postServiceWebhook,
} from './deletion-notices';
import { resolveDeletionWebhook, resolveService } from './service-registry';

/**
 * Account events to services (DESIGN §4.51). A service subscribes, on /admin/services, to groups
 * of events; login then tells it what happened to accounts, memberships and organizations:
 *
 * | Group | Events | Who hears |
 * |---|---|---|
 * | user | user.created, user.suspended, user.reactivated | every subscribed service |
 * | membership | membership.added, membership.role_changed, membership.removed | services the organization uses |
 * | organization | organization.created, .updated, .suspended, .reactivated, .deletion_scheduled, .restored, .service_enabled, .service_disabled | services the organization uses (and a service hearing about itself) |
 *
 * Events carry IDs only (account, organization, role, service), never names or addresses. They
 * come from the security log as it is written (`audit`), so every way a change can happen (pages,
 * APIs, SCIM, the cron) is covered by one hook. Delivery is like deletion notices: the service's
 * binding (`accountEvent`) or its signed webhook, due ones first, with backoff, given up after two
 * weeks. Account deletion has its own mandatory notices (§4.45).
 */

export type EventGroup = 'user' | 'membership' | 'organization';
export const EVENT_GROUPS: readonly EventGroup[] = ['user', 'membership', 'organization'];

interface Mapped {
  type: string;
  group: EventGroup;
  data: Record<string, string | null>;
  /** The organization it is about: only services it uses hear it. */
  org: string | null;
  /** A service the event is about: that service hears it too. */
  service?: string | null;
}

const str = (v: unknown) => (typeof v === 'string' && v ? v : null);

/** The account event a security-log entry means, if any. */
export function mapAuditEvent(
  event: AuditEvent,
  actor: string | null,
  detail: Record<string, unknown>,
): Mapped | null {
  const org = str(detail.org);
  const target = str(detail.target);
  const user = (data: Record<string, string | null>, type: string): Mapped => ({
    type,
    group: 'user',
    data,
    org: null,
  });
  const member = (type: string, who: string | null, role: string | null = null): Mapped | null =>
    org && who
      ? {
          type,
          group: 'membership',
          data: { organization: org, user: who, ...(role ? { role } : {}) },
          org,
        }
      : null;
  const organization = (type: string, extra: Record<string, string | null> = {}): Mapped | null =>
    org ? { type, group: 'organization', data: { organization: org, ...extra }, org } : null;
  switch (event) {
    case 'user.created':
      return actor ? user({ user: actor }, 'user.created') : null;
    case 'admin.user_suspended':
    case 'org.account_deactivated':
    case 'scim.account_deactivated':
      return target ? user({ user: target, by: org ?? 'staff' }, 'user.suspended') : null;
    case 'admin.user_reactivated':
    case 'org.account_reactivated':
    case 'scim.account_reactivated':
      return target ? user({ user: target, by: org ?? 'staff' }, 'user.reactivated') : null;
    case 'org.joined':
      return member('membership.added', actor, str(detail.role));
    case 'org.role_changed':
      return member('membership.role_changed', target, str(detail.role));
    case 'org.member_removed':
      return member('membership.removed', target);
    case 'org.left':
      return member('membership.removed', actor);
    case 'org.created':
      return organization('organization.created');
    case 'org.renamed':
      return organization('organization.updated');
    case 'admin.org_suspended':
      return organization('organization.suspended');
    case 'admin.org_reactivated':
      return organization('organization.reactivated');
    case 'admin.org_deleted':
    case 'org.deleted':
      return organization('organization.deletion_scheduled');
    case 'org.restored':
      return organization('organization.restored');
    case 'admin.org_app_enrolled':
    case 'admin.org_app_resumed': {
      const m = organization('organization.service_enabled', { service: str(detail.service) });
      return m ? { ...m, service: str(detail.service) } : null;
    }
    case 'admin.org_app_suspended':
    case 'admin.org_app_removed': {
      const m = organization('organization.service_disabled', { service: str(detail.service) });
      return m ? { ...m, service: str(detail.service) } : null;
    }
    default:
      return null;
  }
}

/** The groups a service subscribed to. */
export function groupsOf(raw: string | null): EventGroup[] {
  try {
    const parsed = JSON.parse(raw ?? '[]') as unknown;
    return Array.isArray(parsed) ? EVENT_GROUPS.filter((g) => parsed.includes(g)) : [];
  } catch {
    return [];
  }
}

/**
 * Queues the event for every service that subscribed to its group and may hear it. Called by
 * `audit` after each entry; never throws.
 */
export async function enqueueFromAudit(
  db: D1Database,
  now: number,
  event: AuditEvent,
  actor: string | null,
  detail: Record<string, unknown>,
): Promise<void> {
  const mapped = mapAuditEvent(event, actor, detail);
  if (!mapped) return;
  // Subscribed services; for an organization's events only those it uses (or the service the
  // event is about).
  const { results } = await db
    .prepare(
      `SELECT id, events_json FROM registered_services r
       WHERE enabled = 1 AND events_json IS NOT NULL
         AND (?1 IS NULL OR r.id = ?2
              OR EXISTS (SELECT 1 FROM org_services s WHERE s.org_id = ?1 AND s.service = r.id))`,
    )
    .bind(mapped.org, mapped.service ?? null)
    .all<{ id: string; events_json: string | null }>();
  const recipients = results.filter((r) => groupsOf(r.events_json).includes(mapped.group));
  if (recipients.length === 0) return;
  const id = crypto.randomUUID();
  const payload = JSON.stringify({
    id,
    type: mapped.type,
    time: new Date(now * 1000).toISOString(),
    data: mapped.data,
  });
  await db.batch(
    recipients.map((r) =>
      db
        .prepare(
          `INSERT INTO account_events (id, service, event, payload, created_at, next_attempt_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(`${id}:${r.id}`, r.id, mapped.type, payload, now, now),
    ),
  );
}

const BATCH = 100;

/** Delivers due events, the longest-waiting first (every 15 minutes, and on demand). */
export async function deliverAccountEvents(
  env: Env,
  now: number,
  fetchFn: typeof fetch = fetch,
): Promise<{ delivered: number; failed: number }> {
  const result = { delivered: 0, failed: 0 };
  const { results } = await env.DB.prepare(
    `SELECT id, service, payload, created_at, attempts FROM account_events
     WHERE state = 'pending' AND next_attempt_at <= ?
     ORDER BY next_attempt_at, created_at LIMIT ?`,
  )
    .bind(now, BATCH)
    .all<{ id: string; service: string; payload: string; created_at: number; attempts: number }>();
  for (const row of results) {
    try {
      const service = await resolveService(env, row.service);
      const binding = service?.deletionBinding
        ? accountEventsBinding(env, service.deletionBinding)
        : null;
      const event = JSON.parse(row.payload) as {
        id: string;
        type: string;
        time: string;
        data: Record<string, string | null>;
      };
      if (binding) {
        if (typeof binding.accountEvent !== 'function') throw new Error('binding_no_events');
        await binding.accountEvent(event);
      } else {
        const url = await resolveDeletionWebhook(env.DB, row.service);
        if (!url) throw new Error('no_transport');
        await postServiceWebhook(fetchFn, env, row.service, url, now, {
          event: event.type,
          service: row.service,
          ...event,
        });
      }
      await env.DB.prepare('DELETE FROM account_events WHERE id = ?').bind(row.id).run();
      result.delivered += 1;
    } catch (error) {
      result.failed += 1;
      const attempts = row.attempts + 1;
      const name = (
        error instanceof Error ? (error.name === 'Error' ? error.message : error.name) : 'unknown'
      ).slice(0, 60);
      await env.DB.prepare(
        `UPDATE account_events SET attempts = ?, last_attempt_at = ?, last_error = ?,
           next_attempt_at = ?, state = ?
         WHERE id = ?`,
      )
        .bind(
          attempts,
          now,
          name,
          nextAttempt(now, attempts),
          now - row.created_at >= DEAD_AFTER_SECONDS ? 'dead' : 'pending',
          row.id,
        )
        .run();
    }
  }
  return result;
}

/** Per service: events waiting and given up, for /admin/services. */
export async function eventBacklog(
  db: D1Database,
): Promise<Map<string, { pending: number; dead: number; lastError: string | null }>> {
  const { results } = await db
    .prepare(
      `SELECT service, SUM(state = 'pending') AS pending, SUM(state = 'dead') AS dead,
              MAX(last_error) AS last_error
       FROM account_events GROUP BY service`,
    )
    .all<{ service: string; pending: number; dead: number; last_error: string | null }>();
  return new Map(
    results.map((r) => [r.service, { pending: r.pending, dead: r.dead, lastError: r.last_error }]),
  );
}

/** Puts a service's given-up events back in the queue. */
export async function retryDeadEvents(db: D1Database, service: string, now: number) {
  await db
    .prepare(
      `UPDATE account_events SET state = 'pending', next_attempt_at = ?, created_at = ?
       WHERE service = ? AND state = 'dead'`,
    )
    .bind(now, now, service)
    .run();
}
