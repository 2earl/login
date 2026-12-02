import { audit } from './audit';
import { resolveDeletionWebhook, resolveService, resolveServiceNameDb } from './service-registry';

/**
 * Delivers account-deletion notices to the services in src/services.ts (DESIGN §4.8). Each
 * service exposes `AccountEvents.deleteUser(userId)` over a Service Binding; a notice is deleted
 * only after that call returns. Runs right after a deletion and on every cron trigger, so a
 * service that is down receives its notices once it is back.
 */

/** What a service's `AccountEvents` entrypoint looks like through its binding. */
export interface AccountEventsBinding {
  deleteUser(userId: string): Promise<void>;
  /** The service's part of "Download your data" (src/service-exports.ts). */
  exportUser(userId: string): Promise<unknown>;
  /**
   * Only for services with `organizationEvents` (src/services.ts): an organization was deleted;
   * delete what the service keeps for it (DESIGN §4.14).
   */
  deleteOrganization?(orgId: string): Promise<void>;
}

export interface DeliveryResult {
  delivered: number;
  failed: number;
  /** Notices whose service has no binding yet (not deployed): kept for later. */
  waiting: number;
}

const BATCH = 100;

export function accountEventsBinding(env: Env, name: string): AccountEventsBinding | null {
  const value = (env as unknown as Record<string, unknown>)[name];
  return value !== null &&
    typeof value === 'object' &&
    typeof (value as Partial<AccountEventsBinding>).deleteUser === 'function'
    ? (value as AccountEventsBinding)
    : null;
}

async function postDeletionWebhook(url: string, body: Record<string, unknown>): Promise<void> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`webhook_http_${String(res.status)}`);
}

export async function deliverDeletionNotices(env: Env, now: number): Promise<DeliveryResult> {
  const result: DeliveryResult = { delivered: 0, failed: 0, waiting: 0 };
  const { results } = await env.DB.prepare(
    'SELECT service, user_id FROM deletion_notices ORDER BY created_at LIMIT ?',
  )
    .bind(BATCH)
    .all<{ service: string; user_id: string }>();

  for (const notice of results) {
    const service = await resolveService(env, notice.service);
    const binding = service?.deletionBinding
      ? accountEventsBinding(env, service.deletionBinding)
      : null;
    const webhookUrl = !binding ? await resolveDeletionWebhook(env.DB, notice.service) : null;
    if (!binding && !webhookUrl) {
      result.waiting += 1;
      continue;
    }
    try {
      if (binding) {
        await binding.deleteUser(notice.user_id);
      } else if (webhookUrl) {
        await postDeletionWebhook(webhookUrl, {
          event: 'user.deleted',
          service: notice.service,
          userId: notice.user_id,
          timestamp: now,
        });
      }
    } catch (error) {
      result.failed += 1;
      const name = error instanceof Error ? error.name : 'unknown';
      console.error('deletion notice failed', notice.service, name);
      await env.DB.prepare(
        `UPDATE deletion_notices SET attempts = attempts + 1, last_attempt_at = ?, last_error = ?
         WHERE service = ? AND user_id = ?`,
      )
        .bind(now, name, notice.service, notice.user_id)
        .run();
      continue;
    }
    result.delivered += 1;
    await env.DB.prepare('DELETE FROM deletion_notices WHERE service = ? AND user_id = ?')
      .bind(notice.service, notice.user_id)
      .run();
    // Names the service only: the deleted account's ID is not kept anywhere once delivered.
    await audit(env.DB, now, 'user.deletion_delivered', { detail: { service: notice.service } });
  }
  await deliverOrganizationNotices(env, now, result);
  return result;
}

/** The same for deleted organizations, to the services that keep data for them. */
async function deliverOrganizationNotices(
  env: Env,
  now: number,
  result: DeliveryResult,
): Promise<void> {
  const { results } = await env.DB.prepare(
    'SELECT service, org_id FROM org_deletion_notices ORDER BY created_at LIMIT ?',
  )
    .bind(BATCH)
    .all<{ service: string; org_id: string }>();
  for (const notice of results) {
    const service = await resolveService(env, notice.service);
    const binding = service?.deletionBinding
      ? accountEventsBinding(env, service.deletionBinding)
      : null;
    const webhookUrl = !binding ? await resolveDeletionWebhook(env.DB, notice.service) : null;
    if (!binding?.deleteOrganization && !webhookUrl) {
      result.waiting += 1;
      continue;
    }
    try {
      if (binding?.deleteOrganization) {
        await binding.deleteOrganization(notice.org_id);
      } else if (webhookUrl) {
        await postDeletionWebhook(webhookUrl, {
          event: 'organization.deleted',
          service: notice.service,
          orgId: notice.org_id,
          timestamp: now,
        });
      }
    } catch (error) {
      result.failed += 1;
      const name = error instanceof Error ? error.name : 'unknown';
      console.error('organization deletion notice failed', notice.service, name);
      await env.DB.prepare(
        `UPDATE org_deletion_notices SET attempts = attempts + 1, last_attempt_at = ?, last_error = ?
         WHERE service = ? AND org_id = ?`,
      )
        .bind(now, name, notice.service, notice.org_id)
        .run();
      continue;
    }
    result.delivered += 1;
    await env.DB.prepare('DELETE FROM org_deletion_notices WHERE service = ? AND org_id = ?')
      .bind(notice.service, notice.org_id)
      .run();
    await audit(env.DB, now, 'org.deletion_delivered', {
      detail: { service: notice.service, org: notice.org_id },
    });
  }
}

export interface PendingNotices {
  service: string;
  name: string;
  count: number;
  oldest: number;
  attempts: number;
  lastError: string | null;
}

/** For /admin: notices still waiting, per service (accounts and organizations together). */
export async function pendingNotices(db: D1Database): Promise<PendingNotices[]> {
  const { results } = await db
    .prepare(
      `WITH d AS (
         SELECT service, created_at, attempts, last_attempt_at, last_error FROM deletion_notices
         UNION ALL
         SELECT service, created_at, attempts, last_attempt_at, last_error FROM org_deletion_notices)
       SELECT service, COUNT(*) AS count, MIN(created_at) AS oldest, MAX(attempts) AS attempts,
              (SELECT last_error FROM d d2 WHERE d2.service = d.service
                 AND d2.last_error IS NOT NULL ORDER BY last_attempt_at DESC LIMIT 1) AS last_error
       FROM d GROUP BY service ORDER BY service`,
    )
    .all<{
      service: string;
      count: number;
      oldest: number;
      attempts: number;
      last_error: string | null;
    }>();
  return Promise.all(
    results.map(async (row) => ({
      service: row.service,
      name: await resolveServiceNameDb(db, row.service),
      count: row.count,
      oldest: row.oldest,
      attempts: row.attempts,
      lastError: row.last_error,
    })),
  );
}
