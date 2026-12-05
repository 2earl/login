import { audit } from './audit';
import { randomToken } from './crypto';
import { decryptSecret, encryptSecret } from './mfa';
import { signature } from './org-audit';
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
  /** Only for services that subscribed to account events (DESIGN §4.51). */
  accountEvent?(event: {
    id: string;
    type: string;
    time: string;
    data: Record<string, string | null>;
  }): Promise<void>;
}

export interface DeliveryResult {
  delivered: number;
  failed: number;
  /** Notices whose service has no binding yet (not deployed): kept for later. */
  waiting: number;
}

const BATCH = 100;

/** First retry after a minute, doubling, at most six hours apart (DESIGN §4.45). */
export function nextAttempt(now: number, attempts: number): number {
  return now + Math.min(60 * 2 ** Math.max(0, attempts - 1), 6 * 3600);
}

/** After this long without delivery a notice is given up (`dead`) and staff are shown it. */
export const DEAD_AFTER_SECONDS = 14 * 86_400;

// ---- Webhook signing ----------------------------------------------------------------------------

const webhookContext = (serviceId: string) => `service-webhook:${serviceId}`;

/**
 * A new signing secret for a service's webhook: stored encrypted, returned once for staff to give
 * the service. Receivers check `X-2earl-Signature` (`t=<unix>,v1=<HMAC-SHA-256 of "t.body">`),
 * as for organizations' audit streams.
 */
export async function rotateWebhookSecret(env: Env, serviceId: string): Promise<string | null> {
  const secret = `whsec_${randomToken(32)}`;
  const sealed = await encryptSecret(env.MFA_ENCRYPTION_KEY, webhookContext(serviceId), secret);
  const result = await env.DB.prepare(
    'UPDATE registered_services SET webhook_secret_enc = ? WHERE id = ?',
  )
    .bind(sealed, serviceId)
    .run();
  return result.meta.changes > 0 ? secret : null;
}

/** The service's webhook secret, or null when it has none (its webhook then gets nothing). */
async function webhookSecret(env: Env, serviceId: string): Promise<string | null> {
  const row = await env.DB.prepare(
    'SELECT webhook_secret_enc FROM registered_services WHERE id = ?',
  )
    .bind(serviceId)
    .first<{ webhook_secret_enc: string | null }>();
  if (!row?.webhook_secret_enc) return null;
  return decryptSecret(env.MFA_ENCRYPTION_KEY, webhookContext(serviceId), row.webhook_secret_enc);
}

/** Whether the service has a webhook signing secret. */
export async function hasWebhookSecret(db: D1Database, serviceId: string): Promise<boolean> {
  const row = await db
    .prepare('SELECT webhook_secret_enc IS NOT NULL AS ok FROM registered_services WHERE id = ?')
    .bind(serviceId)
    .first<{ ok: number }>();
  return row?.ok === 1;
}

export function accountEventsBinding(env: Env, name: string): AccountEventsBinding | null {
  const value = (env as unknown as Record<string, unknown>)[name];
  return value !== null &&
    typeof value === 'object' &&
    typeof (value as Partial<AccountEventsBinding>).deleteUser === 'function'
    ? (value as AccountEventsBinding)
    : null;
}

export class WebhookError extends Error {
  constructor(name: string) {
    super(name);
    this.name = name;
  }
}

export async function postServiceWebhook(
  fetchFn: typeof fetch,
  env: Env,
  serviceId: string,
  url: string,
  now: number,
  payload: Record<string, unknown>,
): Promise<void> {
  const secret = await webhookSecret(env, serviceId);
  // Unsigned, a receiver couldn't tell this from a forged deletion: nothing is sent.
  if (!secret) throw new WebhookError('webhook_no_secret');
  const body = JSON.stringify(payload);
  const res = await fetchFn(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': 'login-account-events/1',
      'X-2earl-Delivery': crypto.randomUUID(),
      'X-2earl-Signature': await signature(secret, now, body),
    },
    body,
  });
  if (!res.ok) throw new WebhookError(`webhook_http_${String(res.status)}`);
}

/** How a service takes notices now: its binding, else its webhook, else nothing yet. */
interface Transport {
  binding: AccountEventsBinding | null;
  webhookUrl: string | null;
}

async function transportsFor(
  env: Env,
  table: 'deletion_notices' | 'org_deletion_notices',
): Promise<Map<string, Transport | null>> {
  const { results } = await env.DB.prepare(
    `SELECT DISTINCT service FROM ${table} WHERE state = 'pending'`,
  ).all<{ service: string }>();
  const map = new Map<string, Transport | null>();
  for (const { service: id } of results) {
    const service = await resolveService(env, id);
    const binding = service?.deletionBinding
      ? accountEventsBinding(env, service.deletionBinding)
      : null;
    const webhookUrl = !binding ? await resolveDeletionWebhook(env.DB, id) : null;
    map.set(id, binding || webhookUrl ? { binding, webhookUrl } : null);
  }
  return map;
}

/**
 * Notices for services that can't take them yet (no binding deployed, no webhook) wait without
 * counting as failures, and are not even read: they can't hold up anyone else's.
 */
async function waitingCount(
  db: D1Database,
  table: 'deletion_notices' | 'org_deletion_notices',
  waiting: string[],
): Promise<number> {
  if (waiting.length === 0) return 0;
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS n FROM ${table}
       WHERE state = 'pending' AND service IN (${waiting.map(() => '?').join(', ')})`,
    )
    .bind(...waiting)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

export async function deliverDeletionNotices(
  env: Env,
  now: number,
  fetchFn: typeof fetch = fetch,
): Promise<DeliveryResult> {
  const result: DeliveryResult = { delivered: 0, failed: 0, waiting: 0 };
  const transports = await transportsFor(env, 'deletion_notices');
  const ready = [...transports].filter(([, t]) => t !== null).map(([id]) => id);
  const waiting = [...transports].filter(([, t]) => t === null).map(([id]) => id);
  result.waiting += await waitingCount(env.DB, 'deletion_notices', waiting);
  // Due ones of services that can take them, the longest-waiting first: a notice that keeps
  // failing waits its turn (backoff) and never holds up the others.
  const { results } =
    ready.length === 0
      ? { results: [] }
      : await env.DB.prepare(
          `SELECT service, user_id, created_at, attempts FROM deletion_notices
           WHERE state = 'pending' AND next_attempt_at <= ?
             AND service IN (${ready.map(() => '?').join(', ')})
           ORDER BY next_attempt_at, created_at LIMIT ?`,
        )
          .bind(now, ...ready, BATCH)
          .all<{ service: string; user_id: string; created_at: number; attempts: number }>();

  for (const notice of results) {
    const transport = transports.get(notice.service);
    if (!transport) continue;
    const { binding, webhookUrl } = transport;
    try {
      if (binding) {
        await binding.deleteUser(notice.user_id);
      } else if (webhookUrl) {
        await postServiceWebhook(fetchFn, env, notice.service, webhookUrl, now, {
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
      await later(env.DB, 'deletion_notices', 'user_id', notice, now, name);
      continue;
    }
    result.delivered += 1;
    await env.DB.prepare('DELETE FROM deletion_notices WHERE service = ? AND user_id = ?')
      .bind(notice.service, notice.user_id)
      .run();
    // Names the service only: the deleted account's ID is not kept anywhere once delivered.
    await audit(env.DB, now, 'user.deletion_delivered', { detail: { service: notice.service } });
  }
  await deliverOrganizationNotices(env, now, result, fetchFn);
  return result;
}

/** The same for deleted organizations, to the services that keep data for them. */
async function deliverOrganizationNotices(
  env: Env,
  now: number,
  result: DeliveryResult,
  fetchFn: typeof fetch,
): Promise<void> {
  const transports = await transportsFor(env, 'org_deletion_notices');
  // A binding without deleteOrganization can't take these either.
  const can = (t: Transport | null | undefined) =>
    t !== null &&
    t !== undefined &&
    (t.binding?.deleteOrganization !== undefined || !!t.webhookUrl);
  const ready = [...transports].filter(([, t]) => can(t)).map(([id]) => id);
  const waiting = [...transports].filter(([, t]) => !can(t)).map(([id]) => id);
  result.waiting += await waitingCount(env.DB, 'org_deletion_notices', waiting);
  const { results } =
    ready.length === 0
      ? { results: [] }
      : await env.DB.prepare(
          `SELECT service, org_id, created_at, attempts FROM org_deletion_notices
           WHERE state = 'pending' AND next_attempt_at <= ?
             AND service IN (${ready.map(() => '?').join(', ')})
           ORDER BY next_attempt_at, created_at LIMIT ?`,
        )
          .bind(now, ...ready, BATCH)
          .all<{ service: string; org_id: string; created_at: number; attempts: number }>();
  for (const notice of results) {
    const transport = transports.get(notice.service);
    if (!transport) continue;
    const { binding, webhookUrl } = transport;
    try {
      if (binding?.deleteOrganization) {
        await binding.deleteOrganization(notice.org_id);
      } else if (webhookUrl) {
        await postServiceWebhook(fetchFn, env, notice.service, webhookUrl, now, {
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
      await later(env.DB, 'org_deletion_notices', 'org_id', notice, now, name);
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

/**
 * A notice that couldn't go now: tried again later, with backoff, or given up (`dead`) once it
 * has waited two weeks. A dead notice stays listed on /admin until staff retry or drop it.
 */
async function later(
  db: D1Database,
  table: 'deletion_notices' | 'org_deletion_notices',
  column: 'user_id' | 'org_id',
  notice: { service: string; created_at: number; attempts: number } & Record<string, unknown>,
  now: number,
  error: string,
): Promise<void> {
  const attempts = notice.attempts + 1;
  const dead = now - notice.created_at >= DEAD_AFTER_SECONDS;
  await db
    .prepare(
      `UPDATE ${table} SET attempts = ?, last_attempt_at = ?, last_error = ?, next_attempt_at = ?,
         state = ?
       WHERE service = ? AND ${column} = ?`,
    )
    .bind(
      attempts,
      now,
      error.slice(0, 60),
      nextAttempt(now, attempts),
      dead ? 'dead' : 'pending',
      notice.service,
      notice[column] as string,
    )
    .run();
}

/** Puts a service's given-up notices back in the queue, due now. */
export async function retryDeadNotices(db: D1Database, service: string, now: number) {
  await db.batch([
    db
      .prepare(
        `UPDATE deletion_notices SET state = 'pending', next_attempt_at = ?, created_at = ?
         WHERE service = ? AND state = 'dead'`,
      )
      .bind(now, now, service),
    db
      .prepare(
        `UPDATE org_deletion_notices SET state = 'pending', next_attempt_at = ?, created_at = ?
         WHERE service = ? AND state = 'dead'`,
      )
      .bind(now, now, service),
  ]);
}

export interface PendingNotices {
  service: string;
  name: string;
  count: number;
  oldest: number;
  attempts: number;
  lastError: string | null;
  /** How many were given up after two weeks. */
  dead: number;
}

/** For /admin: notices still waiting, per service (accounts and organizations together). */
export async function pendingNotices(db: D1Database): Promise<PendingNotices[]> {
  const { results } = await db
    .prepare(
      `WITH d AS (
         SELECT service, created_at, attempts, last_attempt_at, last_error, state
         FROM deletion_notices
         UNION ALL
         SELECT service, created_at, attempts, last_attempt_at, last_error, state
         FROM org_deletion_notices)
       SELECT service, COUNT(*) AS count, MIN(created_at) AS oldest, MAX(attempts) AS attempts,
              SUM(state = 'dead') AS dead,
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
      dead: number;
    }>();
  return Promise.all(
    results.map(async (row) => ({
      service: row.service,
      name: await resolveServiceNameDb(db, row.service),
      count: row.count,
      oldest: row.oldest,
      attempts: row.attempts,
      lastError: row.last_error,
      dead: row.dead,
    })),
  );
}
