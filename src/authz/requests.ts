import { randomToken } from '../crypto';
import { resolveAuthzOfDb, resolveSystemRoleDb } from '../service-registry';
import { customRole } from './store';
import { CUSTOM_ROLE_PATTERN, serviceOf } from './types';
import { setting } from '../config';

/**
 * Asking for a role for a while, and support access (DESIGN §4.32, phase 13e).
 *
 * - A member asks for a role of an app for 1 to 720 hours, with a reason. An owner or admin who
 *   could give it themselves (`mayGrant`) approves, which gives it until the hours run out, or
 *   denies. Requests nobody decides lapse after 7 days. Leaving the organization withdraws them.
 * - An owner lets 2earl staff into the organization in one app for up to 72 hours, with a reason.
 *   While it's open, staff hold that app's `supportRole` there (read-only for Emanet), and the
 *   organization's activity shows each use as "2earl staff". The owner ends it at any time.
 */

export const REQUEST_TTL = 7 * 24 * 60 * 60;
/** Requests and support grants are kept this long after they end, like the activity log. */
export const ACCESS_HISTORY_SECONDS = 90 * 24 * 60 * 60;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;

export interface AccessRequest {
  id: string;
  orgId: string;
  requester: string;
  role: string;
  service: string;
  hours: number;
  reason: string;
  status: 'open' | 'approved' | 'denied' | 'withdrawn';
  createdAt: number;
  expiresAt: number;
}

type Row = {
  id: string;
  org_id: string;
  requester: string;
  role: string;
  service: string;
  hours: number;
  reason: string;
  status: AccessRequest['status'];
  created_at: number;
  expires_at: number;
};

const toRequest = (r: Row): AccessRequest => ({
  id: r.id,
  orgId: r.org_id,
  requester: r.requester,
  role: r.role,
  service: r.service,
  hours: r.hours,
  reason: r.reason,
  status: r.status,
  createdAt: r.created_at,
  expiresAt: r.expires_at,
});

/** The service of a role that can be asked for in an organization, or null. */
async function askable(db: D1Database, orgId: string, role: string): Promise<string | null> {
  if (CUSTOM_ROLE_PATTERN.test(role)) return (await customRole(db, orgId, role))?.service ?? null;
  const system = await resolveSystemRoleDb(db, role);
  if (system?.assignable !== 'org' || system.privileged) return null;
  const service = serviceOf(role);
  return service !== 'login' && (await resolveAuthzOfDb(db, service)) ? service : null;
}

export type RequestResult =
  | { ok: true; request: AccessRequest }
  | {
      ok: false;
      reason: 'unknown_role' | 'invalid_hours' | 'invalid_reason' | 'too_many' | 'duplicate';
    };

export async function createRequest(
  db: D1Database,
  now: number,
  input: { orgId: string; requester: string; role: string; hours: number; reason: string },
): Promise<RequestResult> {
  const service = await askable(db, input.orgId, input.role);
  if (!service) return { ok: false, reason: 'unknown_role' };
  if (
    !Number.isInteger(input.hours) ||
    input.hours < 1 ||
    input.hours > setting('access.max_request_hours')
  ) {
    return { ok: false, reason: 'invalid_hours' };
  }
  const reason = input.reason.replace(CONTROL, ' ').trim().slice(0, 300);
  if (reason.length < 3) return { ok: false, reason: 'invalid_reason' };
  const id = `arq_${randomToken(12)}`;
  const result = await db
    .prepare(
      `INSERT INTO access_requests (id, org_id, requester, role, service, hours, reason, created_at, expires_at)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
       WHERE EXISTS (SELECT 1 FROM org_members WHERE org_id = ?2 AND user_id = ?3)
         AND (SELECT COUNT(*) FROM access_requests
              WHERE org_id = ?2 AND requester = ?3 AND status = 'open' AND expires_at > ?8) < ?10
         AND NOT EXISTS (SELECT 1 FROM access_requests
              WHERE org_id = ?2 AND requester = ?3 AND role = ?4 AND status = 'open' AND expires_at > ?8)`,
    )
    .bind(
      id,
      input.orgId,
      input.requester,
      input.role,
      service,
      input.hours,
      reason,
      now,
      now + REQUEST_TTL,
      setting('access.max_open_requests'),
    )
    .run();
  if (result.meta.changes === 0) {
    const same = await db
      .prepare(
        `SELECT 1 AS ok FROM access_requests
         WHERE org_id = ? AND requester = ? AND role = ? AND status = 'open' AND expires_at > ?`,
      )
      .bind(input.orgId, input.requester, input.role, now)
      .first<{ ok: number }>();
    return { ok: false, reason: same ? 'duplicate' : 'too_many' };
  }
  const row = await db.prepare('SELECT * FROM access_requests WHERE id = ?').bind(id).first<Row>();
  if (!row) throw new Error('access request not stored');
  return { ok: true, request: toRequest(row) };
}

export async function openRequests(
  db: D1Database,
  orgId: string,
  now: number,
  requester?: string,
): Promise<AccessRequest[]> {
  const { results } = await db
    .prepare(
      `SELECT * FROM access_requests
       WHERE org_id = ?1 AND status = 'open' AND expires_at > ?2 AND (?3 IS NULL OR requester = ?3)
       ORDER BY created_at LIMIT 200`,
    )
    .bind(orgId, now, requester ?? null)
    .all<Row>();
  return results.map(toRequest);
}

export async function openRequest(
  db: D1Database,
  orgId: string,
  id: string,
  now: number,
): Promise<AccessRequest | null> {
  const row = await db
    .prepare(
      "SELECT * FROM access_requests WHERE id = ? AND org_id = ? AND status = 'open' AND expires_at > ?",
    )
    .bind(id, orgId, now)
    .first<Row>();
  return row ? toRequest(row) : null;
}

/** Marks an open request decided; false if it wasn't open any more (decided twice at once). */
export async function closeRequest(
  db: D1Database,
  now: number,
  input: {
    id: string;
    orgId: string;
    status: 'approved' | 'denied' | 'withdrawn';
    decidedBy: string;
    assignment?: string;
  },
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE access_requests SET status = ?, decided_by = ?, decided_at = ?, assignment = ?
       WHERE id = ? AND org_id = ? AND status = 'open'`,
    )
    .bind(input.status, input.decidedBy, now, input.assignment ?? null, input.id, input.orgId)
    .run();
  return result.meta.changes > 0;
}

// ---- Support access ------------------------------------------------------------------------

export interface SupportAccess {
  id: string;
  service: string;
  reason: string;
  createdAt: number;
  expiresAt: number;
}

export async function grantSupport(
  db: D1Database,
  now: number,
  input: { orgId: string; service: string; hours: number; reason: string; grantedBy: string },
): Promise<
  | { ok: true; id: string }
  | { ok: false; reason: 'unknown_service' | 'invalid_hours' | 'invalid_reason' }
> {
  if (!(await resolveAuthzOfDb(db, input.service))?.supportRole) {
    return { ok: false, reason: 'unknown_service' };
  }
  if (
    !Number.isInteger(input.hours) ||
    input.hours < 1 ||
    input.hours > setting('access.max_support_hours')
  ) {
    return { ok: false, reason: 'invalid_hours' };
  }
  const reason = input.reason.trim().slice(0, 300);
  if (reason.length < 3) return { ok: false, reason: 'invalid_reason' };
  const id = `sup_${randomToken(12)}`;
  await db.batch([
    // One open grant per app: a new one replaces the old.
    db
      .prepare(
        `UPDATE support_access SET ended_at = ?3
         WHERE org_id = ?1 AND service = ?2 AND ended_at IS NULL AND expires_at > ?3`,
      )
      .bind(input.orgId, input.service, now),
    db
      .prepare(
        `INSERT INTO support_access (id, org_id, service, granted_by, reason, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(id, input.orgId, input.service, input.grantedBy, reason, now, now + input.hours * 3600),
  ]);
  return { ok: true, id };
}

export async function endSupport(db: D1Database, now: number, orgId: string, id: string) {
  const result = await db
    .prepare(
      'UPDATE support_access SET ended_at = ? WHERE id = ? AND org_id = ? AND ended_at IS NULL',
    )
    .bind(now, id, orgId)
    .run();
  return result.meta.changes > 0;
}

export async function openSupport(
  db: D1Database,
  orgId: string,
  now: number,
): Promise<SupportAccess[]> {
  const { results } = await db
    .prepare(
      `SELECT id, service, reason, created_at, expires_at FROM support_access
       WHERE org_id = ? AND ended_at IS NULL AND expires_at > ? ORDER BY created_at`,
    )
    .bind(orgId, now)
    .all<{ id: string; service: string; reason: string; created_at: number; expires_at: number }>();
  return results.map((r) => ({
    id: r.id,
    service: r.service,
    reason: r.reason,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
  }));
}

export interface OpenSupportTicket extends SupportAccess {
  orgId: string;
  orgName: string;
  grantedBy: string | null;
}

export async function listAllOpenSupport(
  db: D1Database,
  now: number,
): Promise<OpenSupportTicket[]> {
  const { results } = await db
    .prepare(
      `SELECT s.id, s.org_id, o.name AS org_name, s.service, s.reason,
              u.primary_email AS granted_by, s.created_at, s.expires_at
       FROM support_access s
       JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
       LEFT JOIN users u ON u.id = s.granted_by
       WHERE s.ended_at IS NULL AND s.expires_at > ?
       ORDER BY s.created_at DESC
       LIMIT 100`,
    )
    .bind(now)
    .all<{
      id: string;
      org_id: string;
      org_name: string;
      service: string;
      reason: string;
      granted_by: string | null;
      created_at: number;
      expires_at: number;
    }>();
  return results.map((r) => ({
    id: r.id,
    orgId: r.org_id,
    orgName: r.org_name,
    service: r.service,
    reason: r.reason,
    grantedBy: r.granted_by,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
  }));
}

/**
 * Daily clean-up: requests decided, withdrawn or lapsed, and support grants ended or run out,
 * more than {@link ACCESS_HISTORY_SECONDS} ago. They hold the reason someone typed.
 */
export function oldAccessHistoryStatements(db: D1Database, now: number): D1PreparedStatement[] {
  const before = now - ACCESS_HISTORY_SECONDS;
  return [
    db
      .prepare(
        `DELETE FROM access_requests
         WHERE MAX(COALESCE(decided_at, 0), CASE WHEN status = 'open' THEN expires_at ELSE 0 END,
                   created_at) <= ?`,
      )
      .bind(before),
    db
      .prepare(
        'DELETE FROM support_access WHERE MIN(COALESCE(ended_at, expires_at), expires_at) <= ?',
      )
      .bind(before),
  ];
}
