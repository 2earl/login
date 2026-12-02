import { randomToken } from '../crypto';
import { resolveAuthzOfDb } from '../service-registry';
import { systemRole } from '../services';
import { conditionHolds, describeCondition, parseCondition } from './conditions';
import { listAssignments, revokeAssignment } from './store';
import { CUSTOM_ROLE_PATTERN } from './types';

/**
 * Access reviews and "why" (DESIGN §4.32, phase 13e).
 *
 * - **Reviews:** an owner starts one; it lists every role given in the organization at that
 *   moment. Owners and admins mark each "keep" or "remove"; finishing takes back what was marked
 *   remove and leaves the rest. One open review at a time. The result downloads as CSV.
 * - **Why:** for one person and one app, where each permission comes from: the base role's
 *   default, a role given to them, or one given to a group they're in, with its condition.
 */

export interface Review {
  id: string;
  startedAt: number;
  finishedAt: number | null;
  items: ReviewItem[];
}

export interface ReviewItem {
  assignmentId: string;
  principal: string;
  role: string;
  service: string;
  decision: 'keep' | 'remove' | null;
  decidedAt: number | null;
}

export async function startReview(
  db: D1Database,
  now: number,
  orgId: string,
  startedBy: string,
): Promise<{ ok: true; id: string } | { ok: false; reason: 'open' | 'empty' }> {
  const open = await db
    .prepare('SELECT 1 AS ok FROM access_reviews WHERE org_id = ? AND finished_at IS NULL')
    .bind(orgId)
    .first<{ ok: number }>();
  if (open) return { ok: false, reason: 'open' };
  const assignments = await listAssignments(db, orgId, now);
  if (assignments.length === 0) return { ok: false, reason: 'empty' };
  const id = `arv_${randomToken(12)}`;
  await db.batch([
    db
      .prepare(
        'INSERT INTO access_reviews (id, org_id, started_by, started_at) VALUES (?, ?, ?, ?)',
      )
      .bind(id, orgId, startedBy, now),
    ...assignments.map((a) =>
      db
        .prepare(
          `INSERT INTO access_review_items (review_id, assignment_id, principal, role, service)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .bind(id, a.id, `${a.principal.kind}:${a.principal.id}`, a.role, a.service),
    ),
  ]);
  return { ok: true, id };
}

export async function latestReview(db: D1Database, orgId: string): Promise<Review | null> {
  const review = await db
    .prepare(
      `SELECT id, started_at, finished_at FROM access_reviews WHERE org_id = ?
       ORDER BY started_at DESC LIMIT 1`,
    )
    .bind(orgId)
    .first<{ id: string; started_at: number; finished_at: number | null }>();
  if (!review) return null;
  const { results } = await db
    .prepare(
      `SELECT assignment_id, principal, role, service, decision, decided_at
       FROM access_review_items WHERE review_id = ? ORDER BY service, role, principal`,
    )
    .bind(review.id)
    .all<{
      assignment_id: string;
      principal: string;
      role: string;
      service: string;
      decision: 'keep' | 'remove' | null;
      decided_at: number | null;
    }>();
  return {
    id: review.id,
    startedAt: review.started_at,
    finishedAt: review.finished_at,
    items: results.map((r) => ({
      assignmentId: r.assignment_id,
      principal: r.principal,
      role: r.role,
      service: r.service,
      decision: r.decision,
      decidedAt: r.decided_at,
    })),
  };
}

export async function decideItem(
  db: D1Database,
  now: number,
  orgId: string,
  input: { reviewId: string; assignmentId: string; decision: 'keep' | 'remove'; decidedBy: string },
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE access_review_items SET decision = ?, decided_by = ?, decided_at = ?
       WHERE review_id = ? AND assignment_id = ?
         AND review_id IN (SELECT id FROM access_reviews WHERE org_id = ? AND finished_at IS NULL)`,
    )
    .bind(input.decision, input.decidedBy, now, input.reviewId, input.assignmentId, orgId)
    .run();
  return result.meta.changes > 0;
}

/** Finishes the open review: takes back what was marked remove. Returns how many. */
export async function finishReview(
  db: D1Database,
  now: number,
  orgId: string,
  reviewId: string,
  finishedBy: string,
): Promise<number | null> {
  const done = await db
    .prepare(
      `UPDATE access_reviews SET finished_at = ?, finished_by = ?
       WHERE id = ? AND org_id = ? AND finished_at IS NULL`,
    )
    .bind(now, finishedBy, reviewId, orgId)
    .run();
  if (done.meta.changes === 0) return null;
  const { results } = await db
    .prepare(
      "SELECT assignment_id FROM access_review_items WHERE review_id = ? AND decision = 'remove'",
    )
    .bind(reviewId)
    .all<{ assignment_id: string }>();
  let removed = 0;
  for (const row of results) {
    if (await revokeAssignment(db, orgId, row.assignment_id)) removed++;
  }
  return removed;
}

/** The review as CSV, with formulas defused as in the activity download. */
export function reviewCsv(review: Review, label: (principal: string) => string): string {
  const cell = (v: string) => {
    const safe = /^[=+\-@]/.test(v) ? `'${v}` : v;
    return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  const lines = [['service', 'role', 'who', 'decision', 'decided_at'].join(',')];
  for (const item of review.items) {
    lines.push(
      [
        item.service,
        systemRole(item.role)?.name ?? item.role,
        label(item.principal),
        item.decision ?? 'unanswered',
        item.decidedAt ? new Date(item.decidedAt * 1000).toISOString() : '',
      ]
        .map(cell)
        .join(','),
    );
  }
  return `${lines.join('\n')}\n`;
}

// ---- Why ---------------------------------------------------------------------------------

export interface Source {
  /** 'default' (the base role), 'direct', or 'group'. */
  kind: 'default' | 'direct' | 'group';
  role: string;
  roleName: string;
  via: string | null;
  permissions: string[];
  condition: string | null;
  /** Whether a condition holds right now (without the app's context: false if it needs one). */
  active: boolean;
  expiresAt: number | null;
}

export async function explain(
  db: D1Database,
  now: number,
  input: { orgId: string; userId: string; service: string },
): Promise<Source[]> {
  const manifest = await resolveAuthzOfDb(db, input.service);
  if (!manifest) return [];
  const out: Source[] = [];
  const member = await db
    .prepare('SELECT role FROM org_members WHERE org_id = ? AND user_id = ?')
    .bind(input.orgId, input.userId)
    .first<{ role: 'owner' | 'admin' | 'auditor' | 'member' }>();
  if (!member) return [];
  const implied = manifest.orgDefaults?.[member.role];
  if (implied) {
    out.push({
      kind: 'default',
      role: implied,
      roleName: manifest.roles[implied]?.name ?? implied,
      via: member.role,
      permissions: [...(manifest.roles[implied]?.permissions ?? [])],
      condition: null,
      active: true,
      expiresAt: null,
    });
  }
  const { results } = await db
    .prepare(
      `SELECT a.role, a.principal_kind, a.principal_id, a.condition, a.expires_at,
              COALESCE(g.display_name, og.name) AS group_name,
              r.name AS custom_name,
              (SELECT json_group_array(permission) FROM authz_role_permissions WHERE role_id = a.role) AS custom_permissions
       FROM authz_assignments a
       LEFT JOIN scim_groups g ON a.principal_kind = 'group' AND g.id = a.principal_id
       LEFT JOIN org_groups og ON a.principal_kind = 'group' AND og.id = a.principal_id
       LEFT JOIN authz_roles r ON r.id = a.role AND r.org_id = a.org_id
       WHERE a.org_id = ?1 AND a.service = ?2 AND a.resource = ''
         AND (a.expires_at IS NULL OR a.expires_at > ?3)
         AND ((a.principal_kind = 'user' AND a.principal_id = ?4)
           OR (a.principal_kind = 'group' AND a.principal_id IN (
                SELECT gm.group_id FROM scim_group_members gm JOIN scim_users su ON su.id = gm.scim_user_id
                WHERE su.user_id = ?4 AND su.active = 1 AND su.org_id = ?1
                UNION SELECT group_id FROM org_group_members WHERE user_id = ?4)))`,
    )
    .bind(input.orgId, input.service, now, input.userId)
    .all<{
      role: string;
      principal_kind: 'user' | 'group';
      principal_id: string;
      condition: string;
      expires_at: number | null;
      group_name: string | null;
      custom_name: string | null;
      custom_permissions: string;
    }>();
  for (const row of results) {
    const custom = CUSTOM_ROLE_PATTERN.test(row.role);
    let condition = null;
    if (row.condition) {
      try {
        condition = parseCondition(JSON.parse(row.condition));
      } catch {
        condition = null;
      }
    }
    out.push({
      kind: row.principal_kind === 'user' ? 'direct' : 'group',
      role: row.role,
      roleName: custom
        ? (row.custom_name ?? row.role)
        : (manifest.roles[row.role]?.name ?? row.role),
      via: row.principal_kind === 'group' ? (row.group_name ?? row.principal_id) : null,
      permissions: custom
        ? (JSON.parse(row.custom_permissions) as string[])
        : [...(manifest.roles[row.role]?.permissions ?? [])],
      condition: condition ? describeCondition(condition) : null,
      active: row.condition === '' || (condition !== null && conditionHolds(condition, { now })),
      expiresAt: row.expires_at,
    });
  }
  return out;
}

/** A finished review is kept a year, as evidence for the next one; then deleted. */
export const REVIEW_RETENTION_SECONDS = 365 * 24 * 60 * 60;

/** Daily clean-up: reviews finished (or started and left open) more than a year ago. */
export function oldReviewsStatement(db: D1Database, now: number): D1PreparedStatement {
  return db
    .prepare('DELETE FROM access_reviews WHERE COALESCE(finished_at, started_at) <= ?')
    .bind(now - REVIEW_RETENTION_SECONDS);
}
