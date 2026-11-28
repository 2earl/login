import { randomToken } from '../crypto';
import { orgName } from '../orgs';

/**
 * Groups an organization makes itself (DESIGN §4.32), to give roles in 2earl's apps to several
 * people at once. Directory groups (scim_groups) do the same for people the directory sends;
 * these are for everyone else. Members must be members of the organization; leaving it takes
 * them out (migration 0031).
 */

export const MAX_GROUPS = 100;
export const MAX_GROUP_MEMBERS = 1000;
const ID = /^grp_[A-Za-z0-9_-]{8,40}$/;

export interface OrgGroup {
  id: string;
  name: string;
  members: string[];
  createdAt: number;
}

export async function listGroups(db: D1Database, orgId: string): Promise<OrgGroup[]> {
  const { results } = await db
    .prepare(
      `SELECT g.id, g.name, g.created_at,
              (SELECT json_group_array(user_id) FROM
                (SELECT user_id FROM org_group_members WHERE group_id = g.id ORDER BY added_at, user_id)
              ) AS members
       FROM org_groups g WHERE g.org_id = ? ORDER BY g.name COLLATE NOCASE`,
    )
    .bind(orgId)
    .all<{ id: string; name: string; created_at: number; members: string }>();
  return results.map((r) => ({
    id: r.id,
    name: r.name,
    members: JSON.parse(r.members) as string[],
    createdAt: r.created_at,
  }));
}

export type GroupResult =
  | { ok: true; id: string }
  | { ok: false; reason: 'invalid_name' | 'duplicate' | 'too_many' | 'not_found' | 'not_a_member' };

export async function createGroup(
  db: D1Database,
  now: number,
  orgId: string,
  rawName: string,
  createdBy: string,
): Promise<GroupResult> {
  const name = orgName(rawName);
  if (!name) return { ok: false, reason: 'invalid_name' };
  const id = `grp_${randomToken(12)}`;
  const result = await db
    .prepare(
      `INSERT INTO org_groups (id, org_id, name, created_by, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5
       WHERE (SELECT COUNT(*) FROM org_groups WHERE org_id = ?2) < ?6
         AND NOT EXISTS (SELECT 1 FROM scim_groups WHERE org_id = ?2 AND display_name = ?3 COLLATE NOCASE)
       ON CONFLICT DO NOTHING`,
    )
    .bind(id, orgId, name, createdBy, now, MAX_GROUPS)
    .run();
  if (result.meta.changes > 0) return { ok: true, id };
  const count = await db
    .prepare('SELECT COUNT(*) AS n FROM org_groups WHERE org_id = ?')
    .bind(orgId)
    .first<{ n: number }>();
  return { ok: false, reason: (count?.n ?? 0) >= MAX_GROUPS ? 'too_many' : 'duplicate' };
}

export async function deleteGroup(db: D1Database, orgId: string, groupId: string) {
  if (!ID.test(groupId)) return false;
  const result = await db
    .prepare('DELETE FROM org_groups WHERE id = ? AND org_id = ?')
    .bind(groupId, orgId)
    .run();
  return result.meta.changes > 0;
}

export async function addToGroup(
  db: D1Database,
  now: number,
  orgId: string,
  groupId: string,
  userId: string,
): Promise<GroupResult> {
  const group = await db
    .prepare('SELECT 1 AS ok FROM org_groups WHERE id = ? AND org_id = ?')
    .bind(groupId, orgId)
    .first<{ ok: number }>();
  if (!group) return { ok: false, reason: 'not_found' };
  const result = await db
    .prepare(
      `INSERT INTO org_group_members (group_id, user_id, added_at)
       SELECT ?1, ?2, ?3
       WHERE EXISTS (SELECT 1 FROM org_members WHERE org_id = ?4 AND user_id = ?2)
         AND (SELECT COUNT(*) FROM org_group_members WHERE group_id = ?1) < ?5
       ON CONFLICT DO NOTHING`,
    )
    .bind(groupId, userId, now, orgId, MAX_GROUP_MEMBERS)
    .run();
  if (result.meta.changes > 0) return { ok: true, id: groupId };
  const member = await db
    .prepare('SELECT 1 AS ok FROM org_members WHERE org_id = ? AND user_id = ?')
    .bind(orgId, userId)
    .first<{ ok: number }>();
  if (!member) return { ok: false, reason: 'not_a_member' };
  const already = await db
    .prepare('SELECT 1 AS ok FROM org_group_members WHERE group_id = ? AND user_id = ?')
    .bind(groupId, userId)
    .first<{ ok: number }>();
  return already ? { ok: true, id: groupId } : { ok: false, reason: 'too_many' };
}

export async function removeFromGroup(
  db: D1Database,
  orgId: string,
  groupId: string,
  userId: string,
): Promise<boolean> {
  const result = await db
    .prepare(
      `DELETE FROM org_group_members WHERE group_id = ? AND user_id = ?
         AND group_id IN (SELECT id FROM org_groups WHERE org_id = ?)`,
    )
    .bind(groupId, userId, orgId)
    .run();
  return result.meta.changes > 0;
}
