import { ensureCatalog } from './service-registry';
import { IDENTITY, authzServices, serviceById } from './services';

/**
 * Which organization uses which service, and app teams (DESIGN §4.35, §4.38).
 *
 * - **Services per organization.** A company or institution that uses 2earl is one login
 *   organization. It uses a service only after 2earl staff turned that service on for it
 *   (`org_services`): only then does the service appear in the organization (service accounts,
 *   token exchange, roles), and only while it is on and active do its people hold anything
 *   there. This holds for every service in the catalog, not only the ones with customers of their
 *   own. Contracts, plans and data processing terms are agreed outside login.
 * - **Customer apps.** An app whose manifest says `customers` (Emanet, KYC) may also turn itself
 *   on for an organization (`enrolPermission`, `enrolOnInvite`, sign-up) and list its customers.
 * - **App teams.** Each app may have one internal organization: its members are that app's staff,
 *   given the app's platform roles inside it (`teamDefaults` and assignments), instead of on
 *   /admin/team. A team is never a customer. Only the 2earl owner makes one.
 */

export type EnrolmentStatus = 'active' | 'suspended';

export interface Enrolment {
  service: string;
  status: EnrolmentStatus;
  enrolledAt: number;
  updatedAt: number;
}

/** Apps whose organizations are their customers: they may turn themselves on for one. */
export async function resolveIsCustomerService(env: Env, service: string): Promise<boolean> {
  await ensureCatalog(env.DB);
  return serviceById(service)?.authz?.customers === true;
}

/** Apps that can have a team: every app with roles across 2earl, but login itself. */
export async function teamServices(db: D1Database) {
  await ensureCatalog(db);
  return authzServices().filter(
    (s) =>
      s.id !== IDENTITY.id &&
      Object.values(s.authz.roles).some((role) => role.assignable === 'platform'),
  );
}

/**
 * The service's name as people know it, from the catalog as this isolate last read it; for a
 * service that is switched off or gone, its ID.
 */
export function serviceName(service: string): string {
  if (service === IDENTITY.id) return IDENTITY.name;
  return serviceById(service)?.name ?? service;
}

/** The services turned on for an organization (active or suspended) that are in the catalog. */
export async function enrolmentsOf(db: D1Database, orgId: string): Promise<Enrolment[]> {
  const { results } = await db
    .prepare(
      `SELECT service, status, enrolled_at, updated_at FROM org_services
       WHERE org_id = ? ORDER BY enrolled_at`,
    )
    .bind(orgId)
    .all<{ service: string; status: EnrolmentStatus; enrolled_at: number; updated_at: number }>();
  const allowed = new Set((await ensureCatalog(db)).map((s) => s.id));
  return results
    .filter((r) => allowed.has(r.service))
    .map((r) => ({
      service: r.service,
      status: r.status,
      enrolledAt: r.enrolled_at,
      updatedAt: r.updated_at,
    }));
}

/** The services an organization may use now (turned on and active). */
export async function activeServicesOf(db: D1Database, orgId: string): Promise<Set<string>> {
  return new Set(
    (await enrolmentsOf(db, orgId)).filter((e) => e.status === 'active').map((e) => e.service),
  );
}

export type EnrolResult =
  { ok: true } | { ok: false; reason: 'unknown_service' | 'not_customer' | 'enrolled' | 'removed' };

/** Whether 2earl staff took this service away from the organization (DESIGN §4.40). */
export async function removedByStaff(
  db: D1Database,
  orgId: string,
  service: string,
): Promise<boolean> {
  const row = await db
    .prepare('SELECT 1 AS ok FROM org_service_removals WHERE org_id = ? AND service = ?')
    .bind(orgId, service)
    .first<{ ok: number }>();
  return row !== null;
}

/**
 * Turns a service on for a customer organization: any service in the catalog. Teams can't be
 * enrolled (a trigger also refuses).
 *
 * `by` says who decides (DESIGN §4.40). `staff`: 2earl staff, or the app's staff who hold its
 * `enrolPermission`; this also lifts an earlier removal. `customer`: the organization's own
 * owner or admin at a self-service app; refused (`removed`) while staff's removal stands.
 */
export async function enrol(
  db: D1Database,
  now: number,
  orgId: string,
  service: string,
  by: string | null,
  decidedBy: 'staff' | 'customer' = 'staff',
): Promise<EnrolResult> {
  await ensureCatalog(db);
  if (!serviceById(service)) return { ok: false, reason: 'unknown_service' };
  const org = await db
    .prepare('SELECT kind FROM organizations WHERE id = ?')
    .bind(orgId)
    .first<{ kind: string }>();
  if (org?.kind !== 'customer') return { ok: false, reason: 'not_customer' };
  if (decidedBy === 'customer' && (await removedByStaff(db, orgId, service))) {
    return { ok: false, reason: 'removed' };
  }
  const [result] = await db.batch([
    db
      .prepare(
        `INSERT INTO org_services (org_id, service, status, enrolled_by, enrolled_at, updated_at)
         VALUES (?1, ?2, 'active', ?3, ?4, ?4) ON CONFLICT DO NOTHING`,
      )
      .bind(orgId, service, by, now),
    ...(decidedBy === 'staff'
      ? [
          db
            .prepare('DELETE FROM org_service_removals WHERE org_id = ? AND service = ?')
            .bind(orgId, service),
        ]
      : []),
  ]);
  return (result?.meta.changes ?? 0) > 0 ? { ok: true } : { ok: false, reason: 'enrolled' };
}

/** Suspends or resumes an enrolment. False when the organization isn't enrolled there. */
export async function setEnrolmentStatus(
  db: D1Database,
  now: number,
  orgId: string,
  service: string,
  status: EnrolmentStatus,
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE org_services SET status = ?3, updated_at = ?4
       WHERE org_id = ?1 AND service = ?2 AND status <> ?3`,
    )
    .bind(orgId, service, status, now)
    .run();
  return result.meta.changes > 0;
}

/**
 * Ends an enrolment. The organization's roles in the app stay (given again with a new
 * enrolment, they count again); the app keeps or deletes its own data by its own rules.
 */
export async function unenrol(
  db: D1Database,
  orgId: string,
  service: string,
  removed?: { by: string | null; now: number },
): Promise<boolean> {
  const [result] = await db.batch([
    db.prepare('DELETE FROM org_services WHERE org_id = ? AND service = ?').bind(orgId, service),
    // Staff's removal stands until staff turn the service on again (DESIGN §4.40).
    ...(removed
      ? [
          db
            .prepare(
              `INSERT INTO org_service_removals (org_id, service, removed_by, removed_at)
               SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM organizations WHERE id = ?1)
               ON CONFLICT (org_id, service) DO UPDATE SET
                 removed_by = excluded.removed_by, removed_at = excluded.removed_at`,
            )
            .bind(orgId, service, removed.by, removed.now),
        ]
      : []),
  ]);
  return (result?.meta.changes ?? 0) > 0;
}

export interface Customer {
  orgId: string;
  name: string;
  status: EnrolmentStatus;
  /** The organization itself is suspended by 2earl: the app should treat it as suspended. */
  orgActive: boolean;
  enrolledAt: number;
}

/** An app's customers, for the app (Authorization entrypoint) and the admin pages. */
export async function customersOf(
  db: D1Database,
  service: string,
  limit = 1000,
): Promise<Customer[]> {
  const { results } = await db
    .prepare(
      `SELECT s.org_id, o.name, s.status, o.status AS org_status, s.enrolled_at
       FROM org_services s JOIN organizations o ON o.id = s.org_id
       WHERE s.service = ? ORDER BY o.name COLLATE NOCASE LIMIT ?`,
    )
    .bind(service, limit)
    .all<{
      org_id: string;
      name: string;
      status: EnrolmentStatus;
      org_status: string;
      enrolled_at: number;
    }>();
  return results.map((r) => ({
    orgId: r.org_id,
    name: r.name,
    status: r.status,
    orgActive: r.org_status === 'active',
    enrolledAt: r.enrolled_at,
  }));
}

export interface Team {
  service: string;
  orgId: string;
  name: string;
  members: number;
}

/** Each app's team, where one exists. */
export async function teams(db: D1Database): Promise<Team[]> {
  const { results } = await db
    .prepare(
      `SELECT o.internal_service AS service, o.id, o.name,
              (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id) AS members
       FROM organizations o WHERE o.kind = 'internal' ORDER BY o.internal_service`,
    )
    .all<{ service: string; id: string; name: string; members: number }>();
  return results.map((r) => ({
    service: r.service,
    orgId: r.id,
    name: r.name,
    members: r.members,
  }));
}

/** The team an organization is (its app), or null for a customer. */
export async function teamOf(db: D1Database, orgId: string): Promise<string | null> {
  const row = await db
    .prepare("SELECT internal_service FROM organizations WHERE id = ? AND kind = 'internal'")
    .bind(orgId)
    .first<{ internal_service: string }>();
  return row?.internal_service ?? null;
}

export type TeamResult =
  { ok: true; orgId: string } | { ok: false; reason: 'unknown_service' | 'exists' };

/** Makes an app's team with `ownerId` as its first owner. One per app. */
export async function createTeam(
  db: D1Database,
  now: number,
  service: string,
  ownerId: string,
  idFor: () => string,
): Promise<TeamResult> {
  if (!(await teamServices(db)).some((s) => s.id === service)) {
    return { ok: false, reason: 'unknown_service' };
  }
  const id = idFor();
  const name = `${serviceName(service)} team`;
  const [org] = await db.batch([
    db
      .prepare(
        `INSERT INTO organizations (id, name, kind, internal_service, created_at, updated_at)
         VALUES (?1, ?2, 'internal', ?3, ?4, ?4) ON CONFLICT DO NOTHING`,
      )
      .bind(id, name, service, now),
    db
      .prepare(
        `INSERT INTO org_members (org_id, user_id, role, joined_at)
         SELECT ?1, ?2, 'owner', ?3 WHERE EXISTS (SELECT 1 FROM organizations WHERE id = ?1)`,
      )
      .bind(id, ownerId, now),
  ]);
  return (org?.meta.changes ?? 0) > 0 ? { ok: true, orgId: id } : { ok: false, reason: 'exists' };
}
