/**
 * A service's people (DESIGN §4.58): every account that has signed in to it or connected an app
 * to it. login adds them itself, the first time a token for the service is issued to them;
 * nobody keeps the list by hand. For a service only its team may use, the people who may use it
 * are its team (src/team-only.ts); this still shows who of them did, and when.
 */

const DAY = 24 * 60 * 60;

/** Notes that the account used the service now. Written at most once a day per person. */
export async function recordServicePerson(
  db: D1Database,
  serviceId: string,
  userId: string,
  now: number,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO service_people (service_id, user_id, first_at, last_at)
       SELECT ?1, id, ?3, ?3 FROM users WHERE id = ?2
       ON CONFLICT (service_id, user_id) DO UPDATE SET last_at = excluded.last_at
       WHERE service_people.last_at < excluded.last_at - ${String(DAY)}`,
    )
    .bind(serviceId, userId, now)
    .run();
}

export interface ServicePerson {
  userId: string;
  email: string | null;
  name: string | null;
  firstAt: number;
  lastAt: number;
  /** On the service's team. */
  team: boolean;
}

/** How many people a service has, and the most recent of them. */
export async function servicePeople(
  db: D1Database,
  serviceId: string,
  limit = 100,
): Promise<{ total: number; people: ServicePerson[] }> {
  const total = await db
    .prepare('SELECT COUNT(*) AS n FROM service_people WHERE service_id = ?')
    .bind(serviceId)
    .first<{ n: number }>();
  const { results } = await db
    .prepare(
      `SELECT p.user_id, u.primary_email, u.display_name, p.first_at, p.last_at,
              EXISTS (SELECT 1 FROM organizations o
                      JOIN org_members m ON m.org_id = o.id AND m.user_id = p.user_id
                      WHERE o.kind = 'internal' AND o.internal_service = p.service_id) AS team
       FROM service_people p JOIN users u ON u.id = p.user_id
       WHERE p.service_id = ?1
       ORDER BY p.last_at DESC, p.user_id
       LIMIT ?2`,
    )
    .bind(serviceId, limit)
    .all<{
      user_id: string;
      primary_email: string | null;
      display_name: string | null;
      first_at: number;
      last_at: number;
      team: number;
    }>();
  return {
    total: total?.n ?? 0,
    people: results.map((row) => ({
      userId: row.user_id,
      email: row.primary_email,
      name: row.display_name,
      firstAt: row.first_at,
      lastAt: row.last_at,
      team: row.team === 1,
    })),
  };
}

/** How many people each service has. */
export async function servicePeopleCounts(db: D1Database): Promise<Map<string, number>> {
  const { results } = await db
    .prepare('SELECT service_id, COUNT(*) AS n FROM service_people GROUP BY service_id')
    .all<{ service_id: string; n: number }>();
  return new Map(results.map((row) => [row.service_id, row.n]));
}

export interface UserService {
  id: string;
  /** The service's name in the registry; its id when it is no longer registered. */
  name: string;
  firstAt: number;
  lastAt: number;
}

/** The services an account has used (signed in to, or connected an app to), most recent first. */
export async function userServices(db: D1Database, userId: string): Promise<UserService[]> {
  const { results } = await db
    .prepare(
      `SELECT p.service_id, s.name, p.first_at, p.last_at
       FROM service_people p LEFT JOIN registered_services s ON s.id = p.service_id
       WHERE p.user_id = ?
       ORDER BY p.last_at DESC, p.service_id`,
    )
    .bind(userId)
    .all<{ service_id: string; name: string | null; first_at: number; last_at: number }>();
  return results.map((row) => ({
    id: row.service_id,
    name: row.name ?? row.service_id,
    firstAt: row.first_at,
    lastAt: row.last_at,
  }));
}
