import { env } from 'cloudflare:workers';

/** Turns every service in the catalog on for an organization (DESIGN §4.35, §4.38). */
export async function enrolInApps(orgId: string, at = 0): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO org_services (org_id, service, status, enrolled_by, enrolled_at, updated_at)
     SELECT ?1, id, 'active', NULL, ?2, ?2 FROM registered_services WHERE true
     ON CONFLICT DO NOTHING`,
  )
    .bind(orgId, at)
    .run();
}
