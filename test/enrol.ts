import { env } from 'cloudflare:workers';
import { CUSTOMER_SERVICES } from '../src/customers';

/** Enrols an organization as a customer of every app that has customers (DESIGN §4.35). */
export async function enrolInApps(orgId: string, at = 0): Promise<void> {
  await env.DB.batch(
    CUSTOMER_SERVICES.map((s) =>
      env.DB.prepare(
        `INSERT INTO org_services (org_id, service, status, enrolled_by, enrolled_at, updated_at)
         VALUES (?, ?, 'active', NULL, ?, ?) ON CONFLICT DO NOTHING`,
      ).bind(orgId, s.id, at, at),
    ),
  );
}
