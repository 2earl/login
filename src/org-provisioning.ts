import { WorkerEntrypoint } from 'cloudflare:workers';
import { audit } from './audit';
import { accountHasAddress, createOrganization, orgName } from './orgs';
import { staffRoleOf, isOwnerUser } from './staff';
import { enrol, resolveIsCustomerService } from './customers';
import { ensureCatalog, resolveAuthzOf } from './service-registry';

/**
 * Organizations set up from another 2earl service's own invitation (DESIGN §4.30), for Service
 * Bindings only; Emanet Kurumsal and KYC bind it. KYC also lets customers sign up by themselves
 * (`createSelfService`, §4.30). 2earl staff invite a company in Emanet Merkez;
 * the person invited follows the link in the email, signs in here, and the organization is created
 * with them as its owner, like a setup invitation from login's own admin.
 *
 * The same checks as a setup invitation: the account must sign in with the invited address (so a
 * forwarded link is useless), must be active, and the invitation must come from a member of 2earl
 * staff. Nothing is created otherwise.
 */
export type ProvisionResult =
  | { ok: true; orgId: string }
  | {
      ok: false;
      reason:
        | 'no_account'
        | 'wrong_address'
        | 'not_staff'
        | 'invalid_name'
        | 'full'
        | 'not_self_service'
        | 'too_many';
    };

/** The answer to `enrolSelfService`. */
export type SelfServiceEnrolment =
  | { ok: true; status: 'active' | 'suspended'; enrolled: boolean }
  | { ok: false; reason: 'not_self_service' | 'no_account' | 'not_admin' | 'not_customer' };

/**
 * Whether a service's customers may make their own organization by signing up there: its
 * manifest says `selfService` (owner, 2026-11-28: KYC customers register themselves and choose a
 * plan). login's own `/orgs/new` stays closed; the service decides who may sign up and records
 * why.
 */
async function isSelfService(env: Env, service: string): Promise<boolean> {
  return (await resolveAuthzOf(env, service))?.selfService === true;
}
/** At most this many self-service organizations per account in a day. */
export const SELF_SERVICE_PER_DAY = 3;

export class OrganizationProvisioning extends WorkerEntrypoint<Env> {
  /**
   * A customer signing up on a self-service 2earl service (`selfService` in its manifest): the organization is
   * made with the signed-in account as its owner, without an invitation. The account must be
   * active; at most `SELF_SERVICE_PER_DAY` such organizations a day per account.
   */
  async createSelfService(request: {
    ownerId: string;
    name: string;
    service: string;
  }): Promise<ProvisionResult> {
    await ensureCatalog(this.env.DB);
    const db = this.env.DB;
    const now = Math.floor(Date.now() / 1000);
    if (!(await isSelfService(this.env, request.service))) {
      return { ok: false, reason: 'not_self_service' };
    }
    const active = await db
      .prepare("SELECT 1 AS ok FROM users WHERE id = ? AND status = 'active'")
      .bind(request.ownerId)
      .first<{ ok: number }>();
    if (!active) return { ok: false, reason: 'no_account' };
    const recent = await db
      .prepare(
        `SELECT COUNT(*) AS n FROM org_members m JOIN organizations o ON o.id = m.org_id
         WHERE m.user_id = ? AND m.role = 'owner' AND o.created_at > ?`,
      )
      .bind(request.ownerId, now - 86400)
      .first<{ n: number }>();
    if ((recent?.n ?? 0) >= SELF_SERVICE_PER_DAY) return { ok: false, reason: 'too_many' };
    const name = orgName(request.name);
    if (!name) return { ok: false, reason: 'invalid_name' };
    const orgId = await createOrganization(db, now, request.ownerId, name);
    if (!orgId) return { ok: false, reason: 'full' };
    await audit(db, now, 'org.created', {
      actorUserId: request.ownerId,
      detail: { org: orgId, via: `${request.service.slice(0, 40)}:self_service` },
    });
    // Signing up on the app makes the organization its customer (DESIGN §4.35).
    await this.enrolIn(orgId, request.service, request.ownerId, now, 'self_service');
    return { ok: true, orgId };
  }

  /**
   * An owner or admin turns a self-service app (`selfService` in its manifest) on for an organization they
   * already have, instead of signing up with a second one; the app also calls it to repair an
   * organization that signed up before sign-up enrolled. An existing enrolment keeps its state:
   * a suspension by 2earl is never lifted here. Teams can't be enrolled.
   */
  async enrolSelfService(request: {
    userId: string;
    orgId: string;
    service: string;
  }): Promise<SelfServiceEnrolment> {
    await ensureCatalog(this.env.DB);
    const db = this.env.DB;
    const now = Math.floor(Date.now() / 1000);
    if (!(await isSelfService(this.env, request.service))) {
      return { ok: false, reason: 'not_self_service' };
    }
    const active = await db
      .prepare("SELECT 1 AS ok FROM users WHERE id = ? AND status = 'active'")
      .bind(request.userId)
      .first<{ ok: number }>();
    if (!active) return { ok: false, reason: 'no_account' };
    const member = await db
      .prepare('SELECT role FROM org_members WHERE org_id = ? AND user_id = ?')
      .bind(request.orgId, request.userId)
      .first<{ role: string }>();
    if (member?.role !== 'owner' && member?.role !== 'admin') {
      return { ok: false, reason: 'not_admin' };
    }
    const result = await enrol(db, now, request.orgId, request.service, request.userId);
    if (result.ok) {
      await audit(db, now, 'admin.org_app_enrolled', {
        actorUserId: request.userId,
        detail: { org: request.orgId, service: request.service, via: 'self_service' },
      });
      return { ok: true, status: 'active', enrolled: true };
    }
    if (result.reason !== 'enrolled') return { ok: false, reason: 'not_customer' };
    const row = await db
      .prepare('SELECT status FROM org_services WHERE org_id = ? AND service = ?')
      .bind(request.orgId, request.service)
      .first<{ status: 'active' | 'suspended' }>();
    return { ok: true, status: row?.status ?? 'suspended', enrolled: false };
  }

  /** Whether the account signs in with this address: to tell the invited person early. */
  async hasAddress(userId: string, email: string): Promise<boolean> {
    await ensureCatalog(this.env.DB);
    return accountHasAddress(this.env.DB, userId, email);
  }

  async create(request: {
    ownerId: string;
    email: string;
    name: string;
    invitedBy: string;
    service: string;
  }): Promise<ProvisionResult> {
    await ensureCatalog(this.env.DB);
    const db = this.env.DB;
    const now = Math.floor(Date.now() / 1000);
    const active = await db
      .prepare("SELECT 1 AS ok FROM users WHERE id = ? AND status = 'active'")
      .bind(request.ownerId)
      .first<{ ok: number }>();
    if (!active) return { ok: false, reason: 'no_account' };
    if (!(await accountHasAddress(db, request.ownerId, request.email))) {
      return { ok: false, reason: 'wrong_address' };
    }
    const inviterIsStaff =
      (await isOwnerUser(this.env, request.invitedBy)) ||
      (await staffRoleOf(this.env, request.invitedBy)) !== null;
    if (!inviterIsStaff) return { ok: false, reason: 'not_staff' };
    const name = orgName(request.name);
    if (!name) return { ok: false, reason: 'invalid_name' };
    const orgId = await createOrganization(db, now, request.ownerId, name);
    if (!orgId) return { ok: false, reason: 'full' };
    await audit(db, now, 'org.created', {
      actorUserId: request.ownerId,
      detail: { org: orgId, via: request.service.slice(0, 40), invited_by: request.invitedBy },
    });
    // An app whose staff's invitation makes a customer (KYC); others wait for their approval.
    if ((await resolveAuthzOf(this.env, request.service))?.enrolOnInvite) {
      await this.enrolIn(orgId, request.service, request.invitedBy, now, 'created');
    }
    return { ok: true, orgId };
  }

  /** Turns the app on for the new organization, recorded like a turn-on on /admin. */
  private async enrolIn(
    orgId: string,
    service: string,
    by: string,
    now: number,
    via: 'created' | 'self_service',
  ): Promise<void> {
    if (!(await resolveIsCustomerService(this.env, service))) return;
    const result = await enrol(this.env.DB, now, orgId, service, by);
    if (!result.ok) return;
    await audit(this.env.DB, now, 'admin.org_app_enrolled', {
      actorUserId: by,
      detail: { org: orgId, service, via },
    });
  }
}
