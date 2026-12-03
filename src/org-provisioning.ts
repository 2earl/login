import { WorkerEntrypoint } from 'cloudflare:workers';
import { audit } from './audit';
import { accountHasAddress, createOrganization, orgName } from './orgs';
import { staffRoleOf, isOwnerUser } from './staff';
import { enrol, resolveIsCustomerService } from './customers';
import { resolveAuthzOf } from './service-registry';
import { setting } from './config';
import { ready } from './runtime';
import { effective } from './authz/engine';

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
        | 'too_many'
        | 'wrong_service'
        | 'ref_used';
    };

/** The answer to `enrolSelfService`. */
export type SelfServiceEnrolment =
  | { ok: true; status: 'active' | 'suspended'; enrolled: boolean }
  | {
      ok: false;
      reason: 'not_self_service' | 'no_account' | 'not_admin' | 'not_customer' | 'wrong_service';
      /** With `not_customer`: 2earl staff removed the app from this organization (§4.40). */
      removed?: true;
    };

/**
 * Whether a service's customers may make their own organization by signing up there: its
 * manifest says `selfService` (owner, 2026-11-28: KYC customers register themselves and choose a
 * plan). login's own `/orgs/new` stays closed; the service decides who may sign up and records
 * why.
 */
async function isSelfService(env: Env, service: string): Promise<boolean> {
  return (await resolveAuthzOf(env, service))?.selfService === true;
}

/** The binding's props: the service the binding is for (DESIGN §4.40). */
export interface ProvisioningProps {
  service: string;
}

const REF = /^[A-Za-z0-9_.:-]{1,80}$/;

export class OrganizationProvisioning extends WorkerEntrypoint<Env, ProvisioningProps> {
  /**
   * Whether the caller may act for `service`. A binding with `props: { service }` acts for that
   * service only, so one app can't make or enrol organizations in another's name. A binding
   * without props is an app that hasn't declared itself yet: still served, as before.
   */
  private mayActFor(service: string): boolean {
    const bound = (this.ctx.props as Partial<ProvisioningProps> | undefined)?.service;
    return typeof bound !== 'string' || bound === service;
  }

  /**
   * A customer signing up on a self-service 2earl service (`selfService` in its manifest): the organization is
   * made with the signed-in account as its owner, without an invitation. The account must be
   * active; at most `setting('orgs.self_service_per_day')` such organizations a day per account.
   */
  async createSelfService(request: {
    ownerId: string;
    name: string;
    service: string;
  }): Promise<ProvisionResult> {
    await ready(this.env.DB);
    const db = this.env.DB;
    const now = Math.floor(Date.now() / 1000);
    if (!this.mayActFor(request.service)) return { ok: false, reason: 'wrong_service' };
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
    if ((recent?.n ?? 0) >= setting('orgs.self_service_per_day'))
      return { ok: false, reason: 'too_many' };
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
    await ready(this.env.DB);
    const db = this.env.DB;
    const now = Math.floor(Date.now() / 1000);
    if (!this.mayActFor(request.service)) return { ok: false, reason: 'wrong_service' };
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
    // The customer decides for itself, so a removal by 2earl staff stands (§4.40).
    const result = await enrol(db, now, request.orgId, request.service, request.userId, 'customer');
    if (result.ok) {
      await audit(db, now, 'admin.org_app_enrolled', {
        actorUserId: request.userId,
        detail: { org: request.orgId, service: request.service, via: 'self_service' },
      });
      return { ok: true, status: 'active', enrolled: true };
    }
    if (result.reason === 'removed') return { ok: false, reason: 'not_customer', removed: true };
    if (result.reason !== 'enrolled') return { ok: false, reason: 'not_customer' };
    const row = await db
      .prepare('SELECT status FROM org_services WHERE org_id = ? AND service = ?')
      .bind(request.orgId, request.service)
      .first<{ status: 'active' | 'suspended' }>();
    return { ok: true, status: row?.status ?? 'suspended', enrolled: false };
  }

  /** Whether the account signs in with this address: to tell the invited person early. */
  async hasAddress(userId: string, email: string): Promise<boolean> {
    await ready(this.env.DB);
    return accountHasAddress(this.env.DB, userId, email);
  }

  /**
   * The invited person makes the organization. `ref` names the app's invitation: asked again
   * with the same `ref` by the same account, the answer is the organization already made, so an
   * app that failed after this call doesn't leave a second one behind (§4.40).
   */
  async create(request: {
    ownerId: string;
    email: string;
    name: string;
    invitedBy: string;
    service: string;
    ref?: string;
  }): Promise<ProvisionResult> {
    await ready(this.env.DB);
    const db = this.env.DB;
    const now = Math.floor(Date.now() / 1000);
    if (!this.mayActFor(request.service)) return { ok: false, reason: 'wrong_service' };
    const ref = typeof request.ref === 'string' && REF.test(request.ref) ? request.ref : null;
    const active = await db
      .prepare("SELECT 1 AS ok FROM users WHERE id = ? AND status = 'active'")
      .bind(request.ownerId)
      .first<{ ok: number }>();
    if (!active) return { ok: false, reason: 'no_account' };
    if (!(await accountHasAddress(db, request.ownerId, request.email))) {
      return { ok: false, reason: 'wrong_address' };
    }
    if (!(await this.mayInvite(request.invitedBy, request.service))) {
      return { ok: false, reason: 'not_staff' };
    }
    if (ref) {
      const made = await db
        .prepare(
          `SELECT p.org_id, p.owner_id FROM org_provisions p
           JOIN organizations o ON o.id = p.org_id WHERE p.service = ? AND p.ref = ?`,
        )
        .bind(request.service, ref)
        .first<{ org_id: string; owner_id: string }>();
      if (made) {
        return made.owner_id === request.ownerId
          ? { ok: true, orgId: made.org_id }
          : { ok: false, reason: 'ref_used' };
      }
    }
    const name = orgName(request.name);
    if (!name) return { ok: false, reason: 'invalid_name' };
    const orgId = await createOrganization(db, now, request.ownerId, name);
    if (!orgId) return { ok: false, reason: 'full' };
    if (ref) {
      const kept = await db
        .prepare(
          `INSERT INTO org_provisions (service, ref, org_id, owner_id, created_at)
           VALUES (?, ?, ?, ?, ?) ON CONFLICT (service, ref) DO NOTHING`,
        )
        .bind(request.service, ref, orgId, request.ownerId, now)
        .run();
      if (kept.meta.changes === 0) {
        // Two requests at once for one invitation: the other one's organization stands.
        await db.prepare('DELETE FROM organizations WHERE id = ?').bind(orgId).run();
        const winner = await db
          .prepare('SELECT org_id, owner_id FROM org_provisions WHERE service = ? AND ref = ?')
          .bind(request.service, ref)
          .first<{ org_id: string; owner_id: string }>();
        return winner?.owner_id === request.ownerId
          ? { ok: true, orgId: winner.org_id }
          : { ok: false, reason: 'ref_used' };
      }
    }
    await audit(db, now, 'org.created', {
      actorUserId: request.ownerId,
      detail: {
        org: orgId,
        via: request.service.slice(0, 40),
        invited_by: request.invitedBy,
        ...(ref ? { ref } : {}),
      },
    });
    // An app whose staff's invitation makes a customer (KYC); others wait for their approval.
    if ((await resolveAuthzOf(this.env, request.service))?.enrolOnInvite) {
      await this.enrolIn(orgId, request.service, request.invitedBy, now, 'created');
    }
    return { ok: true, orgId };
  }

  /**
   * Who may invite a company to an app: 2earl staff, or the app's own staff (a member of its
   * team, say) who hold the app's `enrolPermission` across 2earl, read live. The same people who
   * may turn the app on for an organization (`Authorization.enrol`).
   */
  private async mayInvite(userId: string, service: string): Promise<boolean> {
    if ((await isOwnerUser(this.env, userId)) || (await staffRoleOf(this.env, userId)) !== null) {
      return true;
    }
    const permission = (await resolveAuthzOf(this.env, service))?.enrolPermission;
    if (!permission) return false;
    const held = await effective(this.env, {
      subject: { type: 'user', id: userId },
      service,
      orgId: null,
    });
    return held.permissions.has(permission);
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
