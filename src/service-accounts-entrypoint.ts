import { WorkerEntrypoint } from 'cloudflare:workers';
import { audit } from './audit';
import type { CredentialInput } from './machine-credentials';
import {
  addCredential,
  createServiceAccount,
  deleteServiceAccount,
  listServiceAccounts,
  removeCredential,
  serviceAccount,
  resolveServiceAccountScopes,
  serviceAccountView,
  updateServiceAccount,
  type ServiceAccountView,
} from './service-accounts';
import { resolveService } from './service-registry';
import { loadConfig, setting } from './config';

/**
 * Service accounts managed from inside an app (DESIGN §4.33, phase 14): KYC's console shows a
 * customer's API keys and makes new ones without sending them to login. A named entrypoint for
 * Service Bindings, bound with `props: { service: "<app>" }`: the app sees and touches only its
 * own resource's accounts.
 *
 * Every call names the person acting; login checks, live, that they are an owner or admin of the
 * organization and active, and, for a change, that they confirmed a second factor in the last 15
 * minutes (`aal2At`, which the app takes from the person's login token). An app can't act
 * without a person, and a person can't act beyond their organization. Changes are recorded in the
 * organization's activity with `via: <app>`.
 */
export interface Actor {
  userId: string;
  /** When the person last confirmed a second factor (from their login token); null: never. */
  aal2At: number | null;
}

export type Refusal =
  | 'not_admin'
  | 'second_factor_required'
  | 'not_found'
  | 'invalid_name'
  | 'invalid_resource'
  | 'resource_not_granted'
  | 'invalid_scopes'
  | 'invalid_networks'
  | 'too_many'
  | 'too_many_secrets'
  | 'last_credential'
  | 'invalid_keys'
  | 'invalid_uri'
  | 'invalid_issuer'
  | 'invalid_subject'
  | 'invalid_audience'
  | 'invalid_expiry'
  | 'invalid_kind';

export class ServiceAccounts extends WorkerEntrypoint<Env, { service?: string }> {
  private async resource(): Promise<{ service: string; resource: string }> {
    await loadConfig(this.env.DB);
    const service = (this.ctx.props as { service?: string } | undefined)?.service;
    const found = typeof service === 'string' ? await resolveService(this.env, service) : undefined;
    if (!found || !service)
      throw new Error('bind ServiceAccounts with props: { service: "<your service ID>" }');
    return { service, resource: found.resource(this.env) };
  }

  /** The person may manage the organization's accounts: owner or admin, active, in an active one. */
  private async may(orgId: string, actor: Actor, change: boolean): Promise<Refusal | null> {
    await loadConfig(this.env.DB);
    const row = await this.env.DB.prepare(
      `SELECT m.role FROM org_members m
       JOIN organizations o ON o.id = m.org_id AND o.status = 'active'
       JOIN users u ON u.id = m.user_id AND u.status = 'active'
       WHERE m.org_id = ? AND m.user_id = ?`,
    )
      .bind(orgId, actor.userId)
      .first<{ role: string }>();
    if (row?.role !== 'owner' && row?.role !== 'admin') return 'not_admin';
    const now = Math.floor(Date.now() / 1000);
    if (
      change &&
      (actor.aal2At === null || now - actor.aal2At > setting('mfa.app_step_up_minutes'))
    ) {
      return 'second_factor_required';
    }
    return null;
  }

  private async mine(orgId: string, accountId: string): Promise<boolean> {
    const a = await serviceAccount(this.env.DB, accountId);
    return a !== null && a.orgId === orgId && a.resource === (await this.resource()).resource;
  }

  private async record(
    actor: Actor,
    event:
      | 'org.service_account_created'
      | 'org.service_account_deleted'
      | 'org.service_account_credential_added'
      | 'org.service_account_credential_removed'
      | 'org.service_account_updated',
    detail: Record<string, string>,
  ): Promise<void> {
    await audit(this.env.DB, Math.floor(Date.now() / 1000), event, {
      actorUserId: actor.userId,
      detail: { ...detail, via: (await this.resource()).service },
    });
  }

  /** The organization's accounts for this app, and the scopes one may be given. */
  async list(q: {
    orgId: string;
    actor: Actor;
  }): Promise<
    { ok: true; accounts: ServiceAccountView[]; scopes: string[] } | { ok: false; reason: Refusal }
  > {
    const refused = await this.may(q.orgId, q.actor, false);
    if (refused) return { ok: false, reason: refused };
    const { resource } = await this.resource();
    return {
      ok: true,
      accounts: (await listServiceAccounts(this.env.DB, q.orgId)).filter(
        (a) => a.resource === resource,
      ),
      scopes: await resolveServiceAccountScopes(this.env, resource),
    };
  }

  async create(q: {
    orgId: string;
    actor: Actor;
    name: string;
    scopes: string[];
    credential: CredentialInput;
    networks?: string[];
  }): Promise<
    | { ok: true; account: ServiceAccountView; secret: string | null }
    | { ok: false; reason: Refusal }
  > {
    const refused = await this.may(q.orgId, q.actor, true);
    if (refused) return { ok: false, reason: refused };
    const made = await createServiceAccount(this.env, Math.floor(Date.now() / 1000), {
      orgId: q.orgId,
      name: q.name,
      resource: (await this.resource()).resource,
      scopes: q.scopes,
      credential: q.credential,
      networks: q.networks ?? [],
      createdBy: q.actor.userId,
    });
    if (!made.ok) return made;
    await this.record(q.actor, 'org.service_account_created', {
      org: q.orgId,
      service_account: made.account.id,
      resource: made.account.resource,
      scope: made.account.scopes.join(' '),
      auth: made.account.credentials.map((c) => c.kind).join(' '),
    });
    return made;
  }

  async addCredential(q: {
    orgId: string;
    actor: Actor;
    accountId: string;
    credential: CredentialInput;
  }): Promise<
    | { ok: true; account: ServiceAccountView; secret: string | null }
    | { ok: false; reason: Refusal }
  > {
    const refused = await this.may(q.orgId, q.actor, true);
    if (refused) return { ok: false, reason: refused };
    if (!(await this.mine(q.orgId, q.accountId))) return { ok: false, reason: 'not_found' };
    const added = await addCredential(
      this.env,
      Math.floor(Date.now() / 1000),
      q.accountId,
      q.credential,
      q.actor.userId,
    );
    if (!added.ok) return added;
    await this.record(q.actor, 'org.service_account_credential_added', {
      org: q.orgId,
      service_account: q.accountId,
      kind: added.credentials.map((c) => c.kind).join(' '),
      credential: added.credentials.map((c) => c.id).join(' '),
    });
    const account = await serviceAccountView(this.env.DB, q.accountId);
    if (!account) return { ok: false, reason: 'not_found' };
    return { ok: true, account, secret: added.secret };
  }

  async removeCredential(q: {
    orgId: string;
    actor: Actor;
    accountId: string;
    credentialId: string;
  }): Promise<{ ok: true } | { ok: false; reason: Refusal }> {
    const refused = await this.may(q.orgId, q.actor, true);
    if (refused) return { ok: false, reason: refused };
    if (!(await this.mine(q.orgId, q.accountId))) return { ok: false, reason: 'not_found' };
    const removed = await removeCredential(this.env.DB, q.accountId, q.credentialId);
    if (!removed.ok) return removed;
    await this.record(q.actor, 'org.service_account_credential_removed', {
      org: q.orgId,
      service_account: q.accountId,
      credential: removed.credential.id,
      kind: removed.credential.kind,
    });
    return { ok: true };
  }

  async update(q: {
    orgId: string;
    actor: Actor;
    accountId: string;
    name?: string;
    scopes?: string[];
    networks?: string[];
    status?: 'active' | 'disabled';
  }): Promise<{ ok: true; account: ServiceAccountView } | { ok: false; reason: Refusal }> {
    const refused = await this.may(q.orgId, q.actor, true);
    if (refused) return { ok: false, reason: refused };
    if (!(await this.mine(q.orgId, q.accountId))) return { ok: false, reason: 'not_found' };
    const updated = await updateServiceAccount(this.env, q.accountId, {
      ...(q.name !== undefined ? { name: q.name } : {}),
      ...(q.scopes !== undefined ? { scopes: q.scopes } : {}),
      ...(q.networks !== undefined ? { networks: q.networks } : {}),
      ...(q.status !== undefined ? { status: q.status } : {}),
    });
    if (!updated.ok) return updated;
    await this.record(q.actor, 'org.service_account_updated', {
      org: q.orgId,
      service_account: q.accountId,
      scope: updated.account.scopes.join(' '),
      networks: updated.account.networks.join(' '),
      status: updated.account.status,
    });
    const account = await serviceAccountView(this.env.DB, q.accountId);
    if (!account) return { ok: false, reason: 'not_found' };
    return { ok: true, account };
  }

  async remove(q: {
    orgId: string;
    actor: Actor;
    accountId: string;
  }): Promise<{ ok: true } | { ok: false; reason: Refusal }> {
    const refused = await this.may(q.orgId, q.actor, true);
    if (refused) return { ok: false, reason: refused };
    if (!(await this.mine(q.orgId, q.accountId))) return { ok: false, reason: 'not_found' };
    const gone = await deleteServiceAccount(this.env, q.orgId, q.accountId);
    if (!gone) return { ok: false, reason: 'not_found' };
    await this.record(q.actor, 'org.service_account_deleted', {
      org: q.orgId,
      service_account: q.accountId,
    });
    return { ok: true };
  }
}
