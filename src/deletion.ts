import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import { revokeAllGrants } from './account';
import { audit } from './audit';
import { deleteBackchannelLogout, dispatchBackchannelLogout } from './backchannel-logout';
import { deliverDeletionNotices } from './deletion-notices';
import { notify, noticeMail, sendMail, type NoticeContext } from './mail';
import { authorizationServer } from './oauth';
import {
  deleteOrganizationStatements,
  ownershipPlan,
  ownershipStatements,
  type OwnershipPlan,
} from './orgs';
import { deleteService, serviceUse } from './service-registry';
import { deleteServiceAccount } from './service-accounts';

/**
 * One deletion pipeline for every entity (DESIGN §4.45). Every way of deleting an account, an
 * organization, a service or an app goes through here, so each one:
 *
 * - is written down first (`deletions`), and can be resumed by the cron if a step fails;
 * - takes access away before it takes data away (sessions, then back-channel logout, then app
 *   grants), so a half-finished deletion never leaves access behind;
 * - removes everything that names the subject, not only the rows that cascade;
 * - tells the services (deletion-notices.ts) and the people who need to know.
 */

export type DeletionKind = 'user' | 'organization' | 'service' | 'client';
export type DeletionReason =
  | 'self'
  | 'staff'
  | 'organization'
  | 'directory'
  | 'temporary_expired'
  | 'api'
  | 'owner_left'
  | 'owner';

/** Attempts before a failed deletion stops being retried and waits for staff. */
export const MAX_ATTEMPTS = 8;

/** How long a deletion may say "running" before the cron treats it as interrupted. */
const STALE_RUNNING_SECONDS = 5 * 60;

export interface DeletionRow {
  id: string;
  kind: DeletionKind;
  subjectId: string;
  subjectLabel: string | null;
  reason: DeletionReason;
  requestedBy: string | null;
  state: 'scheduled' | 'running' | 'done' | 'failed' | 'cancelled';
  step: string | null;
  attempts: number;
  lastError: string | null;
  requestedAt: number;
  purgeAfter: number | null;
  finishedAt: number | null;
}

interface RawRow {
  id: string;
  kind: DeletionKind;
  subject_id: string;
  subject_label: string | null;
  reason: DeletionReason;
  requested_by: string | null;
  state: DeletionRow['state'];
  step: string | null;
  attempts: number;
  last_error: string | null;
  requested_at: number;
  purge_after: number | null;
  finished_at: number | null;
}

const toRow = (r: RawRow): DeletionRow => ({
  id: r.id,
  kind: r.kind,
  subjectId: r.subject_id,
  subjectLabel: r.subject_label,
  reason: r.reason,
  requestedBy: r.requested_by,
  state: r.state,
  step: r.step,
  attempts: r.attempts,
  lastError: r.last_error,
  requestedAt: r.requested_at,
  purgeAfter: r.purge_after,
  finishedAt: r.finished_at,
});

const errorName = (error: unknown) =>
  error instanceof Error ? error.name.slice(0, 60) : 'unknown';

/** The open deletion of a subject, if there is one. */
async function openDeletion(
  db: D1Database,
  kind: DeletionKind,
  subjectId: string,
): Promise<DeletionRow | null> {
  const row = await db
    .prepare(
      `SELECT * FROM deletions WHERE kind = ? AND subject_id = ?
         AND state IN ('scheduled', 'running', 'failed')
       ORDER BY requested_at DESC LIMIT 1`,
    )
    .bind(kind, subjectId)
    .first<RawRow>();
  return row ? toRow(row) : null;
}

async function step(db: D1Database, id: string, name: string): Promise<void> {
  await db.prepare('UPDATE deletions SET step = ? WHERE id = ?').bind(name, id).run();
}

async function failed(db: D1Database, id: string, error: unknown): Promise<void> {
  await db
    .prepare(
      `UPDATE deletions SET state = 'failed', attempts = attempts + 1, last_error = ?
       WHERE id = ?`,
    )
    .bind(errorName(error), id)
    .run();
}

/** Statements that remove what names a deleted account and doesn't go by itself. */
function forgetUserStatements(db: D1Database, userId: string): D1PreparedStatement[] {
  // Columns that record who did something, without a foreign key (0047 lists them).
  const byColumns: [string, string][] = [
    ['org_api_keys', 'created_by'],
    ['saml_idp_apps', 'created_by'],
    ['iam_policies', 'created_by'],
    ['iam_policy_attachments', 'created_by'],
    ['registered_services', 'created_by'],
    ['org_service_removals', 'removed_by'],
    ['authz_assignments', 'granted_by'],
    ['temporary_users', 'created_by'],
  ];
  return [
    ...byColumns.map(([table, column]) =>
      db.prepare(`UPDATE ${table} SET ${column} = NULL WHERE ${column} = ?`).bind(userId),
    ),
    // Staff actions name their target in the detail: the deleted account isn't named any more.
    db
      .prepare(
        `UPDATE audit_events SET detail = json_set(detail, '$.target', 'deleted account')
         WHERE detail IS NOT NULL AND json_valid(detail) AND json_extract(detail, '$.target') = ?`,
      )
      .bind(userId),
    // Agent registrations (§4.43) that named one of its addresses.
    db
      .prepare(
        `DELETE FROM device_codes WHERE login_hint IS NOT NULL AND login_hint COLLATE NOCASE IN (
           SELECT email FROM identities WHERE user_id = ?1 AND email IS NOT NULL
           UNION SELECT primary_email FROM users WHERE id = ?1 AND primary_email IS NOT NULL)`,
      )
      .bind(userId),
  ];
}

export interface DeleteUserInput {
  userId: string;
  reason: DeletionReason;
  /** Who asked: the account itself, a staff member, an organization admin. Null for the cron. */
  actor: string | null;
  ipPrefix: string | null;
  /** Send the goodbye email to the account's address (not for temporary users). */
  notify?: boolean;
  /** Where the change came from, for the goodbye email. */
  context?: NoticeContext;
  /** fetch for back-channel logout (tests pass their own). */
  fetch?: typeof fetch;
}

export type DeleteUserResult =
  { ok: true; plan: OwnershipPlan; correlationId: string } | { ok: false; deletionId: string };

/**
 * Deletes an account (DESIGN §4.45, §6.3). Steps, each safe to run again:
 *
 * 1. written down, and the account suspended with its sessions ended: it can't sign in;
 * 2. back-channel logout to every app with an OpenID Connect session for it;
 * 3. every app grant revoked, with its tokens;
 * 4. in one transaction: the rows, what names the account, and a notice for every service;
 * 5. a second sweep of grants (one made in between), the services told, the goodbye email.
 *
 * A failure leaves the ledger row `failed`; the cron runs it again (resumeDeletions).
 */
export async function deleteUser(
  env: Env,
  now: number,
  input: DeleteUserInput,
): Promise<DeleteUserResult> {
  const db = env.DB;
  const oauth = authorizationServer(env).getOAuthApi(env);
  const existing = await openDeletion(db, 'user', input.userId);
  const id = existing?.id ?? crypto.randomUUID();
  const address = await db
    .prepare('SELECT primary_email FROM users WHERE id = ?')
    .bind(input.userId)
    .first<{ primary_email: string | null }>();
  if (!address && !existing) return { ok: false, deletionId: id };

  try {
    // 1. Written down; no more sign-in.
    await db.batch([
      existing
        ? db
            .prepare("UPDATE deletions SET state = 'running', step = 'suspend' WHERE id = ?")
            .bind(id)
        : db
            .prepare(
              `INSERT INTO deletions (id, kind, subject_id, reason, requested_by, state, step,
                 requested_at)
               VALUES (?, 'user', ?, ?, ?, 'running', 'suspend', ?)`,
            )
            .bind(id, input.userId, input.reason, input.actor, now),
      db
        .prepare("UPDATE users SET status = 'suspended', updated_at = ? WHERE id = ?")
        .bind(now, input.userId),
      db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(input.userId),
    ]);

    // 2. Apps with an OpenID Connect session hear that it ended (needs the grants, so first).
    await step(db, id, 'logout');
    await dispatchBackchannelLogout(env, input.fetch ?? fetch, {
      now,
      userId: input.userId,
    }).catch((error: unknown) => {
      console.error('back-channel logout failed', errorName(error));
    });

    // 3. No app keeps access.
    await step(db, id, 'grants');
    const revoked = await revokeAllGrants(oauth, input.userId);

    // 4. The data.
    await step(db, id, 'rows');
    const { plan, correlationId } = await deleteUserRows(db, now, input, revoked, id);

    // 5. Anything made in between, then everyone who needs to know.
    await revokeAllGrants(oauth, input.userId);
    await deliverDeletionNotices(env, now).catch((error: unknown) => {
      console.error('deletion notices failed', errorName(error));
    });
    for (const passed of plan.passed) {
      await notify(env, passed.to, { kind: 'org_owner', org: passed.name }, input.context).catch(
        () => undefined,
      );
    }
    if (input.notify !== false && address?.primary_email) {
      await sendMail(
        env,
        address.primary_email,
        noticeMail({ kind: 'account_deleted' }, input.context),
      ).catch(() => false);
    }
    return { ok: true, plan, correlationId };
  } catch (error) {
    console.error('account deletion failed', errorName(error));
    await failed(db, id, error).catch(() => undefined);
    return { ok: false, deletionId: id };
  }
}

/** Step 4: one transaction. Returns what happened to the account's organizations. */
async function deleteUserRows(
  db: D1Database,
  now: number,
  input: DeleteUserInput,
  revoked: number,
  deletionId: string,
): Promise<{ plan: OwnershipPlan; correlationId: string }> {
  const userId = input.userId;
  const correlationId = `deleted:${crypto.randomUUID()}`;
  // Organizations it alone owns pass to the next person in line, or go with it (DESIGN §4.14).
  const plan = await ownershipPlan(db, userId);
  await db.batch([
    ...ownershipStatements(db, now, plan),
    ...plan.passed.map((p) =>
      db
        .prepare(
          `INSERT INTO audit_events (id, at, event, actor_user_id, client_id, ip_prefix, detail)
           VALUES (?, ?, 'org.ownership_passed', ?, NULL, NULL, ?)`,
        )
        .bind(crypto.randomUUID(), now, p.to, JSON.stringify({ org: p.orgId })),
    ),
    db
      .prepare('UPDATE audit_events SET actor_user_id = ? WHERE actor_user_id = ?')
      .bind(correlationId, userId),
    db.prepare('DELETE FROM login_tx WHERE user_id = ?').bind(userId),
    // Codes sent to the account's addresses, used or not: they hold the address.
    db
      .prepare(
        `DELETE FROM email_codes WHERE user_id = ?1
            OR email IN (SELECT subject FROM identities WHERE user_id = ?1 AND provider = 'email')`,
      )
      .bind(userId),
    // The invitation goes too: while sign-up is closed, signing in again needs a new one.
    db
      .prepare(
        `DELETE FROM allowlist
         WHERE (kind = 'google_sub'
                AND value IN (SELECT subject FROM identities WHERE user_id = ?1 AND provider = 'google'))
            OR (kind = 'email' AND value = (SELECT primary_email FROM users WHERE id = ?1))
            OR (kind = 'email'
                AND value IN (SELECT subject FROM identities WHERE user_id = ?1 AND provider = 'email'))`,
      )
      .bind(userId),
    ...forgetUserStatements(db, userId),
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM mfa_factors WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM identities WHERE user_id = ?').bind(userId),
    // Undelivered account events naming the account (DESIGN §4.51): its deletion notice says it all.
    db.prepare('DELETE FROM account_events WHERE payload LIKE ?').bind(`%"user":"${userId}"%`),
    db.prepare('DELETE FROM users WHERE id = ?').bind(userId),
    db
      .prepare(
        `INSERT INTO audit_events (id, at, event, actor_user_id, client_id, ip_prefix, detail)
         VALUES (?, ?, 'user.deleted', ?, NULL, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        now,
        correlationId,
        input.ipPrefix,
        JSON.stringify({ grants: revoked, reason: input.reason }),
      ),
    // Every service is told to delete its data too, also one that is switched off.
    db
      .prepare(
        `INSERT INTO deletion_notices (service, user_id, created_at, next_attempt_at)
         SELECT id, ?1, ?2, ?2 FROM registered_services WHERE true
         ON CONFLICT (service, user_id) DO NOTHING`,
      )
      .bind(userId, now),
    // The ledger forgets whom it was about: the correlation ID links only to re-keyed log entries.
    db
      .prepare(
        `UPDATE deletions SET state = 'done', step = NULL, subject_id = ?, last_error = NULL,
           finished_at = ?
         WHERE id = ?`,
      )
      .bind(correlationId, now, deletionId),
    // A deletion made by someone who is themselves this account: they are gone too.
    db
      .prepare('UPDATE deletions SET requested_by = ? WHERE requested_by = ?')
      .bind(correlationId, userId),
  ]);
  return { plan, correlationId };
}

// ---- Organizations ------------------------------------------------------------------------------

export interface ScheduleOrgInput {
  orgId: string;
  reason: DeletionReason;
  actor: string | null;
  /** Days until the data goes. 0: at once. */
  graceDays: number;
}

export type ScheduleOrgResult =
  | { ok: true; purgeAfter: number; deletionId: string; immediate: boolean }
  | { ok: false; reason: 'unknown' | 'already' };

/**
 * Deletes an organization (DESIGN §4.45). Access ends at once: it is suspended (every place that
 * checks an organization asks for `active`), its service accounts lose their tokens, and its
 * owners are told. Its data goes after the grace period, when the cron purges it; until then
 * staff can restore it as it was.
 */
export async function scheduleOrganizationDeletion(
  env: Env,
  now: number,
  input: ScheduleOrgInput,
): Promise<ScheduleOrgResult> {
  const db = env.DB;
  const org = await db
    .prepare('SELECT name, status, delete_requested_at FROM organizations WHERE id = ?')
    .bind(input.orgId)
    .first<{ name: string; status: 'active' | 'suspended'; delete_requested_at: number | null }>();
  if (!org) return { ok: false, reason: 'unknown' };
  if (org.delete_requested_at !== null) return { ok: false, reason: 'already' };
  const purgeAfter = now + Math.max(0, input.graceDays) * 86_400;
  const id = crypto.randomUUID();
  const owners = await db
    .prepare("SELECT user_id FROM org_members WHERE org_id = ? AND role = 'owner'")
    .bind(input.orgId)
    .all<{ user_id: string }>();
  await db.batch([
    db
      .prepare(
        `INSERT INTO deletions (id, kind, subject_id, subject_label, reason, requested_by, state,
           step, requested_at, purge_after)
         VALUES (?, 'organization', ?, ?, ?, ?, 'scheduled', 'suspended', ?, ?)`,
      )
      .bind(id, input.orgId, org.name, input.reason, input.actor, now, purgeAfter),
    db
      .prepare(
        `UPDATE organizations SET status_before_delete = status, status = 'suspended',
           delete_requested_at = ?1, purge_after = ?2, updated_at = ?1
         WHERE id = ?3`,
      )
      .bind(now, purgeAfter, input.orgId),
  ]);
  // Machine access ends now, not at the purge.
  await revokeOrgMachineTokens(env, input.orgId).catch((error: unknown) => {
    console.error('org machine revocation failed', errorName(error));
  });
  for (const owner of owners.results) {
    await notify(env, owner.user_id, {
      kind: 'org_deletion_scheduled',
      org: org.name,
      purgeAfter,
      immediate: input.graceDays === 0,
    }).catch(() => undefined);
  }
  if (input.graceDays === 0) await purgeOrganization(env, now, id);
  return { ok: true, purgeAfter, deletionId: id, immediate: input.graceDays === 0 };
}

/** Revokes the tokens of every service account of the organization (they stay, disabled by suspension). */
async function revokeOrgMachineTokens(env: Env, orgId: string): Promise<void> {
  const oauth = authorizationServer(env).getOAuthApi(env);
  const { results } = await env.DB.prepare('SELECT id FROM service_accounts WHERE org_id = ?')
    .bind(orgId)
    .all<{ id: string }>();
  for (const account of results) await revokeAllGrants(oauth, account.id);
}

/** Undoes a scheduled organization deletion: back to the status it had. */
export async function restoreOrganization(
  db: D1Database,
  now: number,
  orgId: string,
): Promise<boolean> {
  const [updated] = await db.batch([
    db
      .prepare(
        `UPDATE organizations SET status = COALESCE(status_before_delete, 'active'),
           status_before_delete = NULL, delete_requested_at = NULL, purge_after = NULL,
           updated_at = ?
         WHERE id = ? AND delete_requested_at IS NOT NULL`,
      )
      .bind(now, orgId),
    db
      .prepare(
        `UPDATE deletions SET state = 'cancelled', finished_at = ?
         WHERE kind = 'organization' AND subject_id = ? AND state IN ('scheduled', 'failed')`,
      )
      .bind(now, orgId),
  ]);
  return (updated?.meta.changes ?? 0) > 0;
}

/** The purge: the organization's rows go, and the services that keep data for it are told. */
async function purgeOrganization(env: Env, now: number, deletionId: string): Promise<boolean> {
  const db = env.DB;
  const row = await db
    .prepare("SELECT subject_id FROM deletions WHERE id = ? AND kind = 'organization'")
    .bind(deletionId)
    .first<{ subject_id: string }>();
  if (!row) return false;
  const orgId = row.subject_id;
  try {
    await db
      .prepare("UPDATE deletions SET state = 'running', step = 'purge' WHERE id = ?")
      .bind(deletionId)
      .run();
    // Service accounts through their own path: tokens, library clients (trigger → clean-up).
    const accounts = await db
      .prepare('SELECT id FROM service_accounts WHERE org_id = ?')
      .bind(orgId)
      .all<{ id: string }>();
    for (const account of accounts.results) await deleteServiceAccount(env, orgId, account.id);
    const exists = await db
      .prepare('SELECT 1 AS ok FROM organizations WHERE id = ?')
      .bind(orgId)
      .first<{ ok: number }>();
    await db.batch([
      ...(exists ? deleteOrganizationStatements(db, now, orgId) : []),
      db
        .prepare(
          `UPDATE deletions SET state = 'done', step = NULL, last_error = NULL, finished_at = ?
           WHERE id = ?`,
        )
        .bind(now, deletionId),
    ]);
    await audit(db, now, 'org.purged', { detail: { org: orgId } });
    await deliverDeletionNotices(env, now).catch(() => undefined);
    return true;
  } catch (error) {
    console.error('organization purge failed', errorName(error));
    await failed(db, deletionId, error).catch(() => undefined);
    return false;
  }
}

// ---- Services and apps --------------------------------------------------------------------------

export type DeleteServiceEverywhereResult =
  | { ok: true; organizations: number; serviceAccounts: number }
  | { ok: false; reason: 'unknown' | 'team' | 'failed' };

/**
 * Takes a service out of the catalog even while organizations use it (DESIGN §4.45): turned off
 * for each of them first (recorded as staff's removal), its service accounts deleted, then the
 * service itself, its custom roles and what names its permissions. Its app team, if any, must be
 * deleted first: an organization is not removed as a side effect.
 */
export async function deleteServiceEverywhere(
  env: Env,
  now: number,
  serviceId: string,
  actor: string | null,
  ledgerId?: string,
): Promise<DeleteServiceEverywhereResult> {
  const db = env.DB;
  const rec = await db
    .prepare('SELECT name, resource, endpoints_json FROM registered_services WHERE id = ?')
    .bind(serviceId)
    .first<{ name: string; resource: string; endpoints_json: string | null }>();
  if (!rec) return { ok: false, reason: 'unknown' };
  const use = await serviceUse(db, serviceId);
  if (use.team) return { ok: false, reason: 'team' };
  const id = ledgerId ?? crypto.randomUUID();
  await db
    .prepare(
      `INSERT INTO deletions (id, kind, subject_id, subject_label, reason, requested_by, state,
         step, requested_at)
       VALUES (?, 'service', ?, ?, 'staff', ?, 'running', 'unenrol', ?)
       ON CONFLICT (id) DO UPDATE SET state = 'running', step = 'unenrol'`,
    )
    .bind(id, serviceId, rec.name, actor, now)
    .run();
  try {
    const endpoints = (() => {
      try {
        const parsed = JSON.parse(rec.endpoints_json ?? '[]') as { resource?: unknown }[];
        return parsed.map((e) => e.resource).filter((r): r is string => typeof r === 'string');
      } catch {
        return [];
      }
    })();
    const resources = [rec.resource, ...endpoints];
    const marks = resources.map(() => '?').join(', ');
    const accounts = await db
      .prepare(`SELECT id, org_id FROM service_accounts WHERE resource IN (${marks})`)
      .bind(...resources)
      .all<{ id: string; org_id: string }>();
    await step(db, id, 'service_accounts');
    for (const account of accounts.results) {
      await deleteServiceAccount(env, account.org_id, account.id);
    }
    await step(db, id, 'catalog');
    const prefix = `${serviceId}:%`;
    await db.batch([
      db.prepare('DELETE FROM org_services WHERE service = ?').bind(serviceId),
      db.prepare('DELETE FROM org_service_removals WHERE service = ?').bind(serviceId),
      // Custom roles of the service (their assignments go by trigger), and built-in ones held.
      db.prepare('DELETE FROM authz_roles WHERE service = ?').bind(serviceId),
      db.prepare('DELETE FROM authz_assignments WHERE role LIKE ?').bind(prefix),
      // Nobody is left to deliver these to.
      db.prepare('DELETE FROM deletion_notices WHERE service = ?').bind(serviceId),
      db.prepare('DELETE FROM org_deletion_notices WHERE service = ?').bind(serviceId),
    ]);
    const removed = await deleteService(db, serviceId);
    if (!removed.ok) throw new Error(`delete_service_${removed.reason}`);
    await db
      .prepare(`UPDATE deletions SET state = 'done', step = NULL, finished_at = ? WHERE id = ?`)
      .bind(now, id)
      .run();
    return {
      ok: true,
      organizations: use.organizations,
      serviceAccounts: accounts.results.length,
    };
  } catch (error) {
    console.error('service deletion failed', errorName(error));
    await failed(db, id, error).catch(() => undefined);
    return { ok: false, reason: 'failed' };
  }
}

/**
 * Unregisters an app (DESIGN §4.45): every grant to it revoked first (the library deletes only the
 * client), then the client and everything that names it.
 */
export async function deleteClient(
  env: Env,
  now: number,
  clientId: string,
  actor: string | null,
  reason: DeletionReason = 'staff',
  ledgerId?: string,
): Promise<boolean> {
  const db = env.DB;
  const oauth = authorizationServer(env).getOAuthApi(env);
  const client = await oauth.lookupClient(clientId).catch(() => null);
  if (!client) {
    // Already gone (a retry after the client went): finish the ledger row.
    if (ledgerId) {
      await db
        .prepare(`UPDATE deletions SET state = 'done', step = NULL, finished_at = ? WHERE id = ?`)
        .bind(now, ledgerId)
        .run();
    }
    return false;
  }
  const id = ledgerId ?? crypto.randomUUID();
  await db
    .prepare(
      `INSERT INTO deletions (id, kind, subject_id, subject_label, reason, requested_by, state,
         step, requested_at)
       VALUES (?, 'client', ?, ?, ?, ?, 'running', 'grants', ?)
       ON CONFLICT (id) DO UPDATE SET state = 'running', step = 'grants'`,
    )
    .bind(id, clientId, client.clientName ?? null, reason, actor, now)
    .run();
  try {
    await revokeClientGrants(db, oauth, clientId);
    await step(db, id, 'client');
    await oauth.deleteClient(clientId);
    await deleteBackchannelLogout(db, clientId);
    await db.batch([
      db.prepare('DELETE FROM trusted_clients WHERE client_id = ?').bind(clientId),
      db.prepare('DELETE FROM org_app_access WHERE client_id = ?').bind(clientId),
      db.prepare('DELETE FROM device_codes WHERE client_id = ?').bind(clientId),
      db.prepare('DELETE FROM pushed_requests WHERE client_id = ?').bind(clientId),
      db
        .prepare(`UPDATE deletions SET state = 'done', step = NULL, finished_at = ? WHERE id = ?`)
        .bind(now, id),
    ]);
    return true;
  } catch (error) {
    console.error('app deletion failed', errorName(error));
    await failed(db, id, error).catch(() => undefined);
    return false;
  }
}

/**
 * Revokes every grant to a client. The library lists grants per user only, so every account is
 * walked, 200 at a time. Service accounts hold no grants to other clients.
 */
async function revokeClientGrants(
  db: D1Database,
  oauth: OAuthHelpers,
  clientId: string,
): Promise<number> {
  let revoked = 0;
  let after = '';
  for (;;) {
    const { results } = await db
      .prepare('SELECT id FROM users WHERE id > ? ORDER BY id LIMIT 200')
      .bind(after)
      .all<{ id: string }>();
    if (results.length === 0) break;
    for (const { id } of results) {
      let cursor: string | undefined;
      do {
        const page = await oauth.listUserGrants(id, { limit: 1000, ...(cursor ? { cursor } : {}) });
        for (const grant of page.items) {
          if (grant.clientId === clientId) {
            await oauth.revokeGrant(grant.id, id);
            revoked += 1;
          }
        }
        cursor = page.cursor;
      } while (cursor);
    }
    after = results[results.length - 1]?.id ?? '';
  }
  return revoked;
}

// ---- The cron and the list ------------------------------------------------------------------------

/**
 * Runs what is due (every 15 minutes): failed or interrupted deletions again, and organizations
 * whose grace period is over. Returns how many finished.
 */
export async function resumeDeletions(env: Env, now: number): Promise<number> {
  const { results } = await env.DB.prepare(
    `SELECT * FROM deletions
     WHERE (state = 'failed' AND attempts < ?1)
        OR (state = 'running' AND requested_at <= ?2)
        OR (state = 'scheduled' AND kind = 'organization' AND purge_after <= ?3)
     ORDER BY requested_at LIMIT 20`,
  )
    .bind(MAX_ATTEMPTS, now - STALE_RUNNING_SECONDS, now)
    .all<RawRow>();
  let done = 0;
  for (const raw of results) {
    const row = toRow(raw);
    if (row.kind === 'user') {
      const result = await deleteUser(env, now, {
        userId: row.subjectId,
        reason: row.reason,
        actor: row.requestedBy,
        ipPrefix: null,
        notify: false,
      });
      if (result.ok) done += 1;
    } else if (row.kind === 'organization') {
      if (row.purgeAfter !== null && row.purgeAfter > now) continue;
      if (await purgeOrganization(env, now, row.id)) done += 1;
    } else if (row.kind === 'service') {
      const result = await deleteServiceEverywhere(
        env,
        now,
        row.subjectId,
        row.requestedBy,
        row.id,
      );
      if (result.ok) done += 1;
      else if (result.reason === 'unknown') {
        await env.DB.prepare(
          "UPDATE deletions SET state = 'done', step = NULL, finished_at = ? WHERE id = ?",
        )
          .bind(now, row.id)
          .run();
      }
    } else {
      const ok = await deleteClient(env, now, row.subjectId, row.requestedBy, row.reason, row.id);
      if (ok) done += 1;
    }
  }
  return done;
}

/** For /admin/deletions: newest first. */
export async function listDeletions(
  db: D1Database,
  filter: { state?: string | null; kind?: string | null } = {},
  limit = 200,
): Promise<DeletionRow[]> {
  const { results } = await db
    .prepare(
      `SELECT * FROM deletions
       WHERE (?1 IS NULL OR state = ?1) AND (?2 IS NULL OR kind = ?2)
       ORDER BY requested_at DESC LIMIT ?3`,
    )
    .bind(filter.state ?? null, filter.kind ?? null, limit)
    .all<RawRow>();
  return results.map(toRow);
}

export async function deletionById(db: D1Database, id: string): Promise<DeletionRow | null> {
  const row = await db.prepare('SELECT * FROM deletions WHERE id = ?').bind(id).first<RawRow>();
  return row ? toRow(row) : null;
}

/** Lets a deletion that stopped after MAX_ATTEMPTS run again on the next cron. */
export async function retryDeletion(db: D1Database, id: string): Promise<boolean> {
  const result = await db
    .prepare("UPDATE deletions SET attempts = 0 WHERE id = ? AND state = 'failed'")
    .bind(id)
    .run();
  return result.meta.changes > 0;
}
