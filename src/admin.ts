import { NEVER_ASSIGNABLE } from './authz/login-manifest';
import { listAllOpenSupport, openSupport } from './authz/requests';
import { assignRole, listAssignments, revokeAssignment } from './authz/store';
import type { Hono } from 'hono';
import { revokeAllGrants } from './account';
import {
  MAX_ATTEMPTS,
  deleteClient,
  deleteServiceEverywhere,
  listDeletions,
  restoreOrganization,
  retryDeletion,
  scheduleOrganizationDeletion,
} from './deletion';
import { isValidLogoutUri, logoutEverywhere, setBackchannelLogout } from './backchannel-logout';
import {
  createSamlIdpApp,
  deleteSamlIdpApp,
  listSamlIdpApps,
  setSamlIdpAppEnabled,
} from './saml-idp';
import {
  LOG_FILTERS,
  adminAppsPage,
  adminInvitationsPage,
  adminSignInPage,
  adminUserPage,
  type AdminSignInMethod,
  adminLogPage,
  adminNeedsFactorPage,
  adminOrgPage,
  adminDeletionsPage,
  adminTemporaryPage,
  adminApiKeysPage,
  adminOrgsPage,
  adminOverviewPage,
  adminServicePeoplePage,
  adminServicesPage,
  adminSettingsPage,
  adminTeamPage,
  adminUsersPage,
  type AdminOrgDetail,
  type AdminView,
  type AdminInvitation,
  type AdminOrg,
  type AdminRegisteredApp,
  type AdminUser,
} from './admin-pages';
import { servicePeople, servicePeopleCounts, userServices } from './service-people';
import { groupApps } from './app-groups';
import { connectedApps } from './connected-apps';
import type { Deps } from './app';
import { untrustAllStatement } from './known-devices';
import { audit, type AuditEvent } from './audit';
import {
  clientIp,
  isSameOrigin,
  underRateLimit,
  workerCtx,
  type AppContext,
  type AppEnv,
} from './http';
import {
  deliverDeletionNotices,
  hasWebhookSecret,
  pendingNotices,
  retryDeadNotices,
  rotateWebhookSecret,
} from './deletion-notices';
import { createTeam, enrol, setEnrolmentStatus, teams, unenrol } from './customers';
import {
  deleteService,
  listServices,
  resolveAllResources,
  resolveAllServices,
  resolveAuthzServices,
  resolveService,
  resolveServiceForResource,
  resolveSystemRole,
  resolveTeamServices,
  getService,
  serviceUse,
  setServiceEnabled,
  upsertService,
} from './service-registry';
import { createResourceServer, deleteResourceServer, listResourceServers } from './introspection';
import { isStepUpFresh, listFactors, mfaRequired, remainingRecoveryCodes } from './mfa';
import {
  PURPOSES,
  createTemporaryUser,
  extendTemporaryUser,
  isTemporary,
  listTemporaryUsers,
  resetTemporaryPassword,
  temporaryDomain,
  type TemporaryPurpose,
} from './temporary-users';
import { randomToken } from './crypto';
import { setSignupMode, signupMode } from './settings';
import { adminGuidePage } from './guide';
import {
  SIGN_IN_METHODS,
  SWITCHABLE,
  cannotTurnOff,
  enabledMethods,
  onlyWayCounts,
  setMethod,
} from './sign-in-methods';
import { clientScopePolicy, setClientScopePolicy } from './authz/client-policy';
import { authzenEnabled, setAuthzenEnabled } from './authz/authzen';
import { authorizationServer } from './oauth';
import {
  ITEMS,
  setting,
  resetSetting,
  resetText,
  saveSetting,
  saveText,
  settingText,
  TEXT_ITEMS,
  textIsSet,
  type TextKey,
  type TextKind,
  validText,
  settingIsSet,
  settingValue,
  type SettingKey,
} from './config';
import { notFoundPage } from './pages';
import { deliverAccountEvents, eventBacklog, retryDeadEvents } from './account-events';
import { mailHealth } from './mail-health';
import { ADMIN_PAGE, cursorOf, pageOf, parseCursor } from './paging';
import { createPlatformKey, listPlatformKeys, revokePlatformKey } from './platform-api';
import { passwordState, requirePasswordChange, unlockPassword } from './passwords';
import { captchaSecretSet, clearCaptchaSecret, saveCaptchaSecret } from './captcha';
import { listSessions, type Session } from './sessions';
import { removeAccount } from './sign-in';
import { ssoOnSql } from './managed';
import { notify, orgSetupMail, sendMail } from './mail';
import {
  createSetupInvitation,
  listSetupInvitations,
  markResent,
  setupInvitation,
  withdrawSetupInvitation,
} from './org-setup';
import { noticeContext } from './sign-in';
import {
  grantStaff,
  isGrantableStaffRole,
  listStaff,
  revokeStaff,
  staffCan,
  staffRoleOf,
  type StaffRole,
} from './staff';

/**
 * /admin (DESIGN §4.6, §4.29): 2earl staff only (the owner, admins, support), and only with a
 * second factor (D11, whatever MFA_REQUIRED says). Changes need the second factor from the last
 * 15 minutes. Each page and action asks `staffCan` what the role may do. Everyone else, and staff
 * asking for what their role can't do, get the same 404 as a page that doesn't exist.
 */

const LOG_LIMIT = 200;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const NOTICES: Record<string, string> = {
  method_on: 'Sign-in method turned on.',
  method_off: 'Sign-in method turned off. Its button is gone from the sign-in page.',
  suspended: 'User suspended, signed out and disconnected from their apps.',
  reactivated: 'User reactivated.',
  mfa_reset: 'Second factor reset. The user sets up a new one at their next sign-in.',
  deleted: 'Account deleted.',
  invited: 'Invitation added.',
  already_invited: 'That address is already invited.',
  withdrawn: 'Invitation withdrawn.',
  trusted: 'App marked as verified.',
  untrusted: 'Verification removed.',
  unregistered: 'App deleted and its access revoked.',
  rs_deleted: 'Resource server credentials revoked.',
  scope_policy_enforce:
    'First-party permissions are enforced: other apps asking for them are refused.',
  scope_policy_report: 'First-party permissions are reported, not refused.',
  authzen_on: 'The authorization API is on at /access/v1 for resource servers.',
  authzen_off: 'The authorization API over HTTP is off.',
  signup_open: 'Sign-up is open. Anyone can create an account.',
  signup_invite: 'Sign-up is closed. New accounts need an invitation.',
  org_suspended: 'Organization suspended.',
  org_reactivated: 'Organization reactivated.',
  org_deleted: 'Organization deleted.',
  password_unlocked: 'Password unlocked.',
  password_change_required: 'They choose a new password at their next sign-in with it.',
  org_scheduled:
    'Organization scheduled for deletion. Access ended now; its data goes after the grace period, and it can be restored until then.',
  org_restored: 'Organization restored as it was.',
  signed_out: 'Signed out everywhere and disconnected from their apps. They were told by email.',
  setup_sent: 'Invitation sent. It works for 14 days.',
  setup_resent: 'Invitation sent again. It works for another 14 days.',
  setup_withdrawn: 'Invitation withdrawn.',
  staff_granted: 'Role given. They were told by email.',
  staff_revoked: 'Removed from staff. They were told by email.',
  platform_given: 'Role given. It applies from their next request.',
  platform_taken: 'Role taken back.',
  app_enrolled: 'The organization can use the app now.',
  app_suspended: 'The organization’s use of the app is suspended.',
  app_resumed: 'The organization can use the app again.',
  app_removed: 'The organization no longer uses the app.',
};

/** Errors a redirect names by code, so no text from the address bar is shown. */
const ERRORS: Record<string, string> = {
  app_unknown: 'Choose one of 2earl’s apps.',
  app_enrolled: 'It already uses that app.',
  app_not_customer: 'An app’s team can’t use apps as a customer.',
  app_unchanged: 'Nothing to change.',
  app_not_enrolled: 'It doesn’t use that app.',
  confirm: 'Tick the box to confirm.',
};

function isLoopback(url: URL): boolean {
  return ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
}

/** Redirect URIs for a registered public client: https, or http on a loopback address. */
function parseRedirectUris(text: string): string[] | null {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (lines.length === 0 || lines.length > 10) return null;
  for (const line of lines) {
    let url: URL;
    try {
      url = new URL(line);
    } catch {
      return null;
    }
    const ok =
      (url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(url))) &&
      !url.hash &&
      !url.username &&
      !url.password;
    if (!ok) return null;
  }
  return lines;
}

export { isOwnerUser } from './staff';

interface Staff {
  session: Session;
  role: StaffRole;
}

export function registerAdminRoutes(app: Hono<AppEnv>, deps: Deps): void {
  /** A staff member allowed `need`, or a response that ends the request. */
  async function staff(
    c: AppContext,
    need: (role: StaffRole) => boolean = staffCan.view,
  ): Promise<Staff | Response> {
    const session = c.get('session');
    if (!session) {
      const url = new URL(c.req.url);
      return c.redirect(`/login?return_to=${encodeURIComponent(url.pathname + url.search)}`, 303);
    }
    const role = await staffRoleOf(c.env, session.user.id);
    if (!role) return c.html(notFoundPage(), 404);
    if (!session.hasFactor) return c.html(adminNeedsFactorPage(), 403);
    // An aal1 session never gets here (the second-factor gate sends it to /mfa), but don't rely on it.
    if (session.aal !== 'aal2') return c.redirect('/mfa?return_to=%2Fadmin', 303);
    if (!need(role)) return c.html(notFoundPage(), 404);
    return { session, role };
  }

  /** Staff check for changes: same-origin, rate-limited, fresh second factor. */
  async function staffForChange(
    c: AppContext,
    back: string,
    need: (role: StaffRole) => boolean,
  ): Promise<Staff | Response> {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'admin'))) return c.json({ error: 'rate_limited' }, 429);
    const result = await staff(c, need);
    if (result instanceof Response) return result;
    if (!isStepUpFresh(result.session, deps.now(), setting('mfa.admin_step_up_minutes'))) {
      return c.redirect(`/mfa?step_up=1&return_to=${encodeURIComponent(back)}`, 303);
    }
    return result;
  }

  async function record(
    c: AppContext,
    session: Session,
    event: AuditEvent,
    detail: Record<string, string | number | boolean | null>,
  ) {
    await audit(c.env.DB, deps.now(), event, {
      actorUserId: session.user.id,
      ipPrefix: clientIp(c),
      detail,
    });
  }

  const flash = (c: AppContext, role: StaffRole): AdminView => ({
    role,
    notice: NOTICES[c.req.query('done') ?? ''],
    error: ERRORS[c.req.query('error') ?? ''],
  });
  const oauth = (c: AppContext) => authorizationServer(c.env).getOAuthApi(c.env);

  // What needs attention, and the state of 2earl at a glance (DESIGN §4.6).
  app.get('/admin', async (c) => {
    const who = await staff(c);
    if (who instanceof Response) return who;
    const db = c.env.DB;
    const now = deps.now();
    const [counts, perApp, team, setup, pending, mode, policy, reports, recent] = await Promise.all(
      [
        db
          .prepare(
            `SELECT (SELECT COUNT(*) FROM users) AS users,
                  (SELECT COUNT(*) FROM users WHERE status = 'suspended') AS suspended,
                  (SELECT COUNT(*) FROM organizations WHERE kind = 'customer') AS customers,
                  (SELECT COUNT(*) FROM organizations WHERE kind = 'customer' AND status = 'suspended') AS suspended_orgs,
                  (SELECT COUNT(*) FROM organizations o WHERE o.kind = 'customer'
                     AND NOT EXISTS (SELECT 1 FROM org_services s WHERE s.org_id = o.id)) AS unused,
                  (SELECT COUNT(*) FROM staff) AS staff,
                  (SELECT COUNT(*) FROM temporary_users WHERE expires_at > ?1) AS temp_users,
                  (SELECT COUNT(*) FROM support_access s JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
                     WHERE s.ended_at IS NULL AND s.expires_at > ?1) AS open_support`,
          )
          .bind(now)
          .first<{
            users: number;
            suspended: number;
            customers: number;
            suspended_orgs: number;
            unused: number;
            staff: number;
            temp_users: number;
            open_support: number;
          }>(),
        db
          .prepare(
            `SELECT service, SUM(status = 'active') AS active, SUM(status = 'suspended') AS suspended
           FROM org_services GROUP BY service`,
          )
          .all<{ service: string; active: number; suspended: number }>(),
        teams(db),
        listSetupInvitations(db, now),
        pendingNotices(db),
        signupMode(c.env),
        clientScopePolicy(db),
        db
          .prepare(
            `SELECT COUNT(*) AS n FROM audit_events
           WHERE event = 'authz.scope_policy_would_refuse' AND at > ?`,
          )
          .bind(now - 7 * 86400)
          .first<{ n: number }>(),
        db
          .prepare(
            `SELECT e.at, e.event, e.client_id, e.ip_prefix, e.detail, e.actor_user_id, u.primary_email
           FROM audit_events e LEFT JOIN users u ON u.id = e.actor_user_id
           ORDER BY e.at DESC, e.id LIMIT 8`,
          )
          .all<{
            at: number;
            event: string;
            client_id: string | null;
            ip_prefix: string | null;
            detail: string | null;
            actor_user_id: string | null;
            primary_email: string | null;
          }>(),
      ],
    );
    return c.html(
      adminOverviewPage({
        ...flash(c, who.role),
        users: counts?.users ?? 0,
        suspendedUsers: counts?.suspended ?? 0,
        customers: counts?.customers ?? 0,
        suspendedOrgs: counts?.suspended_orgs ?? 0,
        unusedOrgs: counts?.unused ?? 0,
        staff: counts?.staff ?? 0,
        tempUsers: counts?.temp_users ?? 0,
        openSupport: counts?.open_support ?? 0,
        apps: (await resolveAllServices(c.env)).map((service) => {
          const row = perApp.results.find((r) => r.service === service.id);
          return {
            service: service.id,
            name: service.name,
            active: row?.active ?? 0,
            suspended: row?.suspended ?? 0,
            team: team.find((t) => t.service === service.id)?.orgId ?? null,
          };
        }),
        waitingSetups: setup.filter((i) => i.usedAt === null && i.expiresAt > now).length,
        pendingNotices: pending.reduce((sum, p) => sum + p.count, 0),
        signup: mode,
        scopePolicy: policy,
        scopeReports: reports?.n ?? 0,
        mail: await mailHealth(db, now),
        deadEvents: [...(await eventBacklog(db)).values()].reduce((n, b) => n + b.dead, 0),
        recent: recent.results.map((row) => ({
          at: row.at,
          event: row.event,
          account:
            row.primary_email ??
            (row.actor_user_id?.startsWith('deleted:') ? 'deleted account' : row.actor_user_id),
          clientId: row.client_id,
          ipPrefix: row.ip_prefix,
          detail: row.detail,
        })),
      }),
    );
  });

  // ---- Users --------------------------------------------------------------------------------

  type UserFilter = 'all' | 'active' | 'suspended' | 'staff' | 'managed' | 'no_mfa';
  type UserSort = 'newest' | 'oldest';

  const USERS_WHERE = `(?1 = '' OR u.primary_email LIKE ?2 ESCAPE '\\' OR u.display_name LIKE ?2 ESCAPE '\\'
          OR u.id = ?1
          OR u.id IN (SELECT user_id FROM identities WHERE email LIKE ?2 ESCAPE '\\'))
        AND (?6 = 'all'
          OR (?6 = 'active' AND u.status = 'active')
          OR (?6 = 'suspended' AND u.status = 'suspended')
          OR (?6 = 'staff' AND EXISTS (SELECT 1 FROM staff s WHERE s.user_id = u.id))
          OR (?6 = 'managed' AND u.managed_by IS NOT NULL)
          OR (?6 = 'no_mfa' AND NOT EXISTS (SELECT 1 FROM mfa_factors f WHERE f.user_id = u.id)))`;
  const likeOf = (query: string) => `%${query.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;

  /**
   * Accounts with keyset pagination, status/attribute filter, and sort order (built for millions
   * of users via composite indexes on `users(created_at, id)` and `users(status, created_at, id)`).
   */
  async function listUsers(
    c: AppContext,
    query = '',
    after: { at: number; id: string } | null = null,
    limit = ADMIN_PAGE,
    filter: UserFilter = 'all',
    sort: UserSort = 'newest',
  ): Promise<{ users: AdminUser[]; next: string | null }> {
    const like = likeOf(query);
    const cursorClause =
      sort === 'oldest'
        ? '(?3 IS NULL OR u.created_at > ?3 OR (u.created_at = ?3 AND u.id > ?4))'
        : '(?3 IS NULL OR u.created_at < ?3 OR (u.created_at = ?3 AND u.id < ?4))';
    const orderClause =
      sort === 'oldest' ? 'u.created_at ASC, u.id ASC' : 'u.created_at DESC, u.id DESC';
    const { results } = await c.env.DB.prepare(
      `SELECT u.id, u.status, u.display_name, u.primary_email, u.created_at,
              (SELECT subject FROM identities WHERE user_id = u.id AND provider = 'google') AS subject,
              (SELECT MAX(last_login_at) FROM identities WHERE user_id = u.id) AS last_login_at,
              (SELECT GROUP_CONCAT(provider) FROM identities WHERE user_id = u.id) AS methods,
              (SELECT COUNT(*) FROM mfa_factors f WHERE f.user_id = u.id) AS factors,
              (SELECT name FROM organizations WHERE id = u.managed_by) AS managed_by,
              u.deactivated_at,
              (SELECT role FROM staff s WHERE s.user_id = u.id) AS staff_role
       FROM users u
       WHERE ${USERS_WHERE}
         AND ${cursorClause}
       ORDER BY ${orderClause} LIMIT ?5`,
    )
      .bind(query, like, after?.at ?? null, after?.id ?? '', limit + 1, filter)
      .all<{
        id: string;
        status: string;
        display_name: string | null;
        primary_email: string | null;
        created_at: number;
        subject: string | null;
        last_login_at: number | null;
        methods: string | null;
        factors: number;
        managed_by: string | null;
        deactivated_at: number | null;
        staff_role: 'admin' | 'support' | null;
      }>();
    const { page, next } = pageOf(results, limit);
    const users = page.map((row): AdminUser => ({
      id: row.id,
      email: row.primary_email,
      name: row.display_name,
      status: row.status,
      createdAt: row.created_at,
      lastSignInAt: row.last_login_at,
      factors: row.factors,
      methods: (row.methods ?? '').split(',').filter(Boolean).sort(),
      staff:
        c.env.OWNER_GOOGLE_SUB.length > 0 && row.subject === c.env.OWNER_GOOGLE_SUB
          ? 'owner'
          : row.staff_role,
      managedBy: row.managed_by,
      deactivatedByOrg: row.deactivated_at !== null,
    }));
    return { users, next };
  }

  /** How many accounts match `query` and `filter`, for the count above the list. */
  async function countUsers(
    c: AppContext,
    query = '',
    filter: UserFilter = 'all',
  ): Promise<number> {
    const row = await c.env.DB.prepare(
      `SELECT COUNT(*) AS n FROM users u WHERE ${USERS_WHERE.replaceAll('?6', '?3')}`,
    )
      .bind(query, likeOf(query), filter)
      .first<{ n: number }>();
    return row?.n ?? 0;
  }

  /** One page of /admin/users, from the request's `q`, `filter`, `sort`, `limit`, and `after`. */
  async function usersView(c: AppContext) {
    const query = (c.req.query('q') ?? '').trim().slice(0, 254);
    const after = parseCursor(c.req.query('after'));
    const rawFilter = c.req.query('filter') ?? 'all';
    const filter: UserFilter = (
      ['all', 'active', 'suspended', 'staff', 'managed', 'no_mfa'] as const
    ).includes(rawFilter as UserFilter)
      ? (rawFilter as UserFilter)
      : 'all';
    const sort: UserSort = c.req.query('sort') === 'oldest' ? 'oldest' : 'newest';
    const rawLimit = Number(c.req.query('limit') ?? ADMIN_PAGE);
    const limit = rawLimit === 25 || rawLimit === 50 || rawLimit === 100 ? rawLimit : ADMIN_PAGE;
    const [{ users, next }, total] = await Promise.all([
      listUsers(c, query, after, limit, filter, sort),
      countUsers(c, query, filter),
    ]);
    return { users, next, total, query, filter, sort, limit, paged: after !== null };
  }

  app.get('/admin/users', async (c) => {
    const who = await staff(c);
    if (who instanceof Response) return who;
    return c.html(
      adminUsersPage({
        ...(await usersView(c)),
        pending: await pendingNotices(c.env.DB),
        ...flash(c, who.role),
      }),
    );
  });

  // One account, for helping its person (DESIGN §4.29). Opening it is in the security log.
  app.get('/admin/users/:id', async (c) => {
    const who = await staff(c);
    if (who instanceof Response) return who;
    const id = c.req.param('id');
    const user = (await listUsers(c, id)).users.find((u) => u.id === id);
    if (!user) return c.html(notFoundPage(), 404);
    const db = c.env.DB;
    const now = deps.now();
    const [orgRows, identities, factors, recovery, devices, apps, services, events] =
      await Promise.all([
        db
          .prepare(
            `SELECT o.id AS orgId, o.name, m.role, o.internal_service AS team FROM org_members m
           JOIN organizations o ON o.id = m.org_id WHERE m.user_id = ? ORDER BY o.name`,
          )
          .bind(id)
          .all<{ orgId: string; name: string; role: string; team: string | null }>(),
        db
          .prepare(
            'SELECT provider, email, last_login_at FROM identities WHERE user_id = ? ORDER BY created_at',
          )
          .bind(id)
          .all<{ provider: string; email: string | null; last_login_at: number }>(),
        listFactors(db, id),
        remainingRecoveryCodes(db, id),
        listSessions(db, c.env.SESSION_PEPPER, now, id, ''),
        connectedApps(oauth(c), id, c.env).catch(() => []),
        userServices(db, id),
        db
          .prepare(
            `SELECT at, event, client_id, ip_prefix, detail FROM audit_events
           WHERE actor_user_id = ?1 OR json_extract(detail, '$.target') = ?1
           ORDER BY at DESC LIMIT 25`,
          )
          .bind(id)
          .all<{
            at: number;
            event: string;
            client_id: string | null;
            ip_prefix: string | null;
            detail: string | null;
          }>(),
      ]);
    await record(c, who.session, 'admin.user_viewed', { target: id });
    return c.html(
      adminUserPage({
        ...flash(c, who.role),
        user,
        orgs: orgRows.results,
        identities: identities.results.map((i) => ({
          provider: i.provider,
          email: i.email,
          lastLoginAt: i.last_login_at,
        })),
        password: await passwordState(c.env.DB, user.id),
        factors: factors.map((f) => ({
          kind: f.kind,
          label: f.label,
          createdAt: f.createdAt,
          lastUsedAt: f.lastUsedAt,
        })),
        recoveryLeft: recovery,
        devices: devices.map((d) => ({
          device: d.device,
          lastSeenAt: d.lastSeenAt,
          createdAt: d.createdAt,
          method: d.method,
        })),
        apps: groupApps(apps),
        services,
        events: events.results.map((e) => ({
          at: e.at,
          event: e.event,
          account: null,
          clientId: e.client_id,
          ipPrefix: e.ip_prefix,
          detail: e.detail,
        })),
      }),
    );
  });

  app.post('/admin/users', async (c) => {
    const who = await staffForChange(c, '/admin/users', staffCan.signOutUsers);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    const userId = form.get('user');
    const fail = async (error: string) =>
      c.html(
        adminUsersPage({
          role,
          ...(await usersView(c)),
          pending: await pendingNotices(c.env.DB),
          error,
        }),
        400,
      );

    if (typeof userId !== 'string') return fail('No user given.');
    if (userId === session.user.id) return fail('You can’t change your own account here.');
    const exists = await c.env.DB.prepare('SELECT 1 AS ok FROM users WHERE id = ?')
      .bind(userId)
      .first<{ ok: number }>();
    if (!exists) return fail('That user no longer exists.');
    if (!staffCan.actOn(role, await staffRoleOf(c.env, userId))) {
      return fail('Staff accounts are managed by the owner.');
    }
    if (action !== 'sign_out' && !staffCan.manageUsers(role)) {
      return fail('Your role can’t do that. Ask an admin.');
    }
    const now = deps.now();

    switch (action) {
      case 'sign_out': {
        // For someone who lost a device or fears a session was taken: every session and app
        // grant ends; the account stays as it is, and they can sign in again at once.
        await c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId).run();
        await logoutEverywhere(c.env, deps.fetch, now, userId);
        const grants = await revokeAllGrants(oauth(c), userId);
        await record(c, session, 'admin.user_signed_out', { target: userId, grants });
        workerCtx(c).waitUntil(
          notify(c.env, userId, { kind: 'staff_signed_out' }, noticeContext(c, now)),
        );
        return c.redirect('/admin/users?done=signed_out', 303);
      }
      case 'suspend': {
        await c.env.DB.batch([
          c.env.DB.prepare(
            // 2earl's own suspension: an organization can't lift it (DESIGN §4.18).
            `UPDATE users SET status = 'suspended', deactivated_at = NULL, delete_after = NULL,
               updated_at = ? WHERE id = ?`,
          ).bind(now, userId),
          c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId),
        ]);
        await logoutEverywhere(c.env, deps.fetch, now, userId);
        const grants = await revokeAllGrants(oauth(c), userId);
        await record(c, session, 'admin.user_suspended', { target: userId, grants });
        return c.redirect('/admin/users?done=suspended', 303);
      }
      case 'reactivate':
        await c.env.DB.prepare(
          `UPDATE users SET status = 'active', deactivated_at = NULL, delete_after = NULL,
             updated_at = ? WHERE id = ?`,
        )
          .bind(now, userId)
          .run();
        await record(c, session, 'admin.user_reactivated', { target: userId });
        return c.redirect('/admin/users?done=reactivated', 303);
      // Email and password (DESIGN §4.46). Staff never see or set a password.
      case 'unlock_password':
        if (await unlockPassword(c.env.DB, userId)) {
          await record(c, session, 'admin.password_unlocked', { target: userId });
        }
        return c.redirect(`/admin/users/${encodeURIComponent(userId)}?done=password_unlocked`, 303);
      case 'require_password_change':
        if (await requirePasswordChange(c.env.DB, userId)) {
          await record(c, session, 'admin.password_change_required', { target: userId });
        }
        return c.redirect(
          `/admin/users/${encodeURIComponent(userId)}?done=password_change_required`,
          303,
        );
      case 'reset_mfa':
        // For a user who lost every factor and every recovery code (DESIGN §4.7). Their sessions
        // end, so the next sign-in starts from Google and, if required, a new enrolment.
        await c.env.DB.batch([
          c.env.DB.prepare('DELETE FROM mfa_factors WHERE user_id = ?').bind(userId),
          c.env.DB.prepare('DELETE FROM recovery_codes WHERE user_id = ?').bind(userId),
          c.env.DB.prepare(
            'UPDATE users SET mfa_failed_attempts = 0, mfa_locked_until = NULL WHERE id = ?',
          ).bind(userId),
          c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId),
          untrustAllStatement(c.env.DB, userId),
        ]);
        await record(c, session, 'admin.mfa_reset', { target: userId });
        return c.redirect('/admin/users?done=mfa_reset', 303);
      case 'delete':
        if (form.get('confirm') !== 'on') return fail('Tick the box to confirm the deletion.');
        // The same pipeline as every deletion (DESIGN §4.45); a failure is retried by the cron.
        if (!(await removeAccount(c, now, userId, { reason: 'staff', actor: session.user.id }))) {
          return fail(
            'The deletion couldn’t finish. Access was taken away; it is tried again on its own (Deletions).',
          );
        }
        // The target's own events were re-keyed by the deletion; this one names no one.
        await record(c, session, 'admin.user_deleted', {});
        return c.redirect('/admin/users?done=deleted', 303);
      default:
        return fail('Unknown action.');
    }
  });

  // ---- Invitations ----------------------------------------------------------------------------

  async function listInvitations(c: AppContext): Promise<AdminInvitation[]> {
    const { results } = await c.env.DB.prepare(
      `SELECT a.id, a.kind, a.value, a.created_at, u.primary_email
       FROM allowlist a
       LEFT JOIN identities i ON (a.kind = 'google_sub' AND i.provider = 'google' AND i.subject = a.value)
                              OR (a.kind = 'email' AND i.provider = 'email' AND i.subject = a.value)
       LEFT JOIN users u ON u.id = i.user_id
       ORDER BY a.created_at`,
    ).all<{
      id: string;
      kind: 'email' | 'google_sub';
      value: string;
      created_at: number;
      primary_email: string | null;
    }>();
    return results.map((row) => ({
      id: row.id,
      kind: row.kind,
      value: row.value,
      accountEmail: row.primary_email,
      used: row.primary_email !== null,
      createdAt: row.created_at,
      isOwner: row.kind === 'google_sub' && row.value === c.env.OWNER_GOOGLE_SUB,
    }));
  }

  const invitationsHtml = async (c: AppContext, view: AdminView) =>
    adminInvitationsPage({
      invitations: await listInvitations(c),
      locked: (await signupMode(c.env)) === 'invite',
      ...view,
    });

  app.get('/admin/guide', async (c) => {
    const who = await staff(c, staffCan.view);
    if (who instanceof Response) return who;
    return c.html(adminGuidePage());
  });

  // ---- Sign-in methods (DESIGN §4.36) ----------------------------------------------------------

  const signInHtml = async (c: AppContext, view: AdminView) => {
    const on = await enabledMethods(c.env);
    const only = await onlyWayCounts(c.env.DB);
    const off = new Set(
      (
        await c.env.DB.prepare(
          "SELECT key FROM settings WHERE key LIKE 'method.%' AND value = 'off'",
        ).all<{ key: string }>()
      ).results.map((r) => r.key.slice('method.'.length)),
    );
    const methods: AdminSignInMethod[] = [];
    for (const m of SIGN_IN_METHODS) {
      const state = m.planned
        ? 'planned'
        : !m.ready(c.env)
          ? 'not_set_up'
          : on.has(m.id)
            ? 'on'
            : off.has(m.id)
              ? 'off'
              : 'on';
      const facts: AdminSignInMethod['facts'] = [];
      if (m.id === 'google') {
        facts.push(
          {
            label: 'Client ID',
            value:
              (c.env.GOOGLE_CLIENT_ID as string).length > 0 ? c.env.GOOGLE_CLIENT_ID : 'Not set',
            code: true,
          },
          {
            label: 'Client secret',
            value: c.env.GOOGLE_CLIENT_SECRET ? 'Set (Worker secret)' : 'Not set',
          },
          {
            label: 'Redirect URI to register at Google',
            value: `${new URL(c.req.url).origin}/callback/google`,
            code: true,
          },
        );
      }
      methods.push({
        id: m.id,
        name: m.name,
        what: m.what,
        state,
        onlyWay: only[m.id] ?? 0,
        locked: state === 'on' ? await cannotTurnOff(c.env, m.id) : null,
        ...(m.planned ? { planned: m.planned } : {}),
        facts,
      });
    }
    const sso = await c.env.DB.prepare(
      `SELECT COUNT(*) AS n FROM organizations o WHERE o.status = 'active' AND ${ssoOnSql('o.id')}`,
    ).first<{ n: number }>();
    return adminSignInPage({ ...view, methods, sso: sso?.n ?? 0 });
  };

  app.get('/admin/sign-in', async (c) => {
    const who = await staff(c, staffCan.manageSignUp);
    if (who instanceof Response) return who;
    return c.html(await signInHtml(c, flash(c, who.role)));
  });

  app.post('/admin/sign-in', async (c) => {
    const who = await staffForChange(c, '/admin/sign-in', staffCan.manageSignUp);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    const method = form.get('method');
    const id = SWITCHABLE.find((m) => m === method);
    if (!id || (action !== 'on' && action !== 'off')) return c.redirect('/admin/sign-in', 303);
    if (action === 'off') {
      const reason = await cannotTurnOff(c.env, id);
      if (reason) {
        return c.html(
          await signInHtml(c, {
            role,
            error:
              reason === 'last_method'
                ? 'At least one way to sign in stays on.'
                : 'You, the owner, would have no way left to sign in. Add another way to your account first.',
          }),
          409,
        );
      }
    }
    await setMethod(c.env.DB, deps.now(), id, action === 'on');
    await record(c, session, 'admin.sign_in_method_changed', { method: id, on: action === 'on' });
    return c.redirect(`/admin/sign-in?done=method_${action}`, 303);
  });

  app.get('/admin/invitations', async (c) => {
    const who = await staff(c, staffCan.manageSignUp);
    if (who instanceof Response) return who;
    return c.html(await invitationsHtml(c, flash(c, who.role)));
  });

  app.post('/admin/invitations', async (c) => {
    const who = await staffForChange(c, '/admin/invitations', staffCan.manageSignUp);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');

    // The sign-up switch (DESIGN §4.9): takes effect at the next sign-in, no deploy needed.
    if (action === 'signup') {
      const mode = form.get('mode');
      if (mode !== 'open' && mode !== 'invite') return c.redirect('/admin/invitations', 303);
      await setSignupMode(c.env.DB, deps.now(), mode);
      await record(c, session, 'admin.signup_changed', { mode });
      return c.redirect(`/admin/invitations?done=signup_${mode}`, 303);
    }

    if (action === 'add') {
      const raw = form.get('email');
      const email = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
      if (email.length > 254 || !EMAIL.test(email)) {
        return c.html(
          await invitationsHtml(c, { role, error: 'Enter a valid email address.' }),
          400,
        );
      }
      const result = await c.env.DB.prepare(
        `INSERT INTO allowlist (id, kind, value, added_by, created_at)
         VALUES (?, 'email', ?, 'admin', ?) ON CONFLICT (kind, value) DO NOTHING`,
      )
        .bind(crypto.randomUUID(), email, deps.now())
        .run();
      if (result.meta.changes === 0)
        return c.redirect('/admin/invitations?done=already_invited', 303);
      await record(c, session, 'admin.invitation_added', {});
      return c.redirect('/admin/invitations?done=invited', 303);
    }

    if (action === 'remove') {
      const id = form.get('id');
      if (typeof id !== 'string') return c.redirect('/admin/invitations', 303);
      // The owner's own invitation can't be withdrawn here: it would lock the owner out.
      const result = await c.env.DB.prepare(
        "DELETE FROM allowlist WHERE id = ? AND NOT (kind = 'google_sub' AND value = ?)",
      )
        .bind(id, c.env.OWNER_GOOGLE_SUB)
        .run();
      if (result.meta.changes > 0) {
        await record(c, session, 'admin.invitation_removed', { invitation: id });
      }
      return c.redirect('/admin/invitations?done=withdrawn', 303);
    }
    return c.redirect('/admin/invitations', 303);
  });

  // ---- Apps ---------------------------------------------------------------------------------

  async function appsHtml(
    c: AppContext,
    extra: AdminView & { created?: { id: string; secret: string } },
  ) {
    const { results } = await c.env.DB.prepare(
      'SELECT client_id, note, created_at FROM trusted_clients ORDER BY created_at',
    ).all<{ client_id: string; note: string | null; created_at: number }>();
    const registered: AdminRegisteredApp[] = [];
    let cursor: string | undefined;
    do {
      const pageOfClients = await oauth(c).listClients({
        limit: 100,
        ...(cursor ? { cursor } : {}),
      });
      for (const client of pageOfClients.items) {
        // Clients identified by a metadata URL (CIMD) are fetched on demand, not registered.
        if (client.clientId.startsWith('https://')) continue;
        registered.push({
          clientId: client.clientId,
          name: client.clientName ?? null,
          redirectUris: client.redirectUris,
          createdAt: client.registrationDate ?? null,
        });
      }
      cursor = pageOfClients.cursor;
    } while (cursor && registered.length < 500);
    const { results: reports } = await c.env.DB.prepare(
      `SELECT client_id, json_extract(detail, '$.scope') AS scope, COUNT(*) AS count
       FROM audit_events
       WHERE event = 'authz.scope_policy_would_refuse' AND at > ? AND client_id IS NOT NULL
       GROUP BY client_id, scope ORDER BY count DESC LIMIT 50`,
    )
      .bind(deps.now() - 7 * 24 * 60 * 60)
      .all<{ client_id: string; scope: string | null; count: number }>();
    return adminAppsPage({
      authzen: await authzenEnabled(c.env.DB),
      scopePolicy: {
        mode: await clientScopePolicy(c.env.DB),
        reports: reports.map((r) => ({
          clientId: r.client_id,
          scope: r.scope ?? '',
          count: r.count,
        })),
      },
      resourceServers: await listResourceServers(c.env.DB),
      resources: await Promise.all(
        (await resolveAllResources(c.env)).map(async (resource) => {
          const service = await resolveServiceForResource(c.env, resource);
          return { resource, label: `${service?.name ?? 'Unknown'} (${resource})` };
        }),
      ),
      trusted: results.map((r) => ({
        clientId: r.client_id,
        note: r.note,
        createdAt: r.created_at,
      })),
      registered,
      samlIdpApps: await listSamlIdpApps(c.env.DB),
      ...extra,
    });
  }

  // ---- Organizations (DESIGN §4.14) --------------------------------------------------------

  type OrgFilter = 'all' | 'active' | 'suspended' | 'unused';
  /** Customer organizations: not a 2earl team (DESIGN §4.35). */
  const CUSTOMER_SQL = "(o.kind <> 'internal' OR o.internal_service IS NULL)";
  const ORG_FILTER_SQL = `(?1 = 'all'
      OR (?1 = 'active' AND o.status = 'active')
      OR (?1 = 'suspended' AND o.status = 'suspended')
      OR (?1 = 'unused' AND NOT EXISTS (SELECT 1 FROM org_services s WHERE s.org_id = o.id)))
    AND (?2 = '' OR o.name LIKE ?3 ESCAPE '\\' OR o.id LIKE ?3 ESCAPE '\\'
      OR EXISTS (SELECT 1 FROM org_domains d WHERE d.org_id = o.id AND d.domain LIKE ?3 ESCAPE '\\'))`;

  /**
   * Organizations by creation: one (`onlyId`), or a page of the customers that match `query` and
   * `filter` after `after` (DESIGN §4.52).
   */
  async function listOrgs(
    c: AppContext,
    opts: {
      onlyId?: string;
      query?: string;
      filter?: OrgFilter;
      after?: { at: number; id: string } | null;
      limit?: number;
    } = {},
  ): Promise<{ orgs: AdminOrg[]; next: string | null }> {
    const limit = opts.limit ?? ADMIN_PAGE;
    const query = opts.query ?? '';
    const { results } = await c.env.DB.prepare(
      `SELECT o.id, o.name, o.status, o.created_at,
              (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id) AS members,
              (SELECT COUNT(*) FROM org_invitations i WHERE i.org_id = o.id AND i.expires_at > ?1) AS invitations,
              (SELECT GROUP_CONCAT(COALESCE(u.primary_email, u.id), ', ') FROM org_members m
                 JOIN users u ON u.id = m.user_id WHERE m.org_id = o.id AND m.role = 'owner') AS owners,
              (SELECT COUNT(*) FROM org_domains d WHERE d.org_id = o.id) AS domains,
              (SELECT COUNT(*) FROM org_domains d WHERE d.org_id = o.id AND d.verified_at IS NOT NULL) AS verified_domains,
              (SELECT COUNT(*) FROM org_domains d WHERE d.org_id = o.id AND d.managed_at IS NOT NULL) AS managed_domains,
              (SELECT COUNT(*) FROM users u WHERE u.managed_by = o.id) AS managed_accounts,
              ${ssoOnSql('o.id')} AS sso,
              o.require_sso,
              (SELECT COUNT(*) FROM scim_tokens t WHERE t.org_id = o.id) AS directory_tokens,
              (SELECT require_factor || passkeys_only || COALESCE(session_hours, '') || methods || ip_ranges
                 FROM org_policies p WHERE p.org_id = o.id) AS rules,
              o.kind, o.internal_service,
              (SELECT GROUP_CONCAT(s.service || ':' || s.status, ',') FROM org_services s
                 WHERE s.org_id = o.id) AS apps,
              o.purge_after
       FROM organizations o
       WHERE (?5 IS NULL OR o.id = ?5)
         AND (?5 IS NOT NULL OR (${CUSTOMER_SQL} AND ${ORG_FILTER_SQL.replaceAll('?1', '?6').replaceAll('?2', '?7').replaceAll('?3', '?8')}))
         AND (?9 IS NULL OR o.created_at > ?9 OR (o.created_at = ?9 AND o.id > ?10))
       ORDER BY o.created_at, o.id LIMIT ?11`,
    )
      .bind(
        deps.now(),
        null,
        null,
        null,
        opts.onlyId ?? null,
        opts.filter ?? 'all',
        query,
        likeOf(query),
        opts.after?.at ?? null,
        opts.after?.id ?? '',
        limit + 1,
      )
      .all<{
        id: string;
        name: string;
        status: 'active' | 'suspended';
        created_at: number;
        members: number;
        invitations: number;
        owners: string | null;
        domains: number;
        verified_domains: number;
        managed_domains: number;
        managed_accounts: number;
        sso: number;
        require_sso: number;
        directory_tokens: number;
        rules: string | null;
        kind: 'customer' | 'internal';
        internal_service: string | null;
        apps: string | null;
        purge_after: number | null;
      }>();
    const { page, next } = pageOf(results, limit);
    const orgs = page.map((r): AdminOrg => ({
      id: r.id,
      name: r.name,
      status: r.status,
      members: r.members,
      invitations: r.invitations,
      owners: r.owners ? r.owners.split(', ') : [],
      createdAt: r.created_at,
      domains: r.domains,
      verifiedDomains: r.verified_domains,
      managedDomains: r.managed_domains,
      managedAccounts: r.managed_accounts,
      sso: r.sso === 1 ? (r.require_sso === 1 ? 'required' : 'on') : 'off',
      directoryTokens: r.directory_tokens,
      // Rules saved and different from the defaults (DESIGN §4.19).
      rules: r.rules !== null && r.rules !== '00google,email,passkey',
      team: r.kind === 'internal' ? r.internal_service : null,
      apps: (r.apps ? r.apps.split(',') : []).map((entry) => {
        const [service = '', status = ''] = entry.split(':');
        return { service, status: status === 'active' ? 'active' : 'suspended' } as const;
      }),
      purgeAfter: r.purge_after,
    }));
    return { orgs, next };
  }

  /** Customers per filter, for the pills, and how many match the search. */
  async function countOrgs(c: AppContext, query: string, filter: OrgFilter) {
    const like = likeOf(query);
    const row = await c.env.DB.prepare(
      `SELECT COUNT(*) AS all_count,
              COALESCE(SUM(o.status = 'active'), 0) AS active,
              COALESCE(SUM(o.status = 'suspended'), 0) AS suspended,
              COALESCE(SUM(NOT EXISTS (SELECT 1 FROM org_services s WHERE s.org_id = o.id)), 0) AS unused,
              COALESCE(SUM(${ORG_FILTER_SQL}), 0) AS matched
       FROM organizations o WHERE ${CUSTOMER_SQL}`,
    )
      .bind(filter, query, like)
      .first<{
        all_count: number;
        active: number;
        suspended: number;
        unused: number;
        matched: number;
      }>();
    return {
      counts: {
        all: row?.all_count ?? 0,
        active: row?.active ?? 0,
        suspended: row?.suspended ?? 0,
        unused: row?.unused ?? 0,
      },
      matched: row?.matched ?? 0,
    };
  }

  const orgsHtml = async (
    c: AppContext,
    view: AdminView,
    form?: { email: string; name: string },
  ) => {
    const query = (c.req.query('q') ?? '').trim().slice(0, 100);
    const filterRaw = c.req.query('filter') ?? 'all';
    const filter =
      filterRaw === 'active' || filterRaw === 'suspended' || filterRaw === 'unused'
        ? filterRaw
        : 'all';
    const after = parseCursor(c.req.query('after'));
    const [{ orgs, next }, { counts, matched }, teamList, teamServices, setup] = await Promise.all([
      listOrgs(c, { query, filter, after }),
      countOrgs(c, query, filter),
      teams(c.env.DB),
      resolveTeamServices(c.env),
      listSetupInvitations(c.env.DB, deps.now()),
    ]);
    return adminOrgsPage({
      orgs,
      counts,
      matched,
      next,
      paged: after !== null,
      query,
      filter,
      teams: teamList,
      teamServices,
      setup,
      now: deps.now(),
      ...(form ? { form } : {}),
      ...view,
    });
  };

  app.get('/admin/orgs', async (c) => {
    const who = await staff(c);
    if (who instanceof Response) return who;
    return c.html(await orgsHtml(c, flash(c, who.role)));
  });

  app.post('/admin/orgs', async (c) => {
    // Support may only send a setup invitation again; the rest is checked per action below.
    const who = await staffForChange(c, '/admin/orgs', staffCan.resendOrgInvitations);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    const field = (name: string) => {
      const value = form.get(name);
      return typeof value === 'string' ? value.trim() : '';
    };
    const fail = async (error: string, status: 400 | 404 | 409 | 429 = 400) =>
      c.html(
        await orgsHtml(
          c,
          { role, error },
          action === 'setup_invite'
            ? { email: field('email'), name: field('name').slice(0, 60) }
            : undefined,
        ),
        status,
      );
    const now = deps.now();

    // ---- Setup invitations (DESIGN §4.30) ----
    if (action === 'setup_invite' || action === 'setup_resend' || action === 'setup_withdraw') {
      if (action !== 'setup_resend' && !staffCan.createOrgs(role)) {
        return fail('Your role can’t do that. Ask an admin.');
      }
      if (action === 'setup_invite') {
        const email = field('email').toLowerCase();
        const name = field('name').replace(/\s+/g, ' ').slice(0, 60) || null;
        if (email.length > 254 || !EMAIL.test(email)) return fail('Enter a valid email address.');
        const result = await createSetupInvitation(c.env.DB, now, {
          email,
          orgName: name,
          invitedBy: session.user.id,
        });
        if (!result.ok) {
          return fail(
            result.reason === 'pending'
              ? 'That address already has an invitation waiting. Send it again instead.'
              : 'Too many invitations are waiting (200). Withdraw some first.',
            409,
          );
        }
        const invitation = await setupInvitation(c.env.DB, result.id);
        if (invitation) {
          workerCtx(c).waitUntil(
            sendMail(
              c.env,
              email,
              orgSetupMail({
                orgName: name,
                link: `${c.env.ISSUER}/orgs/setup/${result.id}`,
                expiresAt: invitation.expiresAt,
              }),
            ),
          );
        }
        await record(c, session, 'admin.org_setup_invited', { invitation: result.id });
        return c.redirect('/admin/orgs?done=setup_sent', 303);
      }
      const invitation = await setupInvitation(c.env.DB, field('invitation'));
      if (!invitation) return fail('That invitation no longer exists.', 404);
      if (action === 'setup_resend') {
        if (!(await markResent(c.env.DB, now, invitation.id))) {
          return fail(
            'That invitation was sent in the last 10 minutes, or isn’t waiting any more.',
            429,
          );
        }
        workerCtx(c).waitUntil(
          sendMail(
            c.env,
            invitation.email,
            orgSetupMail({
              orgName: invitation.orgName,
              link: `${c.env.ISSUER}/orgs/setup/${invitation.id}`,
              expiresAt: now + (invitation.expiresAt - invitation.sentAt),
            }),
          ),
        );
        await record(c, session, 'admin.org_setup_resent', { invitation: invitation.id });
        return c.redirect('/admin/orgs?done=setup_resent', 303);
      }
      if (await withdrawSetupInvitation(c.env.DB, now, invitation.id)) {
        await record(c, session, 'admin.org_setup_withdrawn', { invitation: invitation.id });
      }
      return c.redirect('/admin/orgs?done=setup_withdrawn', 303);
    }

    // ---- App teams (DESIGN §4.35): only the owner makes one, and becomes its first owner ----
    if (action === 'team_create') {
      if (!staffCan.manageStaff(role)) return fail('Only the 2earl owner makes an app’s team.');
      const service = field('service');
      const made = await createTeam(
        c.env.DB,
        now,
        service,
        session.user.id,
        () => `org_${randomToken(12)}`,
      );
      if (!made.ok) {
        return fail(
          made.reason === 'exists'
            ? 'That app already has its team.'
            : 'That app has no roles across 2earl, so it has no team.',
          409,
        );
      }
      await record(c, session, 'admin.team_created', { org: made.orgId, service });
      return c.redirect(`/orgs/${made.orgId}`, 303);
    }

    // ---- Suspend, reactivate, delete ----
    if (!staffCan.manageOrgs(role)) return fail('Your role can’t do that. Ask an admin.');
    const orgId = form.get('org');
    if (typeof orgId !== 'string') return fail('No organization given.');
    const exists = await c.env.DB.prepare(
      'SELECT name, delete_requested_at FROM organizations WHERE id = ?',
    )
      .bind(orgId)
      .first<{ name: string; delete_requested_at: number | null }>();
    if (!exists) return fail('That organization no longer exists.');
    // Scheduled for deletion: suspending, reactivating or deleting again means nothing; restore.
    if (exists.delete_requested_at !== null && action !== 'restore') {
      return fail('That organization is scheduled for deletion. Restore it first.', 409);
    }
    switch (action) {
      case 'restore': {
        if (!(await restoreOrganization(c.env.DB, now, orgId))) {
          return fail('That organization isn’t scheduled for deletion.', 409);
        }
        await record(c, session, 'org.restored', { org: orgId });
        return c.redirect('/admin/orgs?done=org_restored', 303);
      }
      case 'suspend':
      case 'reactivate': {
        const suspend = action === 'suspend';
        await c.env.DB.prepare('UPDATE organizations SET status = ?, updated_at = ? WHERE id = ?')
          .bind(suspend ? 'suspended' : 'active', now, orgId)
          .run();
        await record(c, session, suspend ? 'admin.org_suspended' : 'admin.org_reactivated', {
          org: orgId,
        });
        return c.redirect(`/admin/orgs?done=${suspend ? 'org_suspended' : 'org_reactivated'}`, 303);
      }
      case 'delete': {
        const typed = form.get('confirm_name');
        if (typeof typed !== 'string' || typed.trim() !== exists.name) {
          return fail('Type the organization’s name exactly to delete it. Nothing was deleted.');
        }
        const scheduled = await scheduleOrganizationDeletion(c.env, now, {
          orgId,
          reason: 'staff',
          actor: session.user.id,
          graceDays: setting('deletion.org_grace_days') / 86_400,
        });
        if (!scheduled.ok) return fail('That organization is already being deleted.', 409);
        await record(c, session, 'admin.org_deleted', { org: orgId });
        return c.redirect(
          `/admin/orgs?done=${scheduled.immediate ? 'org_deleted' : 'org_scheduled'}`,
          303,
        );
      }
      default:
        return fail('Unknown action.');
    }
  });

  /** One organization in detail, for helping it. Recorded where the organization sees it. */
  // Which apps a customer organization uses (DESIGN §4.35).
  app.post('/admin/orgs/:id/apps', async (c) => {
    const orgId = c.req.param('id');
    const back = `/admin/orgs/${encodeURIComponent(orgId)}`;
    const who = await staffForChange(c, back, staffCan.manageOrgs);
    if (who instanceof Response) return who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    const raw = form.get('service');
    const service = typeof raw === 'string' ? raw : '';
    const now = deps.now();
    const refuse = (code: keyof typeof ERRORS) => c.redirect(`${back}?error=${code}`, 303);
    // Any service in the catalog: staff decide which organization uses which (DESIGN §4.38).
    if (!(await resolveService(c.env, service)) || service === 'login')
      return refuse('app_unknown');
    let event: AuditEvent;
    let done: string;
    if (action === 'enrol') {
      const result = await enrol(c.env.DB, now, orgId, service, who.session.user.id);
      if (!result.ok) {
        return refuse(result.reason === 'enrolled' ? 'app_enrolled' : 'app_not_customer');
      }
      event = 'admin.org_app_enrolled';
      done = 'app_enrolled';
    } else if (action === 'suspend' || action === 'resume') {
      const changed = await setEnrolmentStatus(
        c.env.DB,
        now,
        orgId,
        service,
        action === 'suspend' ? 'suspended' : 'active',
      );
      if (!changed) return refuse('app_unchanged');
      event = action === 'suspend' ? 'admin.org_app_suspended' : 'admin.org_app_resumed';
      done = action === 'suspend' ? 'app_suspended' : 'app_resumed';
    } else if (action === 'remove') {
      if (form.get('confirm') !== 'on') return refuse('confirm');
      const removed = await unenrol(c.env.DB, orgId, service, {
        by: who.session.user.id,
        now,
      });
      if (!removed) return refuse('app_not_enrolled');
      event = 'admin.org_app_removed';
      done = 'app_removed';
    } else {
      return refuse('app_unknown');
    }
    await record(c, who.session, event, { org: orgId, service });
    return c.redirect(`${back}?done=${done}`, 303);
  });

  app.get('/admin/orgs/:id', async (c) => {
    const who = await staff(c);
    if (who instanceof Response) return who;
    const orgId = c.req.param('id');
    const org = (await listOrgs(c, { onlyId: orgId })).orgs[0];
    if (!org) return c.html(notFoundPage(), 404);
    const now = deps.now();
    const db = c.env.DB;
    const [members, invitations, domains, activity, origin, enrolments, support] =
      await Promise.all([
        db
          .prepare(
            `SELECT m.user_id, m.role, m.joined_at, u.primary_email, u.display_name, u.managed_by
           FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ?
           ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'auditor' THEN 2 ELSE 3 END,
                    m.joined_at LIMIT 1000`,
          )
          .bind(orgId)
          .all<{
            user_id: string;
            role: string;
            joined_at: number;
            primary_email: string | null;
            display_name: string | null;
            managed_by: string | null;
          }>(),
        db
          .prepare(
            `SELECT email, role, expires_at FROM org_invitations
           WHERE org_id = ? AND expires_at > ? ORDER BY created_at LIMIT 100`,
          )
          .bind(orgId, now)
          .all<{ email: string; role: string; expires_at: number }>(),
        db
          .prepare(
            `SELECT domain, verified_at, managed_at FROM org_domains WHERE org_id = ? ORDER BY domain`,
          )
          .bind(orgId)
          .all<{ domain: string; verified_at: number | null; managed_at: number | null }>(),
        db
          .prepare(
            `SELECT e.at, e.event, u.primary_email FROM audit_events e
           LEFT JOIN users u ON u.id = e.actor_user_id
           WHERE json_extract(e.detail, '$.org') = ? ORDER BY e.at DESC, e.id LIMIT 50`,
          )
          .bind(orgId)
          .all<{ at: number; event: string; primary_email: string | null }>(),
        db
          .prepare(
            `SELECT e.at, json_extract(e.detail, '$.via') AS via, u.primary_email FROM audit_events e
           LEFT JOIN users u ON u.id = e.actor_user_id
           WHERE e.event = 'org.created' AND json_extract(e.detail, '$.org') = ?
           ORDER BY e.at LIMIT 1`,
          )
          .bind(orgId)
          .first<{ at: number; via: string | null; primary_email: string | null }>(),
        db
          .prepare(
            `SELECT s.service, s.enrolled_at, u.primary_email,
                  (SELECT json_extract(e.detail, '$.via') FROM audit_events e
                    WHERE e.event = 'admin.org_app_enrolled'
                      AND json_extract(e.detail, '$.org') = s.org_id
                      AND json_extract(e.detail, '$.service') = s.service
                    ORDER BY e.at DESC LIMIT 1) AS via
           FROM org_services s LEFT JOIN users u ON u.id = s.enrolled_by WHERE s.org_id = ?`,
          )
          .bind(orgId)
          .all<{
            service: string;
            enrolled_at: number;
            primary_email: string | null;
            via: string | null;
          }>(),
        openSupport(db, orgId, now),
      ]);
    // The organization sees that 2earl looked, at most once an hour per staff member (§4.29).
    const seen = await db
      .prepare(
        `SELECT 1 AS ok FROM audit_events WHERE event = 'admin.org_viewed' AND actor_user_id = ?
           AND at > ? AND json_extract(detail, '$.org') = ? LIMIT 1`,
      )
      .bind(who.session.user.id, now - 3600, orgId)
      .first<{ ok: number }>();
    if (!seen) await record(c, who.session, 'admin.org_viewed', { org: orgId });
    const detail: AdminOrgDetail = {
      org,
      members: members.results.map((m) => ({
        userId: m.user_id,
        email: m.primary_email,
        name: m.display_name,
        role: m.role,
        joinedAt: m.joined_at,
        managed: m.managed_by === orgId,
      })),
      invitations: invitations.results.map((i) => ({
        email: i.email,
        role: i.role,
        expiresAt: i.expires_at,
      })),
      domains: domains.results.map((d) => ({
        domain: d.domain,
        verified: d.verified_at !== null,
        managed: d.managed_at !== null,
      })),
      activity: activity.results.map((e) => ({
        at: e.at,
        event: e.event,
        actor: e.event.startsWith('admin.') ? '2earl' : e.primary_email,
      })),
      origin: origin ? { at: origin.at, via: origin.via, by: origin.primary_email } : null,
      enrolments: enrolments.results.map((e) => ({
        service: e.service,
        at: e.enrolled_at,
        by: e.primary_email,
        via: e.via,
      })),
      support,
    };
    return c.html(
      adminOrgPage({
        detail,
        customerServices: await resolveAllServices(c.env),
        ...flash(c, who.role),
      }),
    );
  });

  // ---- Staff (DESIGN §4.29) -----------------------------------------------------------------

  const teamHtml = async (c: AppContext, view: AdminView, form?: { email: string }) => {
    const members = await listStaff(c.env.DB);
    const session = c.get('session');
    const label = new Map<string, string>(members.map((m) => [m.userId, m.email ?? m.userId]));
    if (session) label.set(session.user.id, `${session.user.primaryEmail ?? 'You'} (owner)`);
    const [held, authzServices] = await Promise.all([
      listAssignments(c.env.DB, null, deps.now()),
      resolveAuthzServices(c.env),
    ]);
    const assignable = authzServices.filter((s) => s.id !== 'login');
    const catalog = await listServices(c.env.DB, true);
    const closedIds = new Set(
      catalog.filter((s) => s.teamOnly || s.staffTeamOnly).map((s) => s.id),
    );
    const closedTeams = await Promise.all(
      catalog
        .filter((s) => closedIds.has(s.id) && s.enabled)
        .map(async (s) => ({
          name: s.name,
          teamId: (await serviceUse(c.env.DB, s.id)).teamId,
        })),
    );
    const roleMap = new Map(assignable.flatMap((s) => Object.entries(s.authz.roles)));
    return adminTeamPage({
      staff: members,
      platform: {
        // Apps whose staff side is only for their team (DESIGN §4.58) give their roles there.
        teams: closedTeams,
        roles: assignable
          .filter((service) => !closedIds.has(service.id))
          .flatMap((service) =>
            Object.entries(service.authz.roles)
              .filter(([, r]) => r.assignable === 'platform')
              .filter(([, r]) => !r.permissions.some((p) => NEVER_ASSIGNABLE.has(p)))
              .map(([id, r]) => ({
                id,
                name: r.name,
                service: service.name,
                permissions: [...r.permissions],
              })),
          ),
        held: held.map((a) => ({
          id: a.id,
          person: label.get(a.principal.id) ?? a.principal.id,
          role: roleMap.get(a.role)?.name ?? a.role,
          service: assignable.find((s) => s.id === a.service)?.name ?? a.service,
          expiresAt: a.expiresAt,
          reason: a.reason,
        })),
        people: [...label].map(([id, l]) => ({ id, label: l })),
        permissionLabels: Object.fromEntries(
          assignable.flatMap((s) => Object.entries(s.authz.permissions)),
        ),
      },
      ...(form ? { form } : {}),
      ...view,
    });
  };

  app.get('/admin/team', async (c) => {
    const who = await staff(c, staffCan.manageStaff);
    if (who instanceof Response) return who;
    return c.html(await teamHtml(c, flash(c, who.role)));
  });

  app.post('/admin/team', async (c) => {
    const who = await staffForChange(c, '/admin/team', staffCan.manageStaff);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    const field = (name: string) => {
      const value = form.get(name);
      return typeof value === 'string' ? value.trim() : '';
    };
    const fail = async (error: string, status: 400 | 404 | 409 = 400) =>
      c.html(await teamHtml(c, { role, error }, { email: field('email') }), status);
    const now = deps.now();
    const context = noticeContext(c, now);

    if (action === 'grant' || action === 'grant_user') {
      const staffRole = form.get('role');
      if (!isGrantableStaffRole(staffRole)) return fail('Choose admin or support.');
      let email = field('email').toLowerCase();
      if (action === 'grant_user') {
        // Changing the role of someone already on staff: by account, not address.
        const row = await c.env.DB.prepare(
          'SELECT u.primary_email FROM staff s JOIN users u ON u.id = s.user_id WHERE s.user_id = ?',
        )
          .bind(field('user'))
          .first<{ primary_email: string | null }>();
        if (!row?.primary_email) return fail('That person is no longer on staff.', 404);
        email = row.primary_email.toLowerCase();
      }
      if (email.length > 254 || !EMAIL.test(email)) return fail('Enter a valid email address.');
      const result = await grantStaff(
        c.env.DB,
        now,
        email,
        staffRole,
        session.user.id,
        session.user.id,
      );
      if (!result.ok) {
        const error = {
          no_account:
            'No 2earl account signs in with that address. Ask them to create one first (add a sign-up invitation if sign-up is closed).',
          owner: 'That’s you: the owner already has every permission.',
          managed:
            'That account is managed by an organization. Staff need an account of their own.',
          suspended: 'That account is suspended. Reactivate it first.',
          same: 'They already have that role.',
        }[result.reason];
        return fail(error, result.reason === 'no_account' ? 404 : 409);
      }
      // A role change applies to the sessions they already have; the email says what changed.
      await record(c, session, 'admin.staff_granted', {
        target: result.userId,
        role: staffRole,
        previous: result.previous,
      });
      workerCtx(c).waitUntil(
        notify(c.env, result.userId, { kind: 'staff_role', role: staffRole }, context),
      );
      return c.redirect('/admin/team?done=staff_granted', 303);
    }

    // App roles across 2earl (DESIGN §4.32): the owner gives them to staff, for one app.
    if (action === 'platform_grant') {
      const roleId = field('role');
      const system = await resolveSystemRole(c.env, roleId);
      const assignable = (await resolveAuthzServices(c.env)).filter((s) => s.id !== 'login');
      if (
        system?.assignable !== 'platform' ||
        !assignable.some((s) => s.authz.roles[roleId] === system)
      ) {
        return fail('Choose a role.');
      }
      const daysText = field('days');
      const days = daysText === '' ? null : Number(daysText);
      if (days !== null && (!Number.isInteger(days) || days < 1 || days > 365)) {
        return fail('Enter a number of days from 1 to 365, or leave it empty.');
      }
      const result = await assignRole(c.env, now, {
        orgId: null,
        principal: { kind: 'user', id: field('user') },
        role: roleId,
        expiresAt: days === null ? null : now + days * 24 * 60 * 60,
        grantedBy: session.user.id,
        reason: field('reason'),
      });
      if (!result.ok) {
        const error =
          {
            unknown_principal: 'Only the owner and staff can be given app roles.',
            duplicate: 'They already have that role.',
            exclusive: 'They hold a role that can’t be combined with this one.',
            not_assignable: 'That role can’t be given.',
            team_only: 'That app’s roles are given in its team, to the people on it.',
          }[result.reason as string] ?? 'Nothing changed.';
        return fail(error, 409);
      }
      await record(c, session, 'admin.platform_role_given', {
        target: field('user'),
        role: roleId,
        days,
      });
      return c.redirect('/admin/team?done=platform_given', 303);
    }

    if (action === 'platform_revoke') {
      const gone = await revokeAssignment(c.env.DB, null, field('id'));
      if (gone) {
        await record(c, session, 'admin.platform_role_taken', {
          target: gone.principal.id,
          role: gone.role,
        });
      }
      return c.redirect('/admin/team?done=platform_taken', 303);
    }

    if (action === 'revoke') {
      const userId = field('user');
      const previous = await revokeStaff(c.env.DB, userId);
      if (previous) {
        await record(c, session, 'admin.staff_revoked', { target: userId, previous });
        workerCtx(c).waitUntil(notify(c.env, userId, { kind: 'staff_role', role: null }, context));
      }
      return c.redirect('/admin/team?done=staff_revoked', 303);
    }
    return fail('Unknown action.');
  });

  app.get('/admin/apps', async (c) => {
    const who = await staff(c, staffCan.manageApps);
    if (who instanceof Response) return who;
    return c.html(await appsHtml(c, flash(c, who.role)));
  });

  app.post('/admin/apps', async (c) => {
    const who = await staffForChange(c, '/admin/apps', staffCan.manageApps);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    const field = (name: string) => {
      const value = form.get(name);
      return typeof value === 'string' ? value.trim() : '';
    };
    const fail = async (error: string) => c.html(await appsHtml(c, { role, error }), 400);
    const now = deps.now();

    switch (action) {
      case 'trust': {
        const clientId = field('client_id');
        if (!clientId || clientId.length > 2000) return fail('Enter a client ID.');
        const known = await oauth(c)
          .lookupClient(clientId)
          .then((client) => client !== null)
          .catch(() => false);
        if (!known) {
          return fail(
            'No app with that client ID: it isn’t registered, and no valid metadata document could be fetched from it.',
          );
        }
        await c.env.DB.prepare(
          `INSERT INTO trusted_clients (client_id, note, created_at) VALUES (?, ?, ?)
           ON CONFLICT (client_id) DO UPDATE SET note = excluded.note`,
        )
          .bind(clientId, field('note').slice(0, 200) || null, now)
          .run();
        await record(c, session, 'admin.client_trusted', { client: clientId });
        return c.redirect('/admin/apps?done=trusted', 303);
      }
      case 'untrust': {
        const clientId = field('client_id');
        await c.env.DB.prepare('DELETE FROM trusted_clients WHERE client_id = ?')
          .bind(clientId)
          .run();
        await record(c, session, 'admin.client_untrusted', { client: clientId });
        return c.redirect('/admin/apps?done=untrusted', 303);
      }
      case 'register': {
        const name = field('name').slice(0, 100);
        const redirectUris = parseRedirectUris(field('redirect_uris'));
        const logoutUri = field('backchannel_logout_uri');
        if (!name) return fail('Enter the app’s name.');
        if (!redirectUris) {
          return fail(
            'Enter 1 to 10 redirect URIs, one per line: https, or http on localhost, 127.0.0.1 or [::1], without a fragment.',
          );
        }
        if (logoutUri && !isValidLogoutUri(logoutUri)) {
          return fail('Back-channel logout URI must be https, or http on localhost.');
        }
        const client = await oauth(c).createClient({
          clientName: name,
          redirectUris,
          tokenEndpointAuthMethod: 'none',
          grantTypes: ['authorization_code', 'refresh_token'],
          responseTypes: ['code'],
        });
        if (logoutUri) {
          await setBackchannelLogout(c.env.DB, now, client.clientId, logoutUri, true);
        }
        await record(c, session, 'admin.client_registered', { client: client.clientId });
        return c.html(
          await appsHtml(c, {
            role,
            notice: `App registered. Its client ID is ${client.clientId}.`,
          }),
        );
      }
      case 'unregister': {
        const clientId = field('client_id');
        if (!clientId || clientId.startsWith('https://')) return fail('Not a registered app.');
        // Its grants and tokens first, then the client and what names it (DESIGN §4.45).
        if (!(await deleteClient(c.env, now, clientId, session.user.id))) {
          return fail('That app couldn’t be deleted. It is tried again on its own (Deletions).');
        }
        await record(c, session, 'admin.client_deleted', { client: clientId });
        return c.redirect('/admin/apps?done=unregistered', 303);
      }
      case 'authzen': {
        const on = field('on') === '1';
        await setAuthzenEnabled(c.env.DB, now, on);
        await record(c, session, 'admin.authzen_changed', { on });
        return c.redirect(`/admin/apps?done=authzen_${on ? 'on' : 'off'}`, 303);
      }
      case 'scope_policy': {
        const mode = field('mode');
        if (mode !== 'report' && mode !== 'enforce') return fail('Choose a rule.');
        await setClientScopePolicy(c.env.DB, now, mode);
        await record(c, session, 'admin.scope_policy_changed', { mode });
        return c.redirect(`/admin/apps?done=scope_policy_${mode}`, 303);
      }
      case 'rs_create': {
        const name = field('name').slice(0, 100);
        const resource = field('resource');
        if (!name) return fail('Enter a name for the resource server.');
        if (!(await resolveAllResources(c.env)).includes(resource))
          return fail('Choose a resource.');
        const created = await createResourceServer(c.env.DB, now, name, resource);
        await record(c, session, 'admin.resource_server_created', {
          resource_server: created.id,
          resource,
        });
        return c.html(await appsHtml(c, { role, created }));
      }
      case 'rs_delete': {
        const id = field('id');
        if (await deleteResourceServer(c.env.DB, id)) {
          await record(c, session, 'admin.resource_server_deleted', { resource_server: id });
        }
        return c.redirect('/admin/apps?done=rs_deleted', 303);
      }
      case 'saml_idp_create': {
        const createdSp = await createSamlIdpApp(c.env.DB, now, {
          name: field('name'),
          entityId: field('entity_id'),
          acsUrl: field('acs_url'),
          createdBy: session.user.id,
        });
        if (!createdSp.ok) {
          const msg =
            createdSp.reason === 'duplicate'
              ? 'A SAML service provider with that Entity ID already exists.'
              : createdSp.reason === 'too_many'
                ? 'Too many SAML service providers.'
                : createdSp.reason === 'invalid_acs_url'
                  ? 'ACS URL must be https, or http on localhost.'
                  : 'Enter a valid name and Entity ID.';
          return fail(msg);
        }
        await record(c, session, 'saml_idp.app_created', {
          sp_id: createdSp.app.id,
          entity_id: createdSp.app.entityId,
        });
        return c.html(
          await appsHtml(c, {
            role,
            notice: `SAML service provider added (${createdSp.app.entityId}).`,
          }),
        );
      }
      case 'saml_idp_toggle': {
        const id = field('id');
        const enabled = field('enabled') === '1';
        await setSamlIdpAppEnabled(c.env.DB, id, enabled);
        return c.html(
          await appsHtml(c, {
            role,
            notice: enabled ? 'SAML service provider enabled.' : 'SAML service provider disabled.',
          }),
        );
      }
      case 'saml_idp_delete': {
        const id = field('id');
        if (await deleteSamlIdpApp(c.env.DB, id)) {
          await record(c, session, 'saml_idp.app_deleted', { sp_id: id });
        }
        return c.html(await appsHtml(c, { role, notice: 'SAML service provider deleted.' }));
      }
      default:
        return fail('Unknown action.');
    }
  });

  // ---- Security log ---------------------------------------------------------------------------

  app.get('/admin/log', async (c) => {
    const who = await staff(c);
    if (who instanceof Response) return who;
    const now = deps.now();
    const requested = c.req.query('event') ?? '';
    const filter = LOG_FILTERS.some(([value]) => value === requested) ? requested : '';
    const query = (c.req.query('q') ?? '').trim().slice(0, 200);
    const rawRange = c.req.query('range') ?? 'all';
    const range: 'all' | '24h' | '7d' | '30d' =
      rawRange === '24h' || rawRange === '7d' || rawRange === '30d' ? rawRange : 'all';
    const since =
      range === '24h'
        ? now - 86_400
        : range === '7d'
          ? now - 7 * 86_400
          : range === '30d'
            ? now - 30 * 86_400
            : 0;
    const rawLimit = Number(c.req.query('limit') ?? LOG_LIMIT);
    const limit = rawLimit === 50 || rawLimit === 100 || rawLimit === 200 ? rawLimit : LOG_LIMIT;
    const after = parseCursor(c.req.query('after'));
    const like = likeOf(query);
    const { results } = await c.env.DB.prepare(
      `SELECT e.id, e.at, e.event, e.client_id, e.ip_prefix, e.detail, e.actor_user_id, u.primary_email
       FROM audit_events e LEFT JOIN users u ON u.id = e.actor_user_id
       WHERE e.event LIKE ?1
         AND e.at >= ?2
         AND (?3 = ''
           OR e.event LIKE ?4 ESCAPE '\\'
           OR u.primary_email LIKE ?4 ESCAPE '\\'
           OR e.actor_user_id = ?3
           OR e.client_id LIKE ?4 ESCAPE '\\'
           OR e.ip_prefix LIKE ?4 ESCAPE '\\'
           OR e.detail LIKE ?4 ESCAPE '\\')
         AND (?5 IS NULL OR e.at < ?5 OR (e.at = ?5 AND e.id < ?6))
       ORDER BY e.at DESC, e.id DESC LIMIT ?7`,
    )
      .bind(`${filter}%`, since, query, like, after?.at ?? null, after?.id ?? '', limit + 1)
      .all<{
        id: string;
        at: number;
        event: string;
        client_id: string | null;
        ip_prefix: string | null;
        detail: string | null;
        actor_user_id: string | null;
        primary_email: string | null;
      }>();
    const hasMore = results.length > limit;
    const slice = hasMore ? results.slice(0, limit) : results;
    const last = slice[slice.length - 1];
    const next = hasMore && last ? cursorOf(last.at, last.id) : null;
    return c.html(
      adminLogPage({
        role: who.role,
        filter,
        query,
        range,
        limit,
        next,
        paged: after !== null,
        events: slice.map((row) => ({
          at: row.at,
          event: row.event,
          actorUserId:
            row.actor_user_id && !row.actor_user_id.startsWith('deleted:')
              ? row.actor_user_id
              : null,
          account:
            row.primary_email ??
            (row.actor_user_id?.startsWith('deleted:') ? 'deleted account' : row.actor_user_id),
          clientId: row.client_id,
          ipPrefix: row.ip_prefix,
          detail: row.detail,
        })),
      }),
    );
  });

  // ---- Dynamic Service Registry (/admin/services) ----------------------------------------------

  const servicesHtml = async (
    c: AppContext,
    view: AdminView,
    newSecret?: { service: string; secret: string },
  ) => {
    const services = await listServices(c.env.DB, true);
    const backlog = await eventBacklog(c.env.DB);
    const people = await servicePeopleCounts(c.env.DB);
    return adminServicesPage({
      services: await Promise.all(
        services.map(async (s) => {
          const waiting = backlog.get(s.id);
          return {
            ...s,
            use: await serviceUse(c.env.DB, s.id),
            people: people.get(s.id) ?? 0,
            signed: await hasWebhookSecret(c.env.DB, s.id),
            ...(waiting ? { backlog: waiting } : {}),
          };
        }),
      ),
      ...(newSecret ? { newSecret } : {}),
      ...view,
    });
  };

  app.get('/admin/services', async (c) => {
    const who = await staff(c, staffCan.manageStaff);
    if (who instanceof Response) return who;
    return c.html(await servicesHtml(c, flash(c, who.role)));
  });

  app.get('/admin/services/:id/people', async (c) => {
    const who = await staff(c, staffCan.manageStaff);
    if (who instanceof Response) return who;
    const service = await getService(c.env.DB, c.req.param('id'));
    if (!service) return c.notFound();
    return c.html(
      adminServicePeoplePage({
        role: who.role,
        service,
        use: await serviceUse(c.env.DB, service.id),
        ...(await servicePeople(c.env.DB, service.id)),
      }),
    );
  });

  app.post('/admin/services', async (c) => {
    const who = await staffForChange(c, '/admin/services', staffCan.manageStaff);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    const field = (k: string) => {
      const v = form.get(k);
      return typeof v === 'string' ? v.trim() : '';
    };
    const now = deps.now();

    if (action === 'register') {
      const id = field('id').toLowerCase();
      const name = field('name');
      const resource = field('resource');
      const scopesRaw = field('scopes');
      const scopes: Record<string, string> = {};
      for (const line of scopesRaw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const eq = trimmed.indexOf('=');
        if (eq === -1) {
          return c.html(
            await servicesHtml(c, {
              role,
              error: 'Each scope line must be `<id>:<scope> = Consent description`.',
            }),
            400,
          );
        }
        scopes[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
      }
      const json = (key: string): { ok: true; value: unknown } | { ok: false } => {
        const raw = field(key);
        if (!raw) return { ok: true, value: undefined };
        try {
          return { ok: true, value: JSON.parse(raw) as unknown };
        } catch {
          return { ok: false };
        }
      };
      const authz = json('authz_json');
      const endpoints = json('endpoints_json');
      const clients = json('first_party_clients_json');
      if (!authz.ok || !endpoints.ok || !clients.ok) {
        return c.html(
          await servicesHtml(c, {
            role,
            error: !authz.ok
              ? 'The permissions and roles are not valid JSON.'
              : !endpoints.ok
                ? 'The endpoints are not valid JSON.'
                : 'The first-party clients are not valid JSON.',
          }),
          400,
        );
      }
      const saved = await upsertService(
        c.env.DB,
        now,
        {
          id,
          name,
          resource,
          scopes,
          dpop: form.get('dpop') === '1',
          organizationEvents: form.get('organization_events') === '1',
          // Who may use it (DESIGN §4.58): everyone, everyone but its staff side, or its team.
          teamOnly: form.get('access') === 'team',
          staffTeamOnly: form.get('access') === 'staff',
          deletionBinding: field('deletion_binding'),
          deletionWebhookUrl: field('deletion_webhook_url') || null,
          // Its icon on consent and in lists (DESIGN §4.56); empty: its site's.
          ...(form.has('icon_url') ? { iconUrl: field('icon_url') } : {}),
          // The account events it hears (DESIGN §4.51).
          events: (['user', 'membership', 'organization'] as const).filter(
            (g) => form.get(`ev_${g}`) === '1',
          ),
          // What it may ask the people directory (DESIGN §4.48).
          directory: {
            findByEmail: form.get('dir_findByEmail') === '1',
            profiles: form.get('dir_profiles') === '1',
            search: form.get('dir_search') === '1',
            searchOrganizations: form.get('dir_searchOrganizations') === '1',
          },
          ...(Array.isArray(endpoints.value)
            ? {
                endpoints: endpoints.value as {
                  name: string;
                  resource: string;
                  scopes: string[];
                }[],
              }
            : endpoints.value !== undefined
              ? { endpoints: [{ name: '', resource: '', scopes: [] }] }
              : {}),
          ...(clients.value !== undefined && clients.value !== null
            ? { firstPartyClients: clients.value as Record<string, string[]> }
            : {}),
          ...(authz.value !== undefined ? { authz: authz.value } : {}),
        },
        session.user.id,
      );
      if (!saved.ok) {
        const msgs: Record<string, string> = {
          invalid_id: 'Service ID must be 2–31 lowercase letters, digits, hyphens, or underscores.',
          reserved_id: 'That service ID is login’s own.',
          invalid_name: 'Enter a display name.',
          invalid_resource: 'Canonical resource URL must be https.',
          resource_taken: 'Another service already answers at one of these addresses.',
          invalid_scopes: `Give at least one scope; each must start with "${id}:" and have a consent description.`,
          invalid_endpoints:
            'Each endpoint needs a name, an https resource and scopes of this service.',
          invalid_clients:
            'First-party clients: each scope of this service maps to a list of https client IDs.',
          invalid_binding: 'The Service Binding name is upper case, as in wrangler.jsonc.',
          invalid_webhook: 'Deletion webhook URL must be https.',
          invalid_icon: 'The icon URL must be https.',
          invalid_authz:
            'The permissions and roles are invalid, or name something not prefixed with the service ID.',
        };
        return c.html(
          await servicesHtml(c, {
            role,
            error: msgs[saved.reason] ?? 'Invalid service definition.',
          }),
          400,
        );
      }
      await record(c, session, 'admin.service_registered', { service: saved.service.id });
      return c.html(await servicesHtml(c, { role, notice: `Saved "${saved.service.name}".` }));
    }

    if (action === 'enable' || action === 'disable') {
      const id = field('id');
      if (await setServiceEnabled(c.env.DB, now, id, action === 'enable')) {
        await record(c, session, 'admin.service_updated', {
          service: id,
          enabled: action === 'enable',
        });
      }
      return c.html(
        await servicesHtml(c, {
          role,
          notice: action === 'enable' ? 'Service enabled.' : 'Service disabled.',
        }),
      );
    }

    // A signing secret for the service's deletion webhook (DESIGN §4.45), shown once.
    if (action === 'webhook_secret') {
      const id = field('id');
      const secret = await rotateWebhookSecret(c.env, id);
      if (!secret) {
        return c.html(
          await servicesHtml(c, { role, error: 'That service is no longer in the catalog.' }),
          404,
        );
      }
      await record(c, session, 'admin.webhook_secret_rotated', { service: id });
      // Notices given up for want of a secret go again.
      await retryDeadNotices(c.env.DB, id, now);
      return c.html(
        await servicesHtml(
          c,
          { role, notice: 'Signing secret made. The earlier one, if any, no longer works.' },
          { service: id, secret },
        ),
      );
    }

    // Account events given up after two weeks go again (DESIGN §4.51).
    if (action === 'retry_events') {
      const id = field('id');
      await retryDeadEvents(c.env.DB, id, now);
      await record(c, session, 'admin.notices_retried', { service: id });
      workerCtx(c).waitUntil(deliverAccountEvents(c.env, now));
      return c.html(await servicesHtml(c, { role, notice: 'The events are sent again.' }));
    }

    // Even while organizations use it (DESIGN §4.45): turned off for them, then removed.
    if (action === 'delete_everywhere') {
      const id = field('id');
      if (field('confirm_id') !== id) {
        return c.html(
          await servicesHtml(c, {
            role,
            error: 'Type the service ID exactly to remove it. Nothing changed.',
          }),
          400,
        );
      }
      const removed = await deleteServiceEverywhere(c.env, now, id, session.user.id);
      if (!removed.ok) {
        return c.html(
          await servicesHtml(c, {
            role,
            error:
              removed.reason === 'team'
                ? 'That service has an app team. Delete the team organization first.'
                : removed.reason === 'unknown'
                  ? 'That service is no longer in the catalog.'
                  : 'The service couldn’t be removed completely. It is tried again on its own (Deletions).',
          }),
          removed.reason === 'failed' ? 500 : 409,
        );
      }
      await record(c, session, 'admin.service_removed_everywhere', {
        service: id,
        organizations: removed.organizations,
        service_accounts: removed.serviceAccounts,
      });
      return c.html(await servicesHtml(c, { role, notice: 'Service removed everywhere.' }));
    }

    if (action === 'delete') {
      const id = field('id');
      const removed = await deleteService(c.env.DB, id);
      if (!removed.ok) {
        return c.html(
          await servicesHtml(c, {
            role,
            error:
              removed.reason === 'in_use'
                ? 'Organizations still use that service (turned on, a service account or its team). Disable it instead, or turn it off for them first.'
                : 'That service is no longer in the catalog.',
          }),
          409,
        );
      }
      await record(c, session, 'admin.service_deleted', { service: id });
      return c.html(await servicesHtml(c, { role, notice: 'Service deleted.' }));
    }

    return c.html(await servicesHtml(c, { role, error: 'Unknown action.' }), 400);
  });
  // ---- Platform API keys (/admin/api-keys, DESIGN §4.49) ---------------------------------------

  const apiKeysHtml = async (
    c: AppContext,
    view: AdminView,
    made: { name: string; key: string } | null = null,
  ) =>
    adminApiKeysPage({
      keys: await listPlatformKeys(c.env.DB),
      now: deps.now(),
      issuer: c.env.ISSUER,
      made,
      ...view,
    });

  app.get('/admin/api-keys', async (c) => {
    const who = await staff(c, staffCan.manageStaff);
    if (who instanceof Response) return who;
    return c.html(await apiKeysHtml(c, flash(c, who.role)));
  });

  app.post('/admin/api-keys', async (c) => {
    const who = await staffForChange(c, '/admin/api-keys', staffCan.manageStaff);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    if (action === 'create') {
      const keyRole = form.get('role') === 'admin' ? 'admin' : 'support';
      const daysRaw = Number(form.get('days'));
      const days = Number.isInteger(daysRaw) && daysRaw >= 1 && daysRaw <= 730 ? daysRaw : null;
      const name = typeof form.get('name') === 'string' ? (form.get('name') as string) : '';
      const made = await createPlatformKey(c.env.DB, deps.now(), {
        name,
        role: keyRole,
        days,
        createdBy: session.user.id,
      });
      if (!made) {
        return c.html(
          await apiKeysHtml(c, { role, error: 'There are already ten keys. Revoke one first.' }),
          409,
        );
      }
      await record(c, session, 'admin.api_key_created', { key: made.id, role: keyRole });
      return c.html(await apiKeysHtml(c, { role, notice: 'Key made.' }, { name, key: made.key }));
    }
    if (action === 'revoke') {
      const id = form.get('id');
      if (typeof id === 'string' && (await revokePlatformKey(c.env.DB, id))) {
        await record(c, session, 'admin.api_key_revoked', { key: id });
      }
      return c.html(await apiKeysHtml(c, { role, notice: 'Key revoked.' }));
    }
    return c.html(await apiKeysHtml(c, { role, error: 'Unknown action.' }), 400);
  });

  // ---- Temporary users (/admin/temporary, DESIGN §4.47) ----------------------------------------

  const temporaryHtml = async (
    c: AppContext,
    view: AdminView,
    made: { email: string; password: string; expiresAt: number } | null = null,
    prefill?: { org?: string; purpose?: TemporaryPurpose; label?: string },
  ) => {
    const now = deps.now();
    const [{ results: orgs }, users, supportTickets] = await Promise.all([
      c.env.DB.prepare(
        "SELECT id, name FROM organizations WHERE status = 'active' ORDER BY name COLLATE NOCASE LIMIT 500",
      ).all<{ id: string; name: string }>(),
      listTemporaryUsers(c.env.DB),
      listAllOpenSupport(c.env.DB, now),
    ]);
    return adminTemporaryPage({
      users,
      orgs,
      supportTickets,
      domain: temporaryDomain(c.env),
      defaultDays: setting('temp_users.default_days') / 86_400,
      maxDays: setting('temp_users.max_days') / 86_400,
      now,
      made,
      ...(prefill ? { prefill } : {}),
      ...view,
    });
  };

  app.get('/admin/temporary', async (c) => {
    const who = await staff(c);
    if (who instanceof Response) return who;
    const rawPurpose = c.req.query('purpose') as TemporaryPurpose | undefined;
    const org = c.req.query('org')?.trim();
    const label = c.req.query('label')?.trim().slice(0, 80);
    const prefill =
      org || label || (rawPurpose && PURPOSES.includes(rawPurpose))
        ? {
            ...(org ? { org } : {}),
            ...(label ? { label } : {}),
            ...(rawPurpose && PURPOSES.includes(rawPurpose) ? { purpose: rawPurpose } : {}),
          }
        : undefined;
    return c.html(await temporaryHtml(c, flash(c, who.role), null, prefill));
  });

  app.post('/admin/temporary', async (c) => {
    const who = await staffForChange(c, '/admin/temporary', staffCan.manageUsers);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const field = (k: string) => {
      const v = form.get(k);
      return typeof v === 'string' ? v.trim() : '';
    };
    const now = deps.now();
    const fail = async (error: string, status: 400 | 404 | 409 | 500 = 400) =>
      c.html(await temporaryHtml(c, { role, error }), status);
    const action = field('action');

    if (action === 'create') {
      const purpose = field('purpose') as TemporaryPurpose;
      const made = await createTemporaryUser(c.env, now, {
        label: field('label'),
        purpose: PURPOSES.includes(purpose) ? purpose : 'other',
        days: Number(field('days') || setting('temp_users.default_days') / 86_400),
        mfaExempt: form.get('mfa_exempt') === '1',
        captchaExempt: form.get('captcha_exempt') === '1',
        orgId: field('org') || null,
        createdBy: session.user.id,
      });
      if (!made.ok) {
        return fail(
          made.reason === 'invalid_days'
            ? 'Choose how many days it lasts, within the longest allowed (Settings → Temporary users).'
            : made.reason === 'unknown_org'
              ? 'That organization isn’t active.'
              : made.reason === 'no_address'
                ? 'No free address could be made. Try another name.'
                : 'Say who it’s for, in at least two characters.',
        );
      }
      await record(c, session, 'admin.temp_user_created', { target: made.userId });
      return c.html(
        await temporaryHtml(
          c,
          { role, notice: 'Temporary user made.' },
          { email: made.email, password: made.password, expiresAt: made.expiresAt },
        ),
      );
    }

    const userId = field('user');
    if (!userId || !(await isTemporary(c.env.DB, userId))) {
      return fail('That temporary user no longer exists.', 404);
    }
    if (action === 'reset') {
      const password = await resetTemporaryPassword(c.env, now, userId);
      if (!password) return fail('That temporary user no longer exists.', 404);
      const user = (await listTemporaryUsers(c.env.DB)).find((u) => u.userId === userId);
      await record(c, session, 'admin.temp_user_password_reset', { target: userId });
      return c.html(
        await temporaryHtml(
          c,
          { role, notice: 'New password made. The old one no longer works.' },
          { email: user?.email ?? '', password, expiresAt: user?.expiresAt ?? now },
        ),
      );
    }
    if (action === 'extend') {
      const expiresAt = await extendTemporaryUser(c.env.DB, now, userId, Number(field('days')));
      if (expiresAt === null) {
        return fail(
          'Choose how many days from now, within the longest allowed (Settings → Temporary users).',
        );
      }
      await record(c, session, 'admin.temp_user_extended', { target: userId });
      return c.html(await temporaryHtml(c, { role, notice: 'Expiry moved.' }));
    }
    if (action === 'delete') {
      // Deleted like any account: every service deletes its data (DESIGN §4.45).
      if (
        !(await removeAccount(c, now, userId, {
          reason: 'staff',
          actor: session.user.id,
          notify: false,
        }))
      ) {
        return fail(
          'The deletion couldn’t finish. Access was taken away; it is tried again on its own (Deletions).',
          500,
        );
      }
      await record(c, session, 'admin.temp_user_deleted', {});
      return c.html(await temporaryHtml(c, { role, notice: 'Temporary user deleted.' }));
    }
    return fail('Unknown action.');
  });

  // ---- Deletions (/admin/deletions, DESIGN §4.45) ----------------------------------------------

  const deletionsHtml = async (
    c: AppContext,
    view: AdminView,
    filter: { state: string | null; kind: string | null } = { state: null, kind: null },
  ) =>
    adminDeletionsPage({
      deletions: await listDeletions(c.env.DB, filter),
      pending: await pendingNotices(c.env.DB),
      maxAttempts: MAX_ATTEMPTS,
      filter,
      ...view,
    });

  app.get('/admin/deletions', async (c) => {
    const who = await staff(c);
    if (who instanceof Response) return who;
    const pick = (raw: string | undefined, allowed: readonly string[]) =>
      raw && allowed.includes(raw) ? raw : null;
    return c.html(
      await deletionsHtml(c, flash(c, who.role), {
        state: pick(c.req.query('state'), ['scheduled', 'running', 'done', 'failed', 'cancelled']),
        kind: pick(c.req.query('kind'), ['user', 'organization', 'service', 'client']),
      }),
    );
  });

  app.post('/admin/deletions', async (c) => {
    const who = await staffForChange(c, '/admin/deletions', staffCan.manageOrgs);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    if (action === 'retry') {
      const id = form.get('id');
      if (typeof id === 'string' && (await retryDeletion(c.env.DB, id))) {
        await record(c, session, 'admin.deletion_retried', { deletion: id });
        return c.html(await deletionsHtml(c, { role, notice: 'It runs again within 15 minutes.' }));
      }
      return c.html(await deletionsHtml(c, { role, error: 'Nothing to try again.' }), 409);
    }
    if (action === 'retry_notices') {
      const service = form.get('service');
      if (typeof service === 'string' && service) {
        await retryDeadNotices(c.env.DB, service, deps.now());
        await record(c, session, 'admin.notices_retried', { service });
        workerCtx(c).waitUntil(deliverDeletionNotices(c.env, deps.now()));
        return c.html(await deletionsHtml(c, { role, notice: 'The notices are sent again.' }));
      }
    }
    return c.html(await deletionsHtml(c, { role, error: 'Unknown action.' }), 400);
  });

  // ---- Configuration (/admin/settings, DESIGN §4.39) -------------------------------------------

  /** What a text field must be, said once per kind. */
  const TEXT_KIND_RULE: Record<TextKind, string> = {
    text: 'one line, not too long.',
    url: 'an https address.',
    email: 'one email address.',
    choice: 'one of the choices.',
    list: 'one valid entry per line.',
  };

  const settingsHtml = async (view: AdminView, env: Env) =>
    adminSettingsPage({
      captchaSecret: await captchaSecretSet(env),
      settings: (Object.keys(ITEMS) as SettingKey[]).map((key) => ({
        key,
        // The second-factor flag's default is the Worker's variable until the owner chooses.
        value: key === 'mfa.required' ? (mfaRequired(env) ? 1 : 0) : settingValue(key),
        set: settingIsSet(key),
      })),
      texts: (Object.keys(TEXT_ITEMS) as TextKey[]).map((key) => ({
        key,
        value: settingText(key, env),
        set: textIsSet(key),
      })),
      ...view,
    });

  app.get('/admin/settings', async (c) => {
    const who = await staff(c, staffCan.manageStaff);
    if (who instanceof Response) return who;
    return c.html(await settingsHtml(flash(c, who.role), c.env));
  });

  app.post('/admin/settings', async (c) => {
    const who = await staffForChange(c, '/admin/settings', staffCan.manageStaff);
    if (who instanceof Response) return who;
    const { session, role } = who;
    const form = await c.req.raw.formData();
    const action = form.get('action');
    const group = form.get('group');
    const keys = (Object.keys(ITEMS) as SettingKey[]).filter((key) => ITEMS[key].group === group);
    const textKeys = (Object.keys(TEXT_ITEMS) as TextKey[]).filter(
      (key) => TEXT_ITEMS[key].group === group,
    );
    if (keys.length + textKeys.length === 0 || (action !== 'save' && action !== 'reset')) {
      return c.html(await settingsHtml({ role, error: 'Unknown action.' }, c.env), 400);
    }
    const now = deps.now();
    const before = new Map(keys.map((key) => [key, settingValue(key)]));
    const beforeText = new Map(textKeys.map((key) => [key, settingText(key, c.env)]));

    if (action === 'reset') {
      for (const key of textKeys) {
        if (await resetText(c.env.DB, key)) {
          await record(c, session, 'admin.setting_changed', {
            setting: key,
            from: beforeText.get(key) ?? null,
            to: 'default',
          });
        }
      }
      for (const key of keys) {
        if (await resetSetting(c.env.DB, key)) {
          await record(c, session, 'admin.setting_changed', {
            setting: key,
            from: before.get(key) ?? null,
            to: 'default',
          });
        }
      }
      return c.html(await settingsHtml({ role, notice: 'Back to the defaults.' }, c.env));
    }

    // All or nothing: one value out of bounds and none of the group is saved.
    const wanted = new Map<SettingKey, string>();
    for (const key of keys) {
      const raw = form.get(`v.${key}`);
      const text = typeof raw === 'string' ? raw.trim() : '';
      const item = ITEMS[key];
      const value = /^\d{1,9}$/.test(text) ? Number(text) : NaN;
      if (!(value >= item.min && value <= item.max)) {
        return c.html(
          await settingsHtml(
            {
              role,
              error: `“${item.label}” must be a whole number from ${String(item.min)} to ${String(item.max)}. Nothing was saved.`,
            },
            c.env,
          ),
          400,
        );
      }
      wanted.set(key, text);
    }
    const wantedText = new Map<TextKey, string>();
    for (const key of textKeys) {
      const raw = form.get(`t.${key}`);
      const text = typeof raw === 'string' ? raw : '';
      const item = TEXT_ITEMS[key];
      if (validText(key, text) === null) {
        return c.html(
          await settingsHtml(
            {
              role,
              error: `“${item.label}” isn’t valid: ${TEXT_KIND_RULE[item.kind]} Nothing was saved.`,
            },
            c.env,
          ),
          400,
        );
      }
      wantedText.set(key, text);
    }
    let changes = 0;
    for (const [key, text] of wantedText) {
      const saved = await saveText(c.env.DB, now, key, text, c.env);
      if (saved.ok && saved.changed) {
        changes += 1;
        await record(c, session, 'admin.setting_changed', {
          setting: key,
          from: beforeText.get(key) ?? null,
          to: settingText(key, c.env),
        });
      }
    }
    for (const [key, text] of wanted) {
      // The flag is stored only once the owner moves it away from what holds now.
      if (
        key === 'mfa.required' &&
        !settingIsSet(key) &&
        Number(text) === (mfaRequired(c.env) ? 1 : 0)
      ) {
        continue;
      }
      const saved = await saveSetting(c.env.DB, now, key, text);
      if (saved.ok && saved.changed) {
        changes += 1;
        await record(c, session, 'admin.setting_changed', {
          setting: key,
          from: before.get(key) ?? null,
          to: Number(text),
        });
      }
    }
    // Turnstile's secret key (DESIGN §4.46): set, kept, or removed; never shown.
    if (group === 'captcha') {
      const raw = form.get('captcha_secret');
      const secret = typeof raw === 'string' ? raw.trim() : '';
      if (form.get('captcha_secret_clear') === '1') {
        if (await clearCaptchaSecret(c.env)) {
          changes += 1;
          await record(c, session, 'admin.setting_changed', {
            setting: 'captcha.secret',
            from: 'set',
            to: 'removed',
          });
        }
      } else if (secret) {
        if (!(await saveCaptchaSecret(c.env, now, secret))) {
          return c.html(
            await settingsHtml(
              { role, error: 'That doesn’t look like a Turnstile secret key. The rest was saved.' },
              c.env,
            ),
            400,
          );
        }
        changes += 1;
        await record(c, session, 'admin.setting_changed', {
          setting: 'captcha.secret',
          from: null,
          to: 'set',
        });
      }
    }
    return c.html(
      await settingsHtml(
        { role, notice: changes > 0 ? 'Settings saved.' : 'Nothing changed.' },
        c.env,
      ),
    );
  });
}
