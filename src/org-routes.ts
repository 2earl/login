import { BULK_MAX_BYTES, SKIP_LABEL, parseBulk } from './bulk-invite';
import {
  decideItem,
  explain,
  finishReview,
  latestReview,
  reviewCsv,
  startReview,
} from './authz/reviews';
import type { CredentialInput } from './machine-credentials';
import { serviceAccountPage } from './service-account-pages';
import { effective, explainCheck } from './authz/engine';
import {
  attachIamPolicy,
  createIamPolicy,
  deleteIamPolicy,
  detachIamPolicy,
  listIamAttachments,
  listIamPolicies,
  matchPattern,
  principalBelongsToOrg,
} from './authz/iam';
import { orgIamPage, type IamPrincipalOption } from './iam-pages';
import {
  closeRequest,
  createRequest,
  endSupport,
  grantSupport,
  openRequest,
  openRequests,
  openSupport,
} from './authz/requests';
import { describeCondition, parseCondition, type Condition } from './authz/conditions';
import {
  addToGroup,
  createGroup,
  deleteGroup,
  listGroups as listOrgGroups,
  removeFromGroup,
} from './authz/groups';
import { mayDefineRole, mayGrant, mayRevoke } from './authz/grant';
import { NEVER_ASSIGNABLE } from './authz/login-manifest';
import { scopedPermissions } from './authz/types';
import {
  assignRole,
  createCustomRole,
  customRole,
  deleteCustomRole,
  listAssignments,
  listCustomRoles,
  revokeAssignment,
} from './authz/store';
import { resolveAuthzServices, resolveServiceForResource } from './service-registry';
import { activeServicesOf, teamOf } from './customers';
import {
  addCredential,
  createServiceAccount,
  removeCredential,
  serviceAccount,
  serviceAccountView,
  updateServiceAccount,
  deleteServiceAccount,
  listServiceAccounts,
  orgServiceAccountResources,
  serviceAccountScopesFor,
} from './service-accounts';
import { deleteStsPolicy, listStsPolicies, upsertStsPolicy } from './sts-policies';
import type { Hono } from 'hono';
import type { Deps } from './app';
import { audit, type AuditEvent } from './audit';
import { normaliseEmail } from './directory';
import {
  clientIp,
  isSameOrigin,
  underRateLimit,
  workerCtx,
  type AppContext,
  type AppEnv,
} from './http';
import { invitationMail, notify, orgAccountCredentialsMail, sendMail } from './mail';
import { createOrgLoginAccount } from './org-accounts';
import { temporaryDomain } from './temporary-users';
import {
  deactivate,
  isManagedBy,
  managedCounts,
  reactivate,
  signOutEverywhere,
  releaseAccounts,
  setDomainManaged,
  setRequireSso,
  ssoOn,
  ssoOnSql,
} from './managed';
import { discover, issuerUrl, oidcConfig, saveOidc } from './sso-oidc';
import { findGroup, listGroups, setGroupRole } from './scim-groups';
import { createApiKey, listApiKeys, revokeApiKey } from './org-api';
import {
  MAX_EXPORT,
  deleteStream,
  orgAuditEvents,
  parseEventFilter,
  publicRecord,
  readStream,
  saveStream,
  sendTest,
  streamUrl,
  toCsv,
  validAuthHeaderName,
} from './org-audit';

/** How far back the log goes (the security log's retention, DESIGN §4.6). */
const AUDIT_DAYS = 90;
import {
  allowApp,
  appsInUse,
  disallowApp,
  listAllowedApps,
  restrictsApps,
  setRestrictApps,
} from './app-access';
import { authorizationServer } from './oauth';
import {
  MAX_RANGES,
  POLICY_METHODS,
  SESSION_HOURS,
  parseRanges,
  isDefaultPolicy,
  readPolicy,
  savePolicy,
  type PolicyMethod,
} from './org-policy';
import { noticeContext, removeAccount } from './sign-in';
import { changeCheck } from './mfa-routes';
import {
  deleteManagedAccountPage,
  type AppsView,
  type SetupState,
  deleteOrgPage,
  directoryPage,
  invitationPage,
  newOrgPage,
  orgCreationClosedPage,
  orgSetupPage,
  orgAccessMinePage,
  orgReviewPage,
  orgAccessPage,
  orgActivityPage,
  orgPage,
  orgSettingsPage,
} from './org-pages';
import { addDomain, listDomains, normaliseDomain, removeDomain, verifyDomain } from './org-domains';
import { createScimToken, listScimTokens, revokeScimToken } from './scim';
import { certificateExpiry, samlConfig, signingKeyPem, ssoUrl } from './saml';
import { MetadataError, certificateColumns, fetchMetadata, metadataUrl } from './saml-metadata';
import { alertFor, alertOwners } from './org-alerts';
import { isOpen as isSetupOpen, setupInvitation, useSetupInvitation } from './org-setup';
import { staffCan, staffRoleOf } from './staff';
import { dateField } from './sso-upkeep';
import {
  acceptInvitation,
  accountHasAddress,
  canInvite,
  canManageOrganization,
  canRemove,
  canSeeActivity,
  canSetRole,
  createInvitation,
  createOrganization,
  deleteInvitation,
  invitationByToken,
  inviterLabel,
  isOrgRole,
  listInvitations,
  listMembers,
  membership,
  orgName,
  orgRoleCan,
  ROLE_LABEL,
  removeMember,
  renameOrganization,
  setRole,
  type OrgRole,
} from './orgs';
import { MESSAGES, messagePage, notFoundPage } from './pages';
import type { Session } from './sessions';
import { setting } from './config';

import { scheduleOrganizationDeletion } from './deletion';
import { logoutEverywhere } from './backchannel-logout';
/**
 * Organizations (DESIGN §4.14): creating one, its page, invitations, roles, leaving and deleting.
 * Every route is for a signed-in member; to anyone else an organization doesn't exist (404).
 */

const NAME_ERROR = `Use 1 to 60 characters, without links or web addresses.`;

const DONE: Record<string, string> = {
  created: 'Organization created. Invite people below.',
  invited: 'Invitation sent.',
  withdrawn: 'Invitation withdrawn.',
  role: 'Role changed.',
  removed: 'Member removed.',
  renamed: 'Organization renamed.',
  joined: 'You joined the organization.',
  deactivated: 'Account deactivated. It can’t sign in, and its apps lost access.',
  signed_out:
    'Signed out everywhere. Its sessions ended and its apps lost access; it can sign in again.',
  reactivated: 'Account reactivated. It can sign in again.',
  account_deleted: 'Account deleted, in every 2earl service.',
  stream_removed: 'Stream removed. Nothing more is sent.',
};

export function registerOrgRoutes(app: Hono<AppEnv>, deps: Deps): void {
  const signIn = (c: AppContext) => {
    const url = new URL(c.req.url);
    return c.redirect(`/login?return_to=${encodeURIComponent(url.pathname + url.search)}`, 303);
  };

  const record = async (
    c: AppContext,
    session: Session,
    event: AuditEvent,
    detail: Record<string, string | number | boolean | null>,
  ) => {
    const now = deps.now();
    await audit(c.env.DB, now, event, {
      actorUserId: session.user.id,
      ipPrefix: clientIp(c),
      detail,
    });
    // The changes that matter for who can get in are emailed to every owner (DESIGN §4.27).
    if (typeof detail.org === 'string' && alertFor(event, detail)) {
      workerCtx(c).waitUntil(
        alertOwners(
          c.env,
          detail.org,
          event,
          detail,
          { userId: session.user.id },
          noticeContext(c, now),
        ),
      );
    }
  };

  /** The organization page, with a message, for a change that didn't go through. */
  async function showOrg(
    c: AppContext,
    session: Session,
    orgId: string,
    flash: {
      notice?: string;
      error?: string;
      email?: string;
      query?: string;
      roleFilter?: OrgRole;
      /** Lines of a bulk invitation that weren't sent, and why (DESIGN §4.53). */
      bulkSkipped?: { email: string; reason: string }[];
      /** A just-created @2earl.com login account (shown once when not emailed). */
      createdAccount?: {
        email: string;
        password: string;
        mustChange: boolean;
      };
    } = {},
    status: 200 | 400 | 403 | 409 | 429 = 200,
  ) {
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found) return c.html(notFoundPage(), 404);
    const [members, invitations, setup] = await Promise.all([
      listMembers(c.env.DB, orgId),
      canInvite(found.role) ? listInvitations(c.env.DB, orgId, deps.now()) : Promise.resolve([]),
      found.role === 'owner' ? setupState(c.env.DB, orgId) : Promise.resolve(undefined),
    ]);
    return c.html(
      orgPage({
        org: found.org,
        role: found.role,
        userId: session.user.id,
        members,
        invitations,
        loginDomain: temporaryDomain(c.env),
        ...(setup ? { setup } : {}),
        ...flash,
      }),
      status,
    );
  }

  /** How far the company setup is (the owner's guide on the organization's pages). */
  async function setupState(db: D1Database, orgId: string): Promise<SetupState> {
    const row = await db
      .prepare(
        `SELECT
           EXISTS (SELECT 1 FROM org_domains WHERE org_id = ?1 AND verified_at IS NOT NULL) AS verified,
           EXISTS (SELECT 1 FROM org_domains WHERE org_id = ?1 AND managed_at IS NOT NULL) AS managed,
           ${ssoOnSql('?1')} AS sso,
           EXISTS (SELECT 1 FROM scim_tokens WHERE org_id = ?1) AS directory`,
      )
      .bind(orgId)
      .first<{ verified: number; managed: number; sso: number; directory: number }>();
    return {
      verified: row?.verified === 1,
      managed: row?.managed === 1,
      sso: row?.sso === 1,
      directory: row?.directory === 1,
      rules: !isDefaultPolicy(await readPolicy(db, orgId)),
    };
  }

  /**
   * For changes: same origin, rate-limited, signed in, a member of an active organization.
   * Returns the session, the organization's ID and the account's role, or the response to send.
   */
  async function forChange(
    c: AppContext,
  ): Promise<{ session: Session; orgId: string; role: OrgRole; form: FormData } | Response> {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'orgs')))
      return c.html(messagePage(MESSAGES.tooManyAttempts, 'Nothing changed'), 429);
    const session = c.get('session');
    if (!session) return signIn(c);
    const orgId = c.req.param('org') ?? '';
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found) return c.html(notFoundPage(), 404);
    const form = await c.req.raw.formData();
    if (found.org.status !== 'active') {
      return showOrg(c, session, orgId, { error: 'This organization is suspended.' }, 403);
    }
    return { session, orgId, role: found.role, form };
  }

  const back = (orgId: string, done: string) => `/orgs/${encodeURIComponent(orgId)}?done=${done}`;

  // ---- Creating -------------------------------------------------------------------------------

  // Only 2earl's owner and admins create organizations; everyone else gets one by invitation
  // (DESIGN §4.30).
  const mayCreate = async (c: AppContext, userId: string) => {
    const role = await staffRoleOf(c.env, userId);
    return role !== null && staffCan.createOrgs(role);
  };

  app.get('/orgs/new', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    if (!(await mayCreate(c, session.user.id))) return c.html(orgCreationClosedPage(), 403);
    return c.html(newOrgPage());
  });

  app.post('/orgs', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'orgs')))
      return c.html(messagePage(MESSAGES.tooManyAttempts, 'Nothing changed'), 429);
    const session = c.get('session');
    if (!session) return signIn(c);
    if (!(await mayCreate(c, session.user.id))) return c.html(orgCreationClosedPage(), 403);
    const form = await c.req.raw.formData();
    const raw = form.get('name');
    const name = orgName(raw);
    if (!name) {
      return c.html(
        newOrgPage({ name: typeof raw === 'string' ? raw : '', error: NAME_ERROR }),
        400,
      );
    }
    const id = await createOrganization(c.env.DB, deps.now(), session.user.id, name);
    if (!id) {
      return c.html(
        newOrgPage({
          name,
          error: 'You’re in 50 organizations, the most an account can be in. Leave one first.',
        }),
        409,
      );
    }
    await record(c, session, 'org.created', { org: id });
    return c.redirect(back(id, 'created'), 303);
  });

  // ---- Setting one up from 2earl's invitation (DESIGN §4.30) ---------------------------------

  const setupGone = () =>
    messagePage(
      {
        title: 'This invitation no longer works',
        body: 'It was used, withdrawn or has expired. If you still need an organization, ask 2earl to invite you again.',
        action: { href: '/account/orgs', label: 'Your organizations' },
      },
      'Nothing changed',
    );

  app.get('/orgs/setup/:id', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const now = deps.now();
    const invitation = await setupInvitation(c.env.DB, c.req.param('id'));
    if (!invitation) return c.html(setupGone(), 404);
    if (!isSetupOpen(invitation, now)) {
      // Used already: the person who set it up lands in their organization.
      if (invitation.orgId && (await membership(c.env.DB, invitation.orgId, session.user.id))) {
        return c.redirect(`/orgs/${encodeURIComponent(invitation.orgId)}`, 303);
      }
      return c.html(setupGone(), 410);
    }
    const mine = await accountHasAddress(c.env.DB, session.user.id, invitation.email);
    return c.html(
      orgSetupPage({
        id: invitation.id,
        email: invitation.email,
        suggested: invitation.orgName,
        expiresAt: invitation.expiresAt,
        signedInAs: session.user.primaryEmail,
        wrongAddress: !mine,
      }),
      mine ? 200 : 403,
    );
  });

  app.post('/orgs/setup/:id', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'orgs')))
      return c.html(messagePage(MESSAGES.tooManyAttempts, 'Nothing changed'), 429);
    const session = c.get('session');
    if (!session) return signIn(c);
    const now = deps.now();
    const invitation = await setupInvitation(c.env.DB, c.req.param('id'));
    if (!invitation || !isSetupOpen(invitation, now)) return c.html(setupGone(), 410);
    const form = await c.req.raw.formData();
    const raw = form.get('name');
    const name = orgName(raw);
    const view = {
      id: invitation.id,
      email: invitation.email,
      suggested: invitation.orgName,
      expiresAt: invitation.expiresAt,
      signedInAs: session.user.primaryEmail,
    };
    if (!name) {
      return c.html(
        orgSetupPage({ ...view, name: typeof raw === 'string' ? raw : '', error: NAME_ERROR }),
        400,
      );
    }
    const result = await useSetupInvitation(c.env.DB, now, invitation, session.user.id, name);
    if (!result.ok) {
      if (result.reason === 'wrong_address') {
        return c.html(orgSetupPage({ ...view, wrongAddress: true }), 403);
      }
      if (result.reason === 'too_many') {
        return c.html(
          orgSetupPage({
            ...view,
            name,
            error: 'You’re in 50 organizations, the most an account can be in. Leave one first.',
          }),
          409,
        );
      }
      return c.html(setupGone(), 410);
    }
    await record(c, session, 'org.created', {
      org: result.orgId,
      via: 'invitation',
      invitation: invitation.id,
    });
    return c.redirect(back(result.orgId, 'created'), 303);
  });

  // ---- The organization's page ----------------------------------------------------------------

  app.get('/orgs/:org', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const done = DONE[c.req.query('done') ?? ''];
    const query = (c.req.query('q') ?? '').trim().slice(0, 254);
    const rawRole = c.req.query('role') ?? '';
    const roleFilter = (['owner', 'admin', 'auditor', 'member'] as const).includes(
      rawRole as OrgRole,
    )
      ? (rawRole as OrgRole)
      : undefined;
    return showOrg(c, session, c.req.param('org'), {
      ...(done ? { notice: done } : {}),
      ...(query ? { query } : {}),
      ...(roleFilter ? { roleFilter } : {}),
    });
  });

  app.get('/orgs/:org/settings', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    return showSettings(
      c,
      session,
      c.req.param('org'),
      c.req.query('done') === 'renamed' ? { notice: 'Organization renamed.' } : {},
    );
  });

  async function showSettings(
    c: AppContext,
    session: Session,
    orgId: string,
    flash: {
      notice?: string;
      error?: string;
      newKey?: string;
      newSecret?: { id: string; secret: string };
    } = {},
    status: 200 | 400 | 403 | 409 = 200,
  ) {
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found) return c.html(notFoundPage(), 404);
    const owners = (await listMembers(c.env.DB, orgId)).filter((m) => m.role === 'owner').length;
    return c.html(
      orgSettingsPage({
        org: found.org,
        role: found.role,
        owners,
        managed: session.user.managedBy === orgId,
        issuer: c.env.ISSUER,
        ...(found.role === 'owner' ? { apiKeys: await listApiKeys(c.env.DB, orgId) } : {}),
        ...(found.role === 'owner'
          ? {
              serviceAccounts: await listServiceAccounts(c.env.DB, orgId),
              serviceAccountResources: await orgServiceAccountResources(c.env, c.env.DB, orgId),
            }
          : {}),
        ...flash,
      }),
      status,
    );
  }

  // What happened in the organization: owners and admins (DESIGN §4.14, §4.23).
  app.get('/orgs/:org/activity', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    return showActivity(c, session, c.req.param('org'), DONE[c.req.query('done') ?? '']);
  });

  async function showActivity(
    c: AppContext,
    session: Session,
    orgId: string,
    notice?: string,
    flash: { error?: string; secret?: string } = {},
    status: 200 | 400 | 409 = 200,
  ) {
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found || !canSeeActivity(found.role)) return c.html(notFoundPage(), 404);
    const now = deps.now();
    // Newest first: the latest 200 of the last 90 days.
    const records = await orgAuditEvents(c.env.DB, found.org.id, {
      afterAt: now - AUDIT_DAYS * 86_400,
      until: now,
      limit: MAX_EXPORT,
    });
    const names = await c.env.DB.prepare(
      `SELECT u.id, COALESCE(u.display_name, u.primary_email) AS name FROM users u
       JOIN org_members m ON m.user_id = u.id AND m.org_id = ?`,
    )
      .bind(found.org.id)
      .all<{ id: string; name: string | null }>();
    const nameOf = new Map(names.results.map((r) => [r.id, r.name]));
    return c.html(
      orgActivityPage({
        org: found.org,
        role: found.role,
        now,
        entries: records
          .slice(-200)
          .reverse()
          .map((r) => ({
            at: r.at,
            event: r.event,
            actor: r.actor ? (nameOf.get(r.actor.id) ?? r.actor.email) : null,
            target: r.target ? (nameOf.get(r.target.id) ?? r.target.email) : null,
            detail: r.detail,
          })),
        stream: found.role === 'owner' ? await readStream(c.env.DB, found.org.id) : null,
        ...(notice ? { notice } : {}),
        ...flash,
      }),
      status,
    );
  }

  // The log as a file (DESIGN §4.23): owners and admins, the last 7, 30 or 90 days.
  app.get('/orgs/:org/activity/export', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const found = await membership(c.env.DB, c.req.param('org'), session.user.id);
    if (!found || !canSeeActivity(found.role)) return c.html(notFoundPage(), 404);
    const days = [7, 30, 90].includes(Number(c.req.query('days')))
      ? Number(c.req.query('days'))
      : 30;
    const format = c.req.query('format') === 'json' ? 'json' : 'csv';
    const now = deps.now();
    const records = await orgAuditEvents(c.env.DB, found.org.id, {
      afterAt: now - days * 86_400,
      until: now,
      limit: MAX_EXPORT,
    });
    await record(c, session, 'org.audit_exported', {
      org: found.org.id,
      days,
      format,
      count: records.length,
    });
    const stamp = new Date(now * 1000).toISOString().slice(0, 10);
    const filename = `2earl-audit-${found.org.id}-${stamp}.${format}`;
    const headers = {
      'Content-Disposition': `attachment; filename="${filename}"`,
      'Cache-Control': 'no-store',
    };
    return format === 'json'
      ? c.body(
          JSON.stringify(
            { organization: found.org.id, days, events: records.map(publicRecord) },
            null,
            1,
          ),
          200,
          { ...headers, 'Content-Type': 'application/json; charset=utf-8' },
        )
      : c.body(toCsv(records), 200, { ...headers, 'Content-Type': 'text/csv; charset=utf-8' });
  });

  // The organization's API keys: owners, with a recent proof (DESIGN §4.24).
  app.post('/orgs/:org/api-keys', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/settings`);
    if (redirect) return c.redirect(redirect, 303);
    if (ctx.form.get('action') === 'revoke') {
      const key = ctx.form.get('key');
      if (typeof key === 'string' && (await revokeApiKey(c.env.DB, ctx.orgId, key))) {
        await record(c, ctx.session, 'org.api_key_revoked', { org: ctx.orgId, key });
      }
      return showSettings(c, ctx.session, ctx.orgId, {
        notice: 'Key revoked. It stops working at once.',
      });
    }
    const nameRaw = ctx.form.get('name');
    const name = typeof nameRaw === 'string' ? nameRaw.trim().slice(0, 60) : '';
    const access = ctx.form.get('access') === 'write' ? 'write' : 'read';
    if (!name)
      return showSettings(c, ctx.session, ctx.orgId, { error: 'Give the key a name.' }, 400);
    const created = await createApiKey(c.env.DB, now, ctx.orgId, {
      name,
      access,
      createdBy: ctx.session.user.id,
    });
    if (!created) {
      return showSettings(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'An organization can have up to 5 keys. Revoke one first.' },
        409,
      );
    }
    await record(c, ctx.session, 'org.api_key_created', {
      org: ctx.orgId,
      key: created.id,
      name,
      access,
    });
    return showSettings(c, ctx.session, ctx.orgId, { newKey: created.key });
  });

  // ---- Roles in 2earl's apps (DESIGN §4.32) ----------------------------------------------------

  async function showAccess(
    c: AppContext,
    session: Session,
    orgId: string,
    flash: { notice?: string; error?: string } = {},
    status: 200 | 400 | 403 | 409 = 200,
  ) {
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found) return c.html(notFoundPage(), 404);
    const now = deps.now();
    // Which apps' roles belong here (DESIGN §4.35): a customer's, the apps it is enrolled in; an
    // app team's, that app's roles across 2earl.
    const team = await teamOf(c.env.DB, orgId);
    const active = team === null ? await activeServicesOf(c.env.DB, orgId) : new Set<string>();
    const assignable = (await resolveAuthzServices(c.env)).filter((s) => s.id !== 'login');
    const visible = assignable.filter((s) => (team !== null ? s.id === team : active.has(s.id)));
    const scope = team === null ? 'org' : 'platform';
    const sysRoles = new Map(assignable.flatMap((s) => Object.entries(s.authz.roles)));
    if (!orgRoleCan(found.role, 'login:access.read')) {
      // Members see what they may do, and ask for more (phase 13e).
      const [custom, mine] = await Promise.all([
        listCustomRoles(c.env.DB, orgId),
        openRequests(c.env.DB, orgId, now, session.user.id),
      ]);
      const names = (id: string) =>
        sysRoles.get(id)?.name ?? custom.find((r) => r.id === id)?.name ?? id;
      return c.html(
        orgAccessMinePage({
          org: found.org,
          role: found.role,
          mine: await Promise.all(
            visible.map(async (service) => {
              const held = await effective(c.env, {
                subject: { type: 'user', id: session.user.id },
                service: service.id,
                orgId: team === null ? orgId : null,
              });
              return {
                service: service.name,
                permissions: [...held.permissions].map((p) => service.authz.permissions[p] ?? p),
              };
            }),
          ),
          askable: visible.flatMap((service) => [
            ...Object.entries(service.authz.roles)
              .filter(([, r]) => r.assignable === scope && !r.privileged)
              .map(([id, r]) => ({ id, label: `${service.name}: ${r.name}` })),
            ...custom
              .filter((r) => r.service === service.id)
              .map((r) => ({ id: r.id, label: `${service.name}: ${r.name}` })),
          ]),
          requests: mine.map((r) => ({
            id: r.id,
            roleName: names(r.role),
            hours: r.hours,
            createdAt: r.createdAt,
          })),
          ...flash,
        }),
        status,
      );
    }
    const [members, custom, assignments, groups, accounts, localGroups, requests, support] =
      await Promise.all([
        listMembers(c.env.DB, orgId),
        listCustomRoles(c.env.DB, orgId),
        listAssignments(c.env.DB, orgId, now),
        c.env.DB.prepare(
          'SELECT id, display_name FROM scim_groups WHERE org_id = ? ORDER BY display_name COLLATE NOCASE',
        )
          .bind(orgId)
          .all<{ id: string; display_name: string }>(),
        listServiceAccounts(c.env.DB, orgId),
        listOrgGroups(c.env.DB, orgId),
        openRequests(c.env.DB, orgId, now),
        openSupport(c.env.DB, orgId, now),
      ]);
    const memberLabel = new Map(
      members.map((m) => [
        m.userId,
        m.name ? `${m.name}${m.email ? ` (${m.email})` : ''}` : (m.email ?? m.userId),
      ]),
    );
    const groupLabel = new Map([
      ...groups.results.map((g) => [g.id, g.display_name] as const),
      ...localGroups.map((g) => [g.id, g.name] as const),
    ]);
    const accountLabel = new Map(accounts.map((a) => [a.id, a.name]));
    const roleName = (id: string) =>
      sysRoles.get(id)?.name ?? custom.find((r) => r.id === id)?.name ?? id;
    const canManageRoles = team === null && orgRoleCan(found.role, 'login:roles.manage');
    const servicesView = await Promise.all(
      visible.map(async (service) => {
        // Only expose permissions belonging to this organization's scope (never platform/staff
        // permissions like Emanet Merkez in a customer organization).
        const allowed = scopedPermissions(service.authz, scope);
        const visiblePerms = Object.entries(service.authz.permissions)
          .filter(([id]) => allowed.has(id) && !NEVER_ASSIGNABLE.has(id))
          .map(([id, label]) => ({ id, label }));
        let creatablePermissions: { id: string; label: string }[] = [];
        if (canManageRoles && found.org.status === 'active') {
          const held = await effective(c.env, {
            subject: { type: 'user', id: session.user.id },
            service: service.id,
            orgId,
          });
          creatablePermissions = visiblePerms.filter((p) => held.permissions.has(p.id));
        }
        return {
          id: service.id,
          name: service.name,
          permissions: visiblePerms,
          creatablePermissions,
          systemRoles: Object.entries(service.authz.roles)
            .filter(([, r]) => r.assignable === scope)
            .map(([id, r]) => ({
              id,
              name: r.name,
              permissions: [...r.permissions],
              privileged: r.privileged === true,
            })),
          customRoles: team === null ? custom.filter((r) => r.service === service.id) : [],
          defaults: Object.entries(
            (team === null ? service.authz.orgDefaults : service.authz.teamDefaults) ?? {},
          ).map(([base, roleId]) => ({
            base: ROLE_LABEL[base as OrgRole].toLowerCase(),
            role: roleName(roleId),
          })),
        };
      }),
    );
    return c.html(
      orgAccessPage({
        org: found.org,
        role: found.role,
        services: servicesView,
        assignments: assignments.map((a) => ({
          id: a.id,
          service: a.service,
          principal:
            (a.principal.kind === 'user'
              ? memberLabel.get(a.principal.id)
              : a.principal.kind === 'group'
                ? groupLabel.get(a.principal.id)
                : accountLabel.get(a.principal.id)) ?? a.principal.id,
          principalKind: a.principal.kind,
          roleName: roleName(a.role),
          expiresAt: a.expiresAt,
          grantedAt: a.grantedAt,
          reason: a.reason,
          condition: a.condition ? describeCondition(a.condition) : '',
        })),
        members: members
          .filter((m) => m.userId !== session.user.id)
          .map((m) => ({ id: m.userId, label: memberLabel.get(m.userId) ?? m.userId })),
        groups: groups.results.map((g) => ({ id: g.id, label: g.display_name })),
        localGroups: localGroups.map((g) => ({
          id: g.id,
          name: g.name,
          members: g.members.map((id) => ({ id, label: memberLabel.get(id) ?? id })),
        })),
        serviceAccounts: accounts.map((a) => ({ id: a.id, label: a.name })),
        canAssign: orgRoleCan(found.role, 'login:access.assign'),
        canManageRoles,
        requests: requests.map((r) => ({
          id: r.id,
          who: memberLabel.get(r.requester) ?? r.requester,
          roleName: roleName(r.role),
          hours: r.hours,
          reason: r.reason,
          createdAt: r.createdAt,
        })),
        support: support.map((g) => ({
          id: g.id,
          service: assignable.find((sv) => sv.id === g.service)?.name ?? g.service,
          reason: g.reason,
          expiresAt: g.expiresAt,
        })),
        supportServices: (team === null ? visible : [])
          .filter((sv) => sv.authz.supportRole)
          .map((sv) => ({
            id: sv.id,
            name: sv.name,
          })),
        canGrantSupport: orgRoleCan(found.role, 'login:support.grant'),
        isStaff: (await staffRoleOf(c.env, session.user.id)) !== null,
        ...flash,
      }),
      status,
    );
  }

  const text = (form: FormData, name: string) => {
    const value = form.get(name);
    return typeof value === 'string' ? value : '';
  };

  const REFUSED: Record<string, string> = {
    not_allowed: 'Your role in the organization doesn’t allow this.',
    privileged: 'Only owners can give or take this role.',
    self: 'You can’t give yourself a role. Ask another admin or owner.',
    exceeds: 'You can only give roles whose permissions you hold yourself.',
    unknown_role: 'That role doesn’t exist here.',
    unknown_principal: 'Choose a member, directory group or service account of this organization.',
    wrong_scope: 'That role isn’t given in organizations.',
    not_assignable: 'That role can’t be given.',
    invalid_resource: 'That role can’t be given for one item.',
    invalid_expiry: 'Enter a number of days from 1 to 365, or leave it empty.',
    exclusive: 'This person already holds a role that can’t be combined with this one.',
    duplicate: 'They already have this role.',
    too_many: 'The organization has the most roles it can give. Take some back first.',
    invalid_name: 'Give the role a plain name.',
    invalid_permissions: 'Tick at least one permission.',
    unknown_service: 'Choose an app.',
    not_found: 'That role doesn’t exist here.',
    invalid_condition:
      'Check the conditions: networks as CIDR ranges, at least one day, and a “from” before “to”.',
  };

  /** The "Only when…" fields as a condition; null for none, false when they don't make one. */
  function conditionFromForm(form: FormData): Condition | null | false {
    const raw: Record<string, unknown> = {};
    if (form.get('cond_aal2') === 'on') raw.aal2Within = 15 * 60;
    if (form.get('cond_managed') === 'on') raw.managedOnly = true;
    const networks = text(form, 'cond_networks')
      .split(/[\s,]+/)
      .filter(Boolean);
    if (networks.length > 0) raw.networks = networks;
    const days = form.getAll('cond_day').map((d) => Number(d));
    const from = text(form, 'cond_from');
    const to = text(form, 'cond_to');
    if (days.length > 0 || from || to) {
      raw.hours = { tz: text(form, 'cond_tz'), from, to, days };
    }
    if (Object.keys(raw).length === 0) return null;
    return parseCondition(raw) ?? false;
  }

  /**
   * Non-login services and permissions available to IAM policies and the simulator in `orgId`:
   * customer organizations only see org-scoped permissions of actively enrolled services; internal
   * teams see their own service's platform permissions. `login:*` permissions are governed solely
   * by base organization roles and never granted via IAM policies.
   */
  async function orgIamScope(
    env: Env,
    orgId: string,
  ): Promise<{ services: Set<string>; actions: Set<string> }> {
    const team = await teamOf(env.DB, orgId);
    const active = team === null ? await activeServicesOf(env.DB, orgId) : new Set<string>();
    const authzServices = await resolveAuthzServices(env);
    const visibleAuthz = authzServices.filter(
      (s) => s.id !== 'login' && (team !== null ? s.id === team : active.has(s.id)),
    );
    const scope = team === null ? 'org' : 'platform';
    const services = new Set(visibleAuthz.map((s) => s.id));
    const actions = new Set(
      visibleAuthz.flatMap((s) => {
        const allowed = scopedPermissions(s.authz, scope);
        return Object.keys(s.authz.permissions).filter(
          (id) => allowed.has(id) && !NEVER_ASSIGNABLE.has(id),
        );
      }),
    );
    return { services, actions };
  }

  async function showIam(
    c: AppContext,
    session: Session,
    orgId: string,
    extra: {
      notice?: string;
      error?: string;
      simulation?: Parameters<typeof orgIamPage>[0]['simulation'];
    } = {},
    status: 200 | 400 | 409 = 200,
  ) {
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found || found.role !== 'owner') return c.html(notFoundPage(), 404);
    const now = deps.now();
    const [policies, attachments, membersRes, groups, serviceAccounts, scope] = await Promise.all([
      listIamPolicies(c.env.DB, orgId),
      listIamAttachments(c.env.DB, orgId, now),
      c.env.DB.prepare(
        `SELECT u.id, u.primary_email, u.display_name FROM org_members m
         JOIN users u ON u.id = m.user_id AND u.status = 'active'
         WHERE m.org_id = ? ORDER BY u.primary_email`,
      )
        .bind(orgId)
        .all<{ id: string; primary_email: string | null; display_name: string | null }>(),
      listOrgGroups(c.env.DB, orgId),
      listServiceAccounts(c.env.DB, orgId),
      orgIamScope(c.env, orgId),
    ]);
    const principals: IamPrincipalOption[] = [
      ...membersRes.results.map((m) => ({
        value: `user:${m.id}`,
        label: `User: ${m.display_name ?? m.primary_email ?? m.id}`,
      })),
      ...groups.map((g) => ({
        value: `group:${g.id}`,
        label: `Group: ${g.name}`,
      })),
      ...serviceAccounts.map((sa) => ({
        value: `service_account:${sa.id}`,
        label: `Service account: ${sa.name}`,
      })),
    ];
    const actions = [...scope.actions];
    return c.html(
      orgIamPage({
        org: found.org,
        role: found.role,
        policies,
        attachments,
        principals,
        actions,
        ...extra,
      }),
      status,
    );
  }

  app.get('/orgs/:org/iam', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    return showIam(c, session, c.req.param('org'));
  });

  app.post('/orgs/:org/iam', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/iam`);
    if (redirect) return c.redirect(redirect, 303);
    const what = text(ctx.form, 'action');

    if (what === 'create_policy') {
      const effectRaw = text(ctx.form, 'effect');
      const effect = effectRaw === 'deny' ? 'deny' : 'allow';
      const actions = text(ctx.form, 'actions')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const resources = text(ctx.form, 'resources')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const requireAal2 = ctx.form.get('require_aal2') === '1';
      if (effect === 'allow') {
        const scope = await orgIamScope(c.env, ctx.orgId);
        const allowedList = [...scope.actions];
        const forbidden = actions.some((pattern) => {
          const colon = pattern.indexOf(':');
          if (colon <= 0) return true;
          const svc = pattern.slice(0, colon);
          if (!scope.services.has(svc)) return true;
          if (!pattern.includes('*')) return !scope.actions.has(pattern);
          return !allowedList.some((perm) => matchPattern(pattern, perm));
        });
        if (forbidden) {
          return showIam(
            c,
            ctx.session,
            ctx.orgId,
            { error: 'One or more actions aren’t available in this organization.' },
            400,
          );
        }
      }
      const created = await createIamPolicy(c.env.DB, now, {
        orgId: ctx.orgId,
        name: text(ctx.form, 'name'),
        effect,
        actions,
        resources,
        condition: requireAal2 ? { aal2Within: 900 } : null,
        createdBy: ctx.session.user.id,
      });
      if (!created.ok) {
        return showIam(
          c,
          ctx.session,
          ctx.orgId,
          { error: 'Enter a policy name, actions, and resources.' },
          created.reason === 'too_many' ? 409 : 400,
        );
      }
      await record(c, ctx.session, 'iam.policy_created', {
        org: ctx.orgId,
        policy: created.policy.id,
        effect,
      });
      return showIam(c, ctx.session, ctx.orgId, { notice: 'IAM policy created.' });
    }

    if (what === 'delete_policy') {
      const policyId = text(ctx.form, 'policy_id');
      if (!(await deleteIamPolicy(c.env.DB, ctx.orgId, policyId))) {
        return showIam(c, ctx.session, ctx.orgId, { error: 'Policy not found.' }, 400);
      }
      await record(c, ctx.session, 'iam.policy_deleted', { org: ctx.orgId, policy: policyId });
      return showIam(c, ctx.session, ctx.orgId, { notice: 'IAM policy deleted.' });
    }

    if (what === 'attach_policy') {
      const policyId = text(ctx.form, 'policy_id');
      const principalRaw = text(ctx.form, 'principal');
      const colon = principalRaw.indexOf(':');
      const pType = colon > 0 ? principalRaw.slice(0, colon) : '';
      const pId = colon > 0 ? principalRaw.slice(colon + 1) : '';
      if (pType !== 'user' && pType !== 'group' && pType !== 'service_account') {
        return showIam(c, ctx.session, ctx.orgId, { error: 'Choose a valid principal.' }, 400);
      }
      if (!(await principalBelongsToOrg(c.env.DB, ctx.orgId, pType, pId))) {
        return showIam(
          c,
          ctx.session,
          ctx.orgId,
          { error: 'Choose a valid principal in this organization.' },
          400,
        );
      }
      const ttlRaw = text(ctx.form, 'ttl_minutes');
      const ttlMin = ttlRaw ? Number(ttlRaw) : null;
      const expiresAt =
        ttlMin !== null && Number.isFinite(ttlMin) && ttlMin > 0
          ? now + Math.round(ttlMin * 60)
          : null;
      const isBoundary = ctx.form.get('is_boundary') === '1';
      const attached = await attachIamPolicy(c.env.DB, now, {
        policyId,
        orgId: ctx.orgId,
        principalType: pType,
        principalId: pId,
        isBoundary,
        expiresAt,
        createdBy: ctx.session.user.id,
      });
      if (!attached.ok) {
        return showIam(
          c,
          ctx.session,
          ctx.orgId,
          { error: 'Could not attach policy (check that a boundary is an Allow policy).' },
          400,
        );
      }
      await record(c, ctx.session, 'iam.policy_attached', {
        org: ctx.orgId,
        policy: policyId,
        principal: principalRaw,
        boundary: isBoundary,
      });
      return showIam(c, ctx.session, ctx.orgId, { notice: 'IAM policy attached.' });
    }

    if (what === 'detach_policy') {
      const attachmentId = text(ctx.form, 'attachment_id');
      if (!(await detachIamPolicy(c.env.DB, ctx.orgId, attachmentId))) {
        return showIam(c, ctx.session, ctx.orgId, { error: 'Attachment not found.' }, 400);
      }
      await record(c, ctx.session, 'iam.policy_detached', {
        org: ctx.orgId,
        attachment: attachmentId,
      });
      return showIam(c, ctx.session, ctx.orgId, { notice: 'IAM policy detached.' });
    }

    if (what === 'simulate') {
      const principalRaw = text(ctx.form, 'principal');
      const colon = principalRaw.indexOf(':');
      const pType = colon > 0 ? principalRaw.slice(0, colon) : '';
      const pId = colon > 0 ? principalRaw.slice(colon + 1) : '';
      const simAction = text(ctx.form, 'sim_action');
      const rType = text(ctx.form, 'resource_type');
      const rId = text(ctx.form, 'resource_id');
      if ((pType !== 'user' && pType !== 'service_account') || !pId || !simAction) {
        return showIam(
          c,
          ctx.session,
          ctx.orgId,
          { error: 'Select a user or service account and an action to simulate.' },
          400,
        );
      }
      if (!(await principalBelongsToOrg(c.env.DB, ctx.orgId, pType, pId))) {
        return showIam(
          c,
          ctx.session,
          ctx.orgId,
          { error: 'Choose a valid principal in this organization.' },
          400,
        );
      }
      const scope = await orgIamScope(c.env, ctx.orgId);
      if (!scope.actions.has(simAction)) {
        return showIam(
          c,
          ctx.session,
          ctx.orgId,
          { error: 'That action isn’t available in this organization.' },
          400,
        );
      }
      const isSelf = pType === 'user' && pId === ctx.session.user.id;
      try {
        const result = await explainCheck(c.env, {
          subject: { type: pType, id: pId },
          action: simAction,
          orgId: ctx.orgId,
          ...(rType && rId ? { resource: { type: rType, id: rId } } : {}),
          context: {
            now,
            aal2At: isSelf ? ctx.session.aal2At : null,
            ip: isSelf ? clientIp(c) : null,
          },
        });
        return await showIam(c, ctx.session, ctx.orgId, {
          simulation: {
            action: simAction,
            principal: principalRaw,
            resource: rType && rId ? `${rType}:${rId}` : '*',
            result,
          },
        });
      } catch {
        return showIam(c, ctx.session, ctx.orgId, { error: 'Unknown action.' }, 400);
      }
    }

    return showIam(c, ctx.session, ctx.orgId, { error: 'Unknown action.' }, 400);
  });

  app.get('/orgs/:org/access', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const done = c.req.query('done');
    return showAccess(c, session, c.req.param('org'), {
      ...(done && ACCESS_DONE[done] ? { notice: ACCESS_DONE[done] } : {}),
    });
  });

  const ACCESS_DONE: Record<string, string> = {
    assigned: 'Role given. It applies from their next request.',
    revoked: 'Role taken back. It ends at their next request.',
    role_created: 'Role created. Give it to people below.',
    role_deleted: 'Role deleted, and taken back from everyone who had it.',
    group_created: 'Group created. Add people, then give it roles.',
    group_deleted: 'Group deleted, and its roles taken back.',
    group_changed: 'Group changed. It applies from their next request.',
    asked: 'Asked. The organization’s owners and admins decide.',
    withdrawn_request: 'Request withdrawn.',
    approved: 'Approved. They have the role until the hours run out.',
    denied: 'Denied.',
    support_granted: '2earl staff can now look, and change nothing, until the time runs out.',
    support_ended: '2earl staff can’t look any more.',
  };

  app.post('/orgs/:org/access/assign', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    if (!orgRoleCan(ctx.role, 'login:access.assign')) return c.html(notFoundPage(), 404);
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/access`);
    if (redirect) return c.redirect(redirect, 303);
    const actor = { userId: ctx.session.user.id, role: ctx.role };
    const fail = (reason: string, status: 400 | 403 | 409 = 400) =>
      showAccess(
        c,
        ctx.session,
        ctx.orgId,
        { error: REFUSED[reason] ?? 'Nothing changed.' },
        status,
      );

    if (ctx.form.get('action') === 'revoke') {
      const id = ctx.form.get('id');
      const current = (await listAssignments(c.env.DB, ctx.orgId, 0)).find((a) => a.id === id);
      if (!current) return fail('unknown_role');
      const allowed = await mayRevoke(c.env, actor, ctx.orgId, {
        role: current.role,
        principal: current.principal,
      });
      if (!allowed.ok) return fail(allowed.reason, 403);
      await revokeAssignment(c.env.DB, ctx.orgId, current.id);
      await record(c, ctx.session, 'authz.unassigned', {
        org: ctx.orgId,
        assignment: current.id,
        role: current.role,
        principal: `${current.principal.kind}:${current.principal.id}`,
      });
      return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/access?done=revoked`, 303);
    }

    const [kind, id] = text(ctx.form, 'principal').split(':');
    if ((kind !== 'user' && kind !== 'group' && kind !== 'service_account') || !id) {
      return fail('unknown_principal');
    }
    const role = text(ctx.form, 'role');
    const principal = { kind, id } as const;
    const allowed = await mayGrant(c.env, actor, ctx.orgId, { role, principal });
    if (!allowed.ok) return fail(allowed.reason, 403);
    const daysText = text(ctx.form, 'days').trim();
    const days = daysText === '' ? null : Number(daysText);
    if (days !== null && (!Number.isInteger(days) || days < 1 || days > 365)) {
      return fail('invalid_expiry');
    }
    const condition = conditionFromForm(ctx.form);
    if (condition === false) return fail('invalid_condition');
    const reason = ctx.form.get('reason');
    const result = await assignRole(c.env, now, {
      orgId: ctx.orgId,
      principal,
      role,
      expiresAt: days === null ? null : now + days * 24 * 60 * 60,
      grantedBy: actor.userId,
      reason: typeof reason === 'string' ? reason : '',
      condition,
    });
    if (!result.ok) return fail(result.reason, result.reason === 'too_many' ? 409 : 400);
    await record(c, ctx.session, 'authz.assigned', {
      ...(condition ? { condition: describeCondition(condition) } : {}),
      org: ctx.orgId,
      assignment: result.assignment.id,
      role,
      principal: `${kind}:${id}`,
      days,
    });
    return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/access?done=assigned`, 303);
  });

  // Access reviews and "why" (phase 13e).
  async function showReview(
    c: AppContext,
    session: Session,
    orgId: string,
    flash: { notice?: string; error?: string } = {},
    status: 200 | 400 = 200,
  ) {
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found || !orgRoleCan(found.role, 'login:access.read')) return c.html(notFoundPage(), 404);
    const now = deps.now();
    const [members, review, custom, groups, localGroups, accounts] = await Promise.all([
      listMembers(c.env.DB, orgId),
      latestReview(c.env.DB, orgId),
      listCustomRoles(c.env.DB, orgId),
      c.env.DB.prepare('SELECT id, display_name FROM scim_groups WHERE org_id = ?')
        .bind(orgId)
        .all<{ id: string; display_name: string }>(),
      listOrgGroups(c.env.DB, orgId),
      listServiceAccounts(c.env.DB, orgId),
    ]);
    const label = new Map<string, string>([
      ...members.map((m) => [`user:${m.userId}`, m.name ?? m.email ?? m.userId] as const),
      ...groups.results.map(
        (g) => [`group:${g.id}`, `${g.display_name} (directory group)`] as const,
      ),
      ...localGroups.map((g) => [`group:${g.id}`, `${g.name} (group)`] as const),
      ...accounts.map((a) => [`service_account:${a.id}`, `${a.name} (service account)`] as const),
    ]);
    const assignable = (await resolveAuthzServices(c.env)).filter((s) => s.id !== 'login');
    const sysRoles = new Map(assignable.flatMap((s) => Object.entries(s.authz.roles)));
    const roleName = (id: string) =>
      sysRoles.get(id)?.name ?? custom.find((r) => r.id === id)?.name ?? id;
    const serviceName = (id: string) => assignable.find((sv) => sv.id === id)?.name ?? id;
    const whyUser = c.req.query('user');
    const whyService = c.req.query('service');
    const why =
      whyUser && whyService && assignable.some((sv) => sv.id === whyService)
        ? {
            who: label.get(`user:${whyUser}`) ?? whyUser,
            service: serviceName(whyService),
            sources: await explain(c.env.DB, now, { orgId, userId: whyUser, service: whyService }),
          }
        : undefined;
    return c.html(
      orgReviewPage({
        org: found.org,
        role: found.role,
        review: review
          ? {
              ...review,
              items: review.items.map((i) => ({
                assignmentId: i.assignmentId,
                who: label.get(i.principal) ?? i.principal,
                service: serviceName(i.service),
                roleName: roleName(i.role),
                decision: i.decision,
              })),
            }
          : null,
        canStart: orgRoleCan(found.role, 'login:access.review'),
        canDecide: orgRoleCan(found.role, 'login:access.assign'),
        members: members.map((m) => ({ id: m.userId, label: m.name ?? m.email ?? m.userId })),
        services: assignable.map((sv) => ({ id: sv.id, name: sv.name })),
        ...(why ? { why } : {}),
        ...flash,
      }),
      status,
    );
  }

  app.get('/orgs/:org/access/review', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const done = c.req.query('done');
    const notes: Record<string, string> = {
      started: 'Review started. Mark each role keep or remove, then finish.',
      finished: 'Review finished. Roles marked remove were taken back.',
      decided: 'Saved.',
    };
    return showReview(
      c,
      session,
      c.req.param('org'),
      done && notes[done] ? { notice: notes[done] } : {},
    );
  });

  app.get('/orgs/:org/access/review.csv', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const orgId = c.req.param('org');
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found || !orgRoleCan(found.role, 'login:access.read')) return c.html(notFoundPage(), 404);
    const review = await latestReview(c.env.DB, orgId);
    if (!review) return c.html(notFoundPage(), 404);
    const members = await listMembers(c.env.DB, orgId);
    const names = new Map(members.map((m) => [`user:${m.userId}`, m.email ?? m.userId]));
    return c.body(
      reviewCsv(review, (p) => names.get(p) ?? p),
      200,
      {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="access-review-${review.id}.csv"`,
        'Cache-Control': 'no-store',
      },
    );
  });

  app.post('/orgs/:org/access/review', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const action = text(ctx.form, 'action');
    const back = (done: string) =>
      c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/access/review?done=${done}`, 303);
    if (action === 'start' || action === 'finish') {
      if (!orgRoleCan(ctx.role, 'login:access.review')) return c.html(notFoundPage(), 404);
      const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/access/review`);
      if (redirect) return c.redirect(redirect, 303);
      if (action === 'start') {
        const started = await startReview(c.env.DB, now, ctx.orgId, ctx.session.user.id);
        if (!started.ok) {
          return showReview(
            c,
            ctx.session,
            ctx.orgId,
            {
              error:
                started.reason === 'open'
                  ? 'A review is open already. Finish it first.'
                  : 'No roles are given in the organization: nothing to review.',
            },
            400,
          );
        }
        await record(c, ctx.session, 'authz.review_started', {
          org: ctx.orgId,
          review: started.id,
        });
        return back('started');
      }
      const removed = await finishReview(
        c.env.DB,
        now,
        ctx.orgId,
        text(ctx.form, 'review'),
        ctx.session.user.id,
      );
      if (removed === null)
        return showReview(c, ctx.session, ctx.orgId, { error: 'That review isn’t open.' }, 400);
      await record(c, ctx.session, 'authz.review_finished', {
        org: ctx.orgId,
        review: text(ctx.form, 'review'),
        removed,
      });
      return back('finished');
    }
    if (action !== 'keep' && action !== 'remove') return c.html(notFoundPage(), 404);
    if (!orgRoleCan(ctx.role, 'login:access.assign')) return c.html(notFoundPage(), 404);
    await decideItem(c.env.DB, now, ctx.orgId, {
      reviewId: text(ctx.form, 'review'),
      assignmentId: text(ctx.form, 'item'),
      decision: action,
      decidedBy: ctx.session.user.id,
    });
    return back('decided');
  });

  // Asking for a role, and deciding (phase 13e).
  app.post('/orgs/:org/access/requests', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const action = text(ctx.form, 'action');
    const back = (done: string) =>
      c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/access?done=${done}`, 303);
    const fail = (error: string, status: 400 | 403 = 400) =>
      showAccess(c, ctx.session, ctx.orgId, { error }, status);
    if (action === 'ask') {
      const result = await createRequest(c.env.DB, now, {
        orgId: ctx.orgId,
        requester: ctx.session.user.id,
        role: text(ctx.form, 'role'),
        hours: Number(text(ctx.form, 'hours')),
        reason: text(ctx.form, 'reason'),
      });
      if (!result.ok) {
        return fail(
          {
            unknown_role: 'That role can’t be asked for.',
            invalid_hours: 'Enter 1 to 720 hours.',
            invalid_reason: 'Say why you need it.',
            too_many: 'You have 5 requests waiting. Wait for a decision first.',
            duplicate: 'You asked for this role already.',
          }[result.reason],
        );
      }
      await record(c, ctx.session, 'authz.access_requested', {
        org: ctx.orgId,
        request: result.request.id,
        role: result.request.role,
        hours: result.request.hours,
      });
      return back('asked');
    }
    const request = await openRequest(c.env.DB, ctx.orgId, text(ctx.form, 'id'), now);
    if (!request) return fail('That request isn’t waiting any more.');
    if (action === 'withdraw') {
      if (request.requester !== ctx.session.user.id) return c.html(notFoundPage(), 404);
      await closeRequest(c.env.DB, now, {
        id: request.id,
        orgId: ctx.orgId,
        status: 'withdrawn',
        decidedBy: ctx.session.user.id,
      });
      return back('withdrawn_request');
    }
    if (action !== 'approve' && action !== 'deny') return fail('Nothing changed.');
    if (!orgRoleCan(ctx.role, 'login:access.assign')) return c.html(notFoundPage(), 404);
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/access`);
    if (redirect) return c.redirect(redirect, 303);
    const allowed = await mayGrant(
      c.env,
      { userId: ctx.session.user.id, role: ctx.role },
      ctx.orgId,
      { role: request.role, principal: { kind: 'user', id: request.requester } },
    );
    if (!allowed.ok) return fail(REFUSED[allowed.reason] ?? 'Nothing changed.', 403);
    let assignment: string | undefined;
    if (action === 'approve') {
      const given = await assignRole(c.env, now, {
        orgId: ctx.orgId,
        principal: { kind: 'user', id: request.requester },
        role: request.role,
        expiresAt: now + request.hours * 3600,
        grantedBy: ctx.session.user.id,
        reason: request.reason,
      });
      if (!given.ok) return fail(REFUSED[given.reason] ?? 'Nothing changed.');
      assignment = given.assignment.id;
    }
    const closed = await closeRequest(c.env.DB, now, {
      id: request.id,
      orgId: ctx.orgId,
      status: action === 'approve' ? 'approved' : 'denied',
      decidedBy: ctx.session.user.id,
      ...(assignment ? { assignment } : {}),
    });
    if (!closed && assignment) await revokeAssignment(c.env.DB, ctx.orgId, assignment);
    await record(c, ctx.session, 'authz.access_request_decided', {
      org: ctx.orgId,
      request: request.id,
      role: request.role,
      target: request.requester,
      approved: action === 'approve',
    });
    return back(action === 'approve' ? 'approved' : 'denied');
  });

  // Letting 2earl staff in to help (phase 13e): owners.
  app.post('/orgs/:org/access/support', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    if (!orgRoleCan(ctx.role, 'login:support.grant')) return c.html(notFoundPage(), 404);
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/access`);
    if (redirect) return c.redirect(redirect, 303);
    const back = (done: string) =>
      c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/access?done=${done}`, 303);
    if (text(ctx.form, 'action') === 'end') {
      if (await endSupport(c.env.DB, now, ctx.orgId, text(ctx.form, 'id'))) {
        await record(c, ctx.session, 'org.support_access_ended', { org: ctx.orgId });
      }
      return back('support_ended');
    }
    const hours = Number(text(ctx.form, 'hours'));
    const service = text(ctx.form, 'service');
    const result = await grantSupport(c.env.DB, now, {
      orgId: ctx.orgId,
      service,
      hours,
      reason: text(ctx.form, 'reason'),
      grantedBy: ctx.session.user.id,
    });
    if (!result.ok) {
      return showAccess(
        c,
        ctx.session,
        ctx.orgId,
        {
          error: {
            unknown_service: 'Choose an app.',
            invalid_hours: 'Enter 1 to 72 hours.',
            invalid_reason: 'Say what 2earl should help with.',
          }[result.reason],
        },
        400,
      );
    }
    await record(c, ctx.session, 'org.support_access_granted', {
      org: ctx.orgId,
      service,
      hours,
    });
    return back('support_granted');
  });

  app.post('/orgs/:org/access/groups', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    if (!orgRoleCan(ctx.role, 'login:access.assign')) return c.html(notFoundPage(), 404);
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/access`);
    if (redirect) return c.redirect(redirect, 303);
    const action = text(ctx.form, 'action');
    const id = text(ctx.form, 'id');
    const user = text(ctx.form, 'user');
    const GROUP_REFUSED: Record<string, string> = {
      invalid_name: 'Give the group a plain name.',
      duplicate: 'A group with that name exists already.',
      too_many: 'The organization has the most groups, or the group the most members, it can.',
      not_found: 'That group doesn’t exist here.',
      not_a_member: 'Only members of the organization can be in its groups.',
    };
    const fail = (reason: string) =>
      showAccess(
        c,
        ctx.session,
        ctx.orgId,
        { error: GROUP_REFUSED[reason] ?? 'Nothing changed.' },
        400,
      );
    const done = (what: string) =>
      c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/access?done=${what}`, 303);
    if (action === 'create') {
      const result = await createGroup(
        c.env.DB,
        now,
        ctx.orgId,
        text(ctx.form, 'name'),
        ctx.session.user.id,
      );
      if (!result.ok) return fail(result.reason);
      await record(c, ctx.session, 'authz.group_created', { org: ctx.orgId, group: result.id });
      return done('group_created');
    }
    if (action === 'delete') {
      if (await deleteGroup(c.env.DB, ctx.orgId, id)) {
        await record(c, ctx.session, 'authz.group_deleted', { org: ctx.orgId, group: id });
      }
      return done('group_deleted');
    }
    if (action === 'add') {
      const result = await addToGroup(c.env.DB, now, ctx.orgId, id, user);
      if (!result.ok) return fail(result.reason);
      await record(c, ctx.session, 'authz.group_member_added', {
        org: ctx.orgId,
        group: id,
        target: user,
      });
      return done('group_changed');
    }
    if (action === 'remove') {
      if (await removeFromGroup(c.env.DB, ctx.orgId, id, user)) {
        await record(c, ctx.session, 'authz.group_member_removed', {
          org: ctx.orgId,
          group: id,
          target: user,
        });
      }
      return done('group_changed');
    }
    return fail('not_found');
  });

  app.post('/orgs/:org/access/roles', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    if (!orgRoleCan(ctx.role, 'login:roles.manage')) return c.html(notFoundPage(), 404);
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/access`);
    if (redirect) return c.redirect(redirect, 303);
    const actor = { userId: ctx.session.user.id, role: ctx.role };
    const fail = (reason: string, status: 400 | 403 | 409 = 400) =>
      showAccess(
        c,
        ctx.session,
        ctx.orgId,
        { error: REFUSED[reason] ?? 'Nothing changed.' },
        status,
      );

    if (ctx.form.get('action') === 'delete') {
      const id = text(ctx.form, 'id');
      const current = await customRole(c.env.DB, ctx.orgId, id);
      if (!current) return fail('not_found');
      const allowed = await mayDefineRole(
        c.env,
        actor,
        ctx.orgId,
        current.service,
        current.permissions,
      );
      if (!allowed.ok) return fail(allowed.reason, 403);
      await deleteCustomRole(c.env.DB, ctx.orgId, id);
      await record(c, ctx.session, 'authz.role_deleted', {
        org: ctx.orgId,
        role: id,
        name: current.name,
      });
      return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/access?done=role_deleted`, 303);
    }

    const service = text(ctx.form, 'service');
    const permissions = ctx.form
      .getAll('permission')
      .filter((p): p is string => typeof p === 'string');
    const allowed = await mayDefineRole(c.env, actor, ctx.orgId, service, permissions);
    if (!allowed.ok) return fail(allowed.reason, 403);
    const name = ctx.form.get('name');
    const description = ctx.form.get('description');
    const created = await createCustomRole(c.env.DB, now, {
      orgId: ctx.orgId,
      service,
      name: typeof name === 'string' ? name : '',
      description: typeof description === 'string' ? description : '',
      permissions,
      createdBy: actor.userId,
    });
    if (!created.ok) return fail(created.reason, created.reason === 'too_many' ? 409 : 400);
    await record(c, ctx.session, 'authz.role_created', {
      org: ctx.orgId,
      role: created.role.id,
      name: created.role.name,
      service,
      permissions: created.role.permissions.join(' '),
    });
    return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/access?done=role_created`, 303);
  });

  // The organization's service accounts: owners, with a recent proof (DESIGN §4.33).
  app.post('/orgs/:org/service-accounts', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/settings`);
    if (redirect) return c.redirect(redirect, 303);
    if (ctx.form.get('action') === 'delete') {
      const id = ctx.form.get('id');
      const gone = typeof id === 'string' ? await deleteServiceAccount(c.env, ctx.orgId, id) : null;
      if (gone) {
        await record(c, ctx.session, 'org.service_account_deleted', {
          org: ctx.orgId,
          service_account: gone.id,
        });
      }
      return showSettings(c, ctx.session, ctx.orgId, {
        notice: 'Service account deleted. Its tokens stop working within a minute.',
      });
    }
    const nameRaw = ctx.form.get('name');
    // Each ticked box is "<resource> <scope>"; all must be for one resource.
    const ticked = ctx.form
      .getAll('scope')
      .filter((v): v is string => typeof v === 'string')
      .map((v) => v.split(' '));
    const resources = [...new Set(ticked.map(([r]) => r ?? ''))];
    const networksRaw = ctx.form.get('networks');
    const result =
      resources.length === 1
        ? await createServiceAccount(c.env, now, {
            orgId: ctx.orgId,
            name: typeof nameRaw === 'string' ? nameRaw : '',
            resource: resources[0] ?? '',
            scopes: ticked.map(([, scope]) => scope ?? ''),
            credential: credentialFromForm(ctx.form),
            networks: typeof networksRaw === 'string' ? [networksRaw] : [],
            createdBy: ctx.session.user.id,
          })
        : ({ ok: false, reason: 'invalid_scopes' } as const);
    if (!result.ok) {
      return showSettings(
        c,
        ctx.session,
        ctx.orgId,
        { error: SA_ERRORS[result.reason] ?? 'That didn’t work.' },
        result.reason === 'too_many' ? 409 : 400,
      );
    }
    await record(c, ctx.session, 'org.service_account_created', {
      org: ctx.orgId,
      service_account: result.account.id,
      resource: result.account.resource,
      scope: result.account.scopes.join(' '),
      auth: result.account.credentials.map((x) => x.kind).join(' '),
    });
    return showSettings(
      c,
      ctx.session,
      ctx.orgId,
      result.secret
        ? { newSecret: { id: result.account.id, secret: result.secret } }
        : { notice: `Service account created. Its client ID is ${result.account.id}.` },
    );
  });

  // One service account: owners (DESIGN §4.33, phase 14).
  async function showServiceAccount(
    c: AppContext,
    session: Session,
    orgId: string,
    accountId: string,
    flash: { notice?: string; error?: string; newSecret?: string } = {},
    status: 200 | 400 | 409 = 200,
  ) {
    const found = await membership(c.env.DB, orgId, session.user.id);
    const account = await serviceAccountView(c.env.DB, accountId);
    if (!found || found.role !== 'owner' || account?.orgId !== orgId) {
      return c.html(notFoundPage(), 404);
    }
    const svc = await resolveServiceForResource(c.env, account.resource);
    return c.html(
      serviceAccountPage({
        org: found.org,
        role: found.role,
        account,
        scopes: serviceAccountScopesFor(svc),
        serviceName: svc?.name ?? account.resource,
        issuer: c.env.ISSUER,
        policies: await listStsPolicies(c.env.DB, accountId),
        allResources: await orgServiceAccountResources(c.env, c.env.DB, orgId),
        ...flash,
      }),
      status,
    );
  }

  app.get('/orgs/:org/service-accounts/:id', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    return showServiceAccount(c, session, c.req.param('org'), c.req.param('id'));
  });

  app.post('/orgs/:org/service-accounts/:id', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const id = c.req.param('id');
    const here = `/orgs/${ctx.orgId}/service-accounts/${id}`;
    const redirect = changeCheck(ctx.session, now, here);
    if (redirect) return c.redirect(redirect, 303);
    const account = await serviceAccount(c.env.DB, id);
    if (account?.orgId !== ctx.orgId) return c.html(notFoundPage(), 404);
    const show = (
      flash: { notice?: string; error?: string; newSecret?: string },
      status: 200 | 400 | 409 = 200,
    ) => showServiceAccount(c, ctx.session, ctx.orgId, id, flash, status);
    const what = ctx.form.get('action');
    if (what === 'add_credential') {
      const added = await addCredential(
        c.env,
        now,
        id,
        credentialFromForm(ctx.form),
        ctx.session.user.id,
      );
      if (!added.ok) return show({ error: SA_ERRORS[added.reason] ?? 'That didn’t work.' }, 400);
      await record(c, ctx.session, 'org.service_account_credential_added', {
        org: ctx.orgId,
        service_account: id,
        kind: added.credentials.map((x) => x.kind).join(' '),
        credential: added.credentials.map((x) => x.id).join(' '),
      });
      return show(
        added.secret
          ? { newSecret: added.secret }
          : { notice: 'Credential added. Switch your server to it, then remove the old one.' },
      );
    }
    if (what === 'remove_credential') {
      const credential = ctx.form.get('credential');
      const removed =
        typeof credential === 'string' ? await removeCredential(c.env.DB, id, credential) : null;
      if (!removed?.ok) {
        return show(
          {
            error:
              removed?.reason === 'last_credential'
                ? (SA_ERRORS.last_credential ?? '')
                : 'No such credential.',
          },
          409,
        );
      }
      await record(c, ctx.session, 'org.service_account_credential_removed', {
        org: ctx.orgId,
        service_account: id,
        credential: removed.credential.id,
        kind: removed.credential.kind,
      });
      return show({ notice: 'Credential removed. It can’t get tokens any more.' });
    }
    if (what === 'update' || what === 'disable' || what === 'enable') {
      const name = ctx.form.get('name');
      const networks = ctx.form.get('networks');
      const change =
        what === 'update'
          ? {
              ...(typeof name === 'string' ? { name } : {}),
              scopes: ctx.form.getAll('scope').filter((v): v is string => typeof v === 'string'),
              networks: typeof networks === 'string' ? networks : '',
            }
          : { status: what === 'disable' ? ('disabled' as const) : ('active' as const) };
      const updated = await updateServiceAccount(c.env, id, change);
      if (!updated.ok)
        return show({ error: SA_ERRORS[updated.reason] ?? 'That didn’t work.' }, 400);
      await record(c, ctx.session, 'org.service_account_updated', {
        org: ctx.orgId,
        service_account: id,
        change: what,
        scope: updated.account.scopes.join(' '),
        networks: updated.account.networks.join(' '),
        status: updated.account.status,
      });
      return show({
        notice:
          what === 'disable'
            ? 'Disabled. Its tokens stopped working.'
            : what === 'enable'
              ? 'Enabled again.'
              : 'Saved.',
      });
    }
    if (what === 'add_sts_policy') {
      const ticked = ctx.form
        .getAll('scope')
        .filter((v): v is string => typeof v === 'string')
        .map((v) => v.split(' '));
      const resources = [...new Set(ticked.map(([r]) => r ?? '').filter(Boolean))];
      const ttlRaw = ctx.form.get('max_ttl_seconds');
      const maxTtlSeconds = typeof ttlRaw === 'string' && ttlRaw.trim() ? Number(ttlRaw) : 300;
      const requireAal2 = ctx.form.get('require_aal2') === '1';
      if (resources.length !== 1) {
        return show({ error: 'Pick scopes from one target service.' }, 400);
      }
      const saved = await upsertStsPolicy(c.env, now, {
        orgId: ctx.orgId,
        actorAccountId: id,
        targetResource: resources[0] ?? '',
        allowedScopes: ticked.map(([, scope]) => scope ?? '').filter(Boolean),
        maxTtlSeconds,
        requireAal2,
        createdBy: ctx.session.user.id,
      });
      if (!saved.ok) {
        const msg =
          saved.reason === 'too_many_policies'
            ? 'Too many delegation policies for this service account.'
            : saved.reason === 'invalid_ttl'
              ? 'Max token lifetime must be between 60 and 900 seconds.'
              : 'Pick at least one valid scope for a target service.';
        return show({ error: msg }, saved.reason === 'too_many_policies' ? 409 : 400);
      }
      await record(c, ctx.session, 'sts.policy_created', {
        org: ctx.orgId,
        service_account: id,
        target_resource: saved.policy.targetResource,
        scope: saved.policy.allowedScopes.join(' '),
        max_ttl: saved.policy.maxTtlSeconds,
        require_aal2: saved.policy.requireAal2,
      });
      return show({ notice: 'Delegation policy saved.' });
    }
    if (what === 'remove_sts_policy') {
      const policyId = ctx.form.get('policy_id');
      if (typeof policyId !== 'string' || !policyId) {
        return show({ error: 'Policy not found.' }, 400);
      }
      const removed = await deleteStsPolicy(c.env.DB, ctx.orgId, id, policyId);
      if (!removed) return show({ error: 'Policy not found.' }, 400);
      await record(c, ctx.session, 'sts.policy_deleted', {
        org: ctx.orgId,
        service_account: id,
        policy_id: policyId,
      });
      return show({ notice: 'Delegation policy removed.' });
    }
    return show({ error: 'Unknown action.' }, 400);
  });

  // Streaming to the organization's own security monitoring: owners (DESIGN §4.23).
  app.post('/orgs/:org/activity/stream', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/activity`);
    if (redirect) return c.redirect(redirect, 303);
    const action = ctx.form.get('action');
    if (action === 'delete') {
      await deleteStream(c.env.DB, ctx.orgId);
      await record(c, ctx.session, 'org.audit_stream_changed', { org: ctx.orgId, removed: true });
      return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/activity?done=stream_removed`, 303);
    }
    if (action === 'test') {
      const status = await sendTest(c.env, deps.fetch, now, ctx.orgId);
      return showActivity(
        c,
        ctx.session,
        ctx.orgId,
        /^2\d\d$/.test(status) ? `Test event delivered (HTTP ${status}).` : undefined,
        /^2\d\d$/.test(status) ? {} : { error: `The test wasn’t accepted: ${status}.` },
      );
    }
    const url = streamUrl(ctx.form.get('url'));
    if (!url) {
      return showActivity(
        c,
        ctx.session,
        ctx.orgId,
        undefined,
        { error: 'Enter a public https URL (private or local addresses aren’t allowed).' },
        400,
      );
    }
    const rawHeaderName = text(ctx.form, 'auth_header_name').trim();
    const rawHeaderValue = text(ctx.form, 'auth_header_value').trim();
    const clearAuthHeader = ctx.form.get('clear_auth_header') === '1';
    let authHeaderName: string | null = null;
    if (!clearAuthHeader && (rawHeaderName || rawHeaderValue)) {
      authHeaderName = validAuthHeaderName(rawHeaderName);
      if (!authHeaderName) {
        return showActivity(
          c,
          ctx.session,
          ctx.orgId,
          undefined,
          { error: 'Enter a valid HTTP header name (for example Authorization or X-API-Key).' },
          400,
        );
      }
      if (!rawHeaderValue) {
        return showActivity(
          c,
          ctx.session,
          ctx.orgId,
          undefined,
          { error: 'Enter the header value (token or API key).' },
          400,
        );
      }
    }
    const eventFilter = parseEventFilter(
      ctx.form.getAll('categories').map((v) => (typeof v === 'string' ? v : '')),
    );
    const secret = await saveStream(c.env, now, ctx.orgId, {
      url,
      enabled: ctx.form.get('enabled') === 'on',
      rotate: action === 'rotate',
      authHeaderName,
      authHeaderValue: rawHeaderValue || null,
      clearAuthHeader,
      eventFilter,
    });
    await record(c, ctx.session, 'org.audit_stream_changed', {
      org: ctx.orgId,
      enabled: ctx.form.get('enabled') === 'on',
      rotated: secret !== null,
      filtered: eventFilter.length > 0,
    });
    return showActivity(
      c,
      ctx.session,
      ctx.orgId,
      'Stream saved. New events go out within a minute.',
      secret ? { secret } : {},
    );
  });

  // Downloadable CSV template for bulk invitations.
  app.get('/orgs/:org/invitations/template.csv', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const found = await membership(c.env.DB, c.req.param('org'), session.user.id);
    if (!found || !canInvite(found.role)) return c.html(notFoundPage(), 404);
    const csv =
      'email,role\nada@example.com,member\ngrace@example.com,admin\nlinus@example.com,auditor\n';
    return c.body(csv, 200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="invitations-template.csv"',
      'Cache-Control': 'no-store',
    });
  });

  // Organization-created {username}@2earl.com login accounts: owners.
  app.post('/orgs/:org/accounts/create', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}`);
    if (redirect) return c.redirect(redirect, 303);
    const username = text(ctx.form, 'username');
    const displayName = text(ctx.form, 'display_name');
    const rawRole = text(ctx.form, 'role');
    const role = rawRole === 'admin' || rawRole === 'auditor' ? rawRole : 'member';
    const requirePasswordChange = ctx.form.get('require_change') === '1';
    const rawDelivery = text(ctx.form, 'delivery_email').trim();
    let deliveryEmail: string | null = null;
    if (rawDelivery) {
      deliveryEmail = normaliseEmail(rawDelivery);
      if (!deliveryEmail) {
        return showOrg(
          c,
          ctx.session,
          ctx.orgId,
          { error: 'Enter a valid email address to send the password to, or leave it blank.' },
          400,
        );
      }
    }
    const created = await createOrgLoginAccount(c.env, now, {
      orgId: ctx.orgId,
      username,
      displayName,
      role,
      requirePasswordChange,
    });
    if (!created.ok) {
      const msg = {
        invalid_username:
          'Enter 3 to 50 lowercase letters, numbers, dots, hyphens or underscores for the username.',
        reserved: 'That username is reserved. Choose another one.',
        taken: 'That login address is already in use. Choose another username.',
        invalid_role: 'Choose member, auditor or admin.',
      }[created.reason];
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: msg },
        created.reason === 'taken' ? 409 : 400,
      );
    }
    await record(c, ctx.session, 'org.account_created', {
      org: ctx.orgId,
      target: created.userId,
      role,
      emailed: deliveryEmail !== null,
    });
    if (deliveryEmail) {
      const orgRow = await c.env.DB.prepare('SELECT name FROM organizations WHERE id = ?')
        .bind(ctx.orgId)
        .first<{ name: string }>();
      const sent = await sendMail(
        c.env,
        deliveryEmail,
        orgAccountCredentialsMail({
          org: orgRow?.name ?? ctx.orgId,
          loginEmail: created.email,
          password: created.password,
          mustChange: created.mustChange,
          issuer: c.env.ISSUER,
        }),
      );
      if (sent) {
        return showOrg(c, ctx.session, ctx.orgId, {
          notice: `Account created (${created.email}) and login details emailed to ${deliveryEmail}.`,
        });
      }
      return showOrg(c, ctx.session, ctx.orgId, {
        error: `Account created (${created.email}), but the email to ${deliveryEmail} couldn’t be sent. Copy the password below and share it directly.`,
        createdAccount: {
          email: created.email,
          password: created.password,
          mustChange: created.mustChange,
        },
      });
    }
    return showOrg(c, ctx.session, ctx.orgId, {
      notice: `Account created for ${created.email}. Copy the password below now: it won’t be shown again.`,
      createdAccount: {
        email: created.email,
        password: created.password,
        mustChange: created.mustChange,
      },
    });
  });

  app.post('/orgs/:org/name', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    if (!canManageOrganization(ctx.role))
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'Only owners can rename the organization.' },
        403,
      );
    const name = orgName(ctx.form.get('name'));
    if (!name) return showSettings(c, ctx.session, ctx.orgId, { error: NAME_ERROR }, 400);
    await renameOrganization(c.env.DB, deps.now(), ctx.orgId, name);
    await record(c, ctx.session, 'org.renamed', { org: ctx.orgId });
    return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/settings?done=renamed`, 303);
  });

  // ---- Invitations ----------------------------------------------------------------------------

  app.post('/orgs/:org/invitations', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const { session, orgId } = ctx;
    if (!canInvite(ctx.role))
      return showOrg(
        c,
        session,
        orgId,
        { error: 'Only owners and admins can invite people.' },
        403,
      );
    const rawEmail = ctx.form.get('email');
    const email = typeof rawEmail === 'string' ? normaliseEmail(rawEmail) : null;
    const role = ctx.form.get('role');
    if (!email)
      return showOrg(
        c,
        session,
        orgId,
        { error: 'Enter one email address.', email: typeof rawEmail === 'string' ? rawEmail : '' },
        400,
      );
    if (role !== 'member' && role !== 'admin' && role !== 'auditor')
      return showOrg(c, session, orgId, { error: 'Choose a role.', email }, 400);

    // How many invitation emails this account sent in the last day, across organizations.
    const now = deps.now();
    const sent = await c.env.DB.prepare(
      "SELECT COUNT(*) AS n FROM audit_events WHERE event = 'org.invited' AND actor_user_id = ? AND at > ?",
    )
      .bind(session.user.id, now - 24 * 60 * 60)
      .first<{ n: number }>();
    if ((sent?.n ?? 0) >= setting('orgs.max_invitations_per_day')) {
      return showOrg(
        c,
        session,
        orgId,
        {
          error: 'You’ve sent 50 invitations today, the most for one day. Try again tomorrow.',
          email,
        },
        429,
      );
    }

    const result = await createInvitation(c.env, now, {
      orgId,
      email,
      role,
      invitedBy: session.user.id,
    });
    if (!result.ok) {
      const error = {
        member: 'That address already belongs to a member.',
        invited: 'That address already has an open invitation. Withdraw it to send a new one.',
        full: 'This organization has reached its limit: 1,000 members and invitations, or 100 open invitations.',
      }[result.reason];
      return showOrg(c, session, orgId, { error, email }, 409);
    }
    const found = await membership(c.env.DB, orgId, session.user.id);
    const mail = invitationMail({
      org: found?.org.name ?? '',
      inviter: inviterLabel(session.user.displayName, session.user.primaryEmail),
      role,
      link: `${c.env.ISSUER}/invite/${result.token}`,
    });
    workerCtx(c).waitUntil(sendMail(c.env, email, mail));
    await record(c, session, 'org.invited', { org: orgId, invitation: result.id, role });
    return c.redirect(back(orgId, 'invited'), 303);
  });

  // Many at once, from a pasted list or a CSV file (DESIGN §4.53).
  app.post('/orgs/:org/invitations/bulk', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const { session, orgId } = ctx;
    if (!canInvite(ctx.role))
      return showOrg(
        c,
        session,
        orgId,
        { error: 'Only owners and admins can invite people.' },
        403,
      );
    const role = ctx.form.get('role');
    if (role !== 'member' && role !== 'admin' && role !== 'auditor')
      return showOrg(c, session, orgId, { error: 'Choose a role.' }, 400);
    const pasted = ctx.form.get('list');
    const file = ctx.form.get('csv');
    let text = typeof pasted === 'string' ? pasted : '';
    if (file instanceof File && file.size > 0) {
      if (file.size > BULK_MAX_BYTES)
        return showOrg(c, session, orgId, { error: 'The file is too large: 64 KB at most.' }, 400);
      text = `${text}\n${await file.text()}`;
    }
    if (text.length > BULK_MAX_BYTES)
      return showOrg(c, session, orgId, { error: 'The list is too long: 64 KB at most.' }, 400);
    const { lines, skipped } = parseBulk(text, role);
    if (lines.length === 0 && skipped.length === 0)
      return showOrg(c, session, orgId, { error: 'Add at least one email address.' }, 400);

    const now = deps.now();
    const sent = await c.env.DB.prepare(
      "SELECT COUNT(*) AS n FROM audit_events WHERE event = 'org.invited' AND actor_user_id = ? AND at > ?",
    )
      .bind(session.user.id, now - 24 * 60 * 60)
      .first<{ n: number }>();
    let left = setting('orgs.max_invitations_per_day') - (sent?.n ?? 0);
    const found = await membership(c.env.DB, orgId, session.user.id);
    const inviter = inviterLabel(session.user.displayName, session.user.primaryEmail);
    const mails: { to: string; mail: ReturnType<typeof invitationMail> }[] = [];
    let invited = 0;
    for (const line of lines) {
      if (left <= 0) {
        skipped.push({ email: line.email, reason: 'daily_limit' });
        continue;
      }
      const result = await createInvitation(c.env, now, {
        orgId,
        email: line.email,
        role: line.role,
        invitedBy: session.user.id,
      });
      if (!result.ok) {
        skipped.push({ email: line.email, reason: result.reason });
        continue;
      }
      invited += 1;
      left -= 1;
      mails.push({
        to: line.email,
        mail: invitationMail({
          org: found?.org.name ?? '',
          inviter,
          role: line.role,
          link: `${c.env.ISSUER}/invite/${result.token}`,
        }),
      });
      await record(c, session, 'org.invited', {
        org: orgId,
        invitation: result.id,
        role: line.role,
        via: 'bulk',
      });
    }
    // One after another, so a long list doesn't burst the mail provider.
    workerCtx(c).waitUntil(
      (async () => {
        for (const m of mails) await sendMail(c.env, m.to, m.mail);
      })(),
    );
    return showOrg(
      c,
      session,
      orgId,
      {
        ...(invited > 0
          ? { notice: `${String(invited)} ${invited === 1 ? 'invitation' : 'invitations'} sent.` }
          : { error: 'No invitation was sent.' }),
        bulkSkipped: skipped.map((s) => ({ email: s.email, reason: SKIP_LABEL[s.reason] })),
      },
      invited > 0 ? 200 : 400,
    );
  });

  app.post('/orgs/:org/invitations/revoke', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    if (!canInvite(ctx.role))
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'Only owners and admins can withdraw invitations.' },
        403,
      );
    const id = ctx.form.get('invitation');
    if (typeof id === 'string' && (await deleteInvitation(c.env.DB, ctx.orgId, id))) {
      await record(c, ctx.session, 'org.invitation_revoked', { org: ctx.orgId, invitation: id });
    }
    return c.redirect(back(ctx.orgId, 'withdrawn'), 303);
  });

  // ---- Members --------------------------------------------------------------------------------

  /** The other member a change is about, and their role; or the page to show instead. */

  async function target(c: AppContext, ctx: { session: Session; orgId: string; form: FormData }) {
    const userId = ctx.form.get('user');
    if (typeof userId !== 'string' || userId === ctx.session.user.id) {
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'To change your own membership, use Leave below, or ask another owner.' },
        400,
      );
    }
    const found = await membership(c.env.DB, ctx.orgId, userId);
    if (!found)
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'That person is no longer a member.' },
        409,
      );
    return { userId, role: found.role };
  }

  app.post('/orgs/:org/members/role', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const who = await target(c, ctx);
    if (who instanceof Response) return who;
    const next = ctx.form.get('role');
    if (!isOrgRole(next))
      return showOrg(c, ctx.session, ctx.orgId, { error: 'Choose a role.' }, 400);
    // The directory decides admin or member for the people it provisioned (DESIGN §4.21).
    if (
      next !== 'owner' &&
      (await listMembers(c.env.DB, ctx.orgId)).some(
        (m) => m.userId === who.userId && m.roleFromDirectory,
      )
    ) {
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'Your directory decides this person’s role: change their groups there.' },
        409,
      );
    }
    if (!canSetRole(ctx.role, who.role, next)) {
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'Only owners can make or change owners.' },
        403,
      );
    }
    // Making an owner hands over full control: only with a recent proof it's you.
    if (next === 'owner' || who.role === 'owner') {
      const redirect = changeCheck(ctx.session, deps.now(), `/orgs/${ctx.orgId}`);
      if (redirect) return c.redirect(redirect, 303);
    }
    if (!(await setRole(c.env.DB, ctx.orgId, who.userId, next))) {
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'Nothing changed: an organization always keeps at least one owner.' },
        409,
      );
    }
    await record(c, ctx.session, 'org.role_changed', {
      org: ctx.orgId,
      target: who.userId,
      role: next,
      from: who.role,
    });
    return c.redirect(back(ctx.orgId, 'role'), 303);
  });

  app.post('/orgs/:org/members/remove', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const who = await target(c, ctx);
    if (who instanceof Response) return who;
    if (!canRemove(ctx.role, who.role)) {
      return showOrg(c, ctx.session, ctx.orgId, { error: 'Only owners can remove owners.' }, 403);
    }
    if (await isManagedBy(c.env.DB, who.userId, ctx.orgId)) {
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'The organization manages this account: deactivate it instead of removing it.' },
        409,
      );
    }
    if (!(await removeMember(c.env.DB, ctx.orgId, who.userId))) {
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'Nothing changed: an organization always keeps at least one owner.' },
        409,
      );
    }
    await record(c, ctx.session, 'org.member_removed', { org: ctx.orgId, target: who.userId });
    return c.redirect(back(ctx.orgId, 'removed'), 303);
  });

  // Leaving works in a suspended organization too: nobody is kept in one against their will.
  app.post('/orgs/:org/leave', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    const session = c.get('session');
    if (!session) return signIn(c);
    const orgId = c.req.param('org');
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found) return c.html(notFoundPage(), 404);
    const form = await c.req.raw.formData();
    if (form.get('confirm') !== 'on')
      return c.redirect(`/orgs/${encodeURIComponent(orgId)}/settings`, 303);
    if (session.user.managedBy === orgId) {
      return showSettings(
        c,
        session,
        orgId,
        { error: 'This organization manages your account, so you can’t leave it. Ask its admins.' },
        409,
      );
    }
    if (!(await removeMember(c.env.DB, orgId, session.user.id))) {
      return showSettings(
        c,
        session,
        orgId,
        {
          error:
            'You’re the only owner. Make someone else an owner first, or delete the organization.',
        },
        409,
      );
    }
    await record(c, session, 'org.left', { org: orgId });
    return c.redirect('/account/orgs?saved=left', 303);
  });

  // ---- Deleting -------------------------------------------------------------------------------

  app.get('/orgs/:org/delete', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const found = await membership(c.env.DB, c.req.param('org'), session.user.id);
    if (!found || !canManageOrganization(found.role) || found.org.status !== 'active') {
      return c.html(notFoundPage(), 404);
    }
    const members = await listMembers(c.env.DB, found.org.id);
    return c.html(deleteOrgPage({ org: found.org, members: members.length }));
  });

  app.post('/orgs/:org/delete', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    if (!canManageOrganization(ctx.role)) {
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'Only owners can delete the organization.' },
        403,
      );
    }
    const redirect = changeCheck(ctx.session, deps.now(), `/orgs/${ctx.orgId}/delete`);
    if (redirect) return c.redirect(redirect, 303);
    const found = await membership(c.env.DB, ctx.orgId, ctx.session.user.id);
    const typed = orgName(ctx.form.get('name'));
    if (!found || typed !== found.org.name) {
      const members = await listMembers(c.env.DB, ctx.orgId);
      return c.html(
        deleteOrgPage({
          org: found?.org ?? { id: ctx.orgId, name: '', status: 'active', createdAt: 0 },
          members: members.length,
          error: 'The name you typed doesn’t match. Nothing was deleted.',
        }),
        400,
      );
    }
    const now = deps.now();
    // Access ends now; the data goes after the grace period (DESIGN §4.45).
    const scheduled = await scheduleOrganizationDeletion(c.env, now, {
      orgId: ctx.orgId,
      reason: 'owner',
      actor: ctx.session.user.id,
      graceDays: setting('deletion.org_grace_days') / 86_400,
    });
    if (scheduled.ok) {
      await record(c, ctx.session, 'org.deleted', { org: ctx.orgId });
    }
    return c.redirect('/account/orgs?saved=org_deleted', 303);
  });

  // ---- Domains and directory sync (DESIGN §4.16) ---------------------------------------------------

  async function showDirectory(
    c: AppContext,
    orgId: string,
    flash: { notice?: string; error?: string; newToken?: string } = {},
    status: 200 | 400 | 403 | 409 = 200,
  ) {
    const session = c.get('session');
    const found = session ? await membership(c.env.DB, orgId, session.user.id) : null;
    if (!found || !canManageOrganization(found.role)) return c.html(notFoundPage(), 404);
    const counts = await c.env.DB.prepare(
      `SELECT
         SUM(CASE WHEN active = 1 AND user_id IS NOT NULL THEN 1 ELSE 0 END) AS active,
         SUM(CASE WHEN active = 1 AND user_id IS NULL THEN 1 ELSE 0 END) AS waiting,
         SUM(CASE WHEN active = 0 THEN 1 ELSE 0 END) AS inactive
       FROM scim_users WHERE org_id = ?`,
    )
      .bind(orgId)
      .first<{ active: number | null; waiting: number | null; inactive: number | null }>();
    return c.html(
      directoryPage({
        org: found.org,
        issuer: c.env.ISSUER,
        domains: await listDomains(c.env.DB, orgId),
        tokens: await listScimTokens(c.env.DB, orgId),
        oidc: await oidcConfig(c.env.DB, orgId).then((config) =>
          config
            ? {
                issuer: config.issuer,
                clientId: config.clientId,
                secretExpiresAt: config.secretExpiresAt,
                enabled: config.enabled,
              }
            : null,
        ),
        saml: await samlConfig(c.env.DB, orgId).then((config) =>
          config
            ? {
                idpEntityId: config.idpEntityId,
                ssoUrl: config.ssoUrl,
                certificate: config.certificate,
                certificateNext: config.certificateNext,
                certificateExpiresAt: config.certificateExpiresAt,
                certificateNextExpiresAt: config.certificateNextExpiresAt,
                metadataUrl: config.metadataUrl,
                metadataCheckedAt: config.metadataCheckedAt,
                metadataError: config.metadataError,
                enabled: config.enabled,
              }
            : null,
        ),
        now: deps.now(),
        provisioned: {
          active: counts?.active ?? 0,
          waiting: counts?.waiting ?? 0,
          inactive: counts?.inactive ?? 0,
        },
        policy: await readPolicy(c.env.DB, orgId),
        groups: await listGroups(c.env.DB, orgId),
        apps: await appsView(c, orgId),
        managed: {
          ...(await managedCounts(c.env.DB, orgId)),
          requireSso: await c.env.DB.prepare('SELECT require_sso FROM organizations WHERE id = ?')
            .bind(orgId)
            .first<{ require_sso: number }>()
            .then((row) => row?.require_sso === 1),
        },
        ...flash,
      }),
      status,
    );
  }

  /** For directory changes: an owner of an active organization. */
  async function ownerChange(c: AppContext) {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    if (!canManageOrganization(ctx.role)) return c.html(notFoundPage(), 404);
    return ctx;
  }

  const DIRECTORY_DONE: Record<string, string> = {
    added: 'Domain added. Publish the TXT record, then check it.',
    verified: 'Domain verified.',
    removed: 'Domain removed.',
    revoked: 'Token revoked. Your directory can no longer use it.',
    saml: 'Single sign-on saved.',
    managed:
      'Accounts at the domain are managed now. People who already had one choose at their next sign-in.',
    unmanaged:
      'You stopped managing the accounts at the domain. They belong to their people again.',
    sso_required: 'Managed accounts now sign in only with single sign-on.',
    sso_optional: 'Managed accounts can sign in any way again.',
    policy: 'Security rules saved. They apply from each person’s next request.',
    group_role: 'Roles now follow your directory’s groups.',
    apps_restricted: 'Managed accounts may now use only the allowed apps.',
    apps_open: 'Managed accounts may connect any app again.',
    app_allowed: 'App allowed.',
    app_removed: 'App removed. Its access ends within 15 minutes.',
  };

  app.get('/orgs/:org/directory', async (c) => {
    if (!c.get('session')) return signIn(c);
    const done = DIRECTORY_DONE[c.req.query('done') ?? ''];
    return showDirectory(c, c.req.param('org'), done ? { notice: done } : {});
  });

  const directory = (orgId: string, done: string) =>
    `/orgs/${encodeURIComponent(orgId)}/directory?done=${done}`;

  app.post('/orgs/:org/domains', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const domain = normaliseDomain(ctx.form.get('domain'));
    if (!domain)
      return showDirectory(
        c,
        ctx.orgId,
        { error: 'Enter a domain name, such as example.com.' },
        400,
      );
    const result = await addDomain(c.env.DB, deps.now(), ctx.orgId, domain);
    if (result === 'full')
      return showDirectory(
        c,
        ctx.orgId,
        { error: 'An organization can have up to 10 domains.' },
        409,
      );
    if (result === 'added')
      await record(c, ctx.session, 'org.domain_added', { org: ctx.orgId, domain });
    return c.redirect(directory(ctx.orgId, 'added'), 303);
  });

  app.post('/orgs/:org/domains/verify', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const domain = normaliseDomain(ctx.form.get('domain'));
    if (!domain) return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/directory`, 303);
    const result = await verifyDomain(c.env.DB, deps.fetch, deps.now(), ctx.orgId, domain);
    if (result === 'verified') {
      await record(c, ctx.session, 'org.domain_verified', { org: ctx.orgId, domain });
      return c.redirect(directory(ctx.orgId, 'verified'), 303);
    }
    const error = {
      not_found:
        'The TXT record isn’t there yet. DNS changes can take a while to appear; check again later.',
      taken: 'Another organization has already verified this domain.',
      dns_error: 'We couldn’t look the record up just now. Try again in a minute.',
      unknown: 'That domain isn’t on this organization.',
    }[result];
    return showDirectory(c, ctx.orgId, { error }, 409);
  });

  app.post('/orgs/:org/domains/remove', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const domain = normaliseDomain(ctx.form.get('domain'));
    if (domain && (await removeDomain(c.env.DB, ctx.orgId, domain))) {
      await record(c, ctx.session, 'org.domain_removed', { org: ctx.orgId, domain });
      // Accounts managed through it become their people's own again (DESIGN §4.18).
      await releaseAccounts(c.env.DB, deps.now(), ctx.orgId);
    }
    return c.redirect(directory(ctx.orgId, 'removed'), 303);
  });

  app.post('/orgs/:org/scim-tokens', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    // A directory token adds and removes members: only with a recent proof it's you.
    const redirect = changeCheck(ctx.session, deps.now(), `/orgs/${ctx.orgId}/directory`);
    if (redirect) return c.redirect(redirect, 303);
    const verified = (await listDomains(c.env.DB, ctx.orgId)).some((d) => d.verifiedAt !== null);
    if (!verified) return showDirectory(c, ctx.orgId, { error: 'Verify a domain first.' }, 409);
    const created = await createScimToken(c.env.DB, deps.now(), ctx.orgId);
    if (!created) {
      return showDirectory(
        c,
        ctx.orgId,
        { error: 'This organization has two tokens. Revoke one first.' },
        409,
      );
    }
    await record(c, ctx.session, 'org.scim_token_created', { org: ctx.orgId, token: created.id });
    return showDirectory(c, ctx.orgId, { newToken: created.token });
  });

  app.post('/orgs/:org/oidc', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    // Single sign-on decides who signs in at the organization's domains: a recent proof first.
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/directory`);
    if (redirect) return c.redirect(redirect, 303);
    const verified = (await listDomains(c.env.DB, ctx.orgId)).some((d) => d.verifiedAt !== null);
    if (!verified) return showDirectory(c, ctx.orgId, { error: 'Verify a domain first.' }, 409);
    const issuer = issuerUrl(ctx.form.get('issuer'));
    const clientIdRaw = ctx.form.get('client_id');
    const clientId = typeof clientIdRaw === 'string' ? clientIdRaw.trim().slice(0, 300) : '';
    const secretRaw = ctx.form.get('client_secret');
    const clientSecret =
      typeof secretRaw === 'string' && secretRaw.trim() ? secretRaw.trim().slice(0, 500) : null;
    const existing = await oidcConfig(c.env.DB, ctx.orgId);
    if (!issuer || !clientId || (!clientSecret && !existing)) {
      return showDirectory(
        c,
        ctx.orgId,
        { error: 'Enter the provider’s https issuer URL, the client ID and the client secret.' },
        400,
      );
    }
    // Multi-tenant endpoints accept anyone's tenant: only the organization's own will do.
    if (
      /^https:\/\/login\.microsoftonline\.com\/(?:common|organizations|consumers)(?:$|[/?#])/i.test(
        issuer,
      )
    ) {
      return showDirectory(
        c,
        ctx.orgId,
        {
          error:
            'Use your own tenant’s issuer: https://login.microsoftonline.com/<tenant ID>/v2.0.',
        },
        400,
      );
    }
    // Check the provider answers as that issuer before anyone depends on it.
    try {
      await discover(deps.fetch, issuer);
    } catch {
      return showDirectory(
        c,
        ctx.orgId,
        {
          error: `Couldn’t read the provider’s configuration at ${issuer}/.well-known/openid-configuration, or it names another issuer. Check the issuer URL.`,
        },
        400,
      );
    }
    const expiryRaw = ctx.form.get('secret_expires');
    const secretExpiresAt =
      typeof expiryRaw === 'string' && expiryRaw ? dateField(expiryRaw) : null;
    if (typeof expiryRaw === 'string' && expiryRaw && secretExpiresAt === null) {
      return showDirectory(
        c,
        ctx.orgId,
        { error: 'Enter the date the client secret expires, or leave it empty.' },
        400,
      );
    }
    const enabled = ctx.form.get('enabled') === 'on';
    await saveOidc(c.env, now, ctx.orgId, {
      issuer,
      clientId,
      clientSecret,
      secretExpiresAt,
      enabled,
    });
    await record(c, ctx.session, 'org.oidc_saved', { org: ctx.orgId, enabled });
    return c.redirect(directory(ctx.orgId, 'saml'), 303);
  });

  app.post('/orgs/:org/saml', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    // Single sign-on decides who signs in at the organization's domains: a recent proof first.
    const redirect = changeCheck(ctx.session, deps.now(), `/orgs/${ctx.orgId}/directory`);
    if (redirect) return c.redirect(redirect, 303);
    const verified = (await listDomains(c.env.DB, ctx.orgId)).some((d) => d.verifiedAt !== null);
    if (!verified) return showDirectory(c, ctx.orgId, { error: 'Verify a domain first.' }, 409);
    // From the provider's metadata URL, when given: it decides the rest (DESIGN §4.26).
    const rawMetadata = ctx.form.get('metadata_url');
    const wantsMetadata = typeof rawMetadata === 'string' && rawMetadata.trim() !== '';
    const metadataAt = wantsMetadata ? metadataUrl(rawMetadata) : null;
    if (wantsMetadata && !metadataAt) {
      return showDirectory(c, ctx.orgId, { error: 'The metadata URL must be an https URL.' }, 400);
    }
    let idpEntityId: string;
    let url: string | null;
    let certificate: string | null;
    let certificateNext: string | null;
    if (metadataAt) {
      try {
        const metadata = await fetchMetadata(deps.fetch, metadataAt);
        const columns = certificateColumns(metadata);
        idpEntityId = metadata.entityId;
        url = metadata.ssoUrl;
        certificate = columns.certificate;
        certificateNext = columns.certificateNext;
      } catch (cause) {
        const reason =
          cause instanceof MetadataError ? cause.message : 'The metadata couldn’t be read.';
        return showDirectory(c, ctx.orgId, { error: reason }, 400);
      }
    } else {
      const idp = ctx.form.get('idp_entity_id');
      idpEntityId = typeof idp === 'string' ? idp.trim().slice(0, 500) : '';
      url = ssoUrl(ctx.form.get('sso_url'));
      certificate = signingKeyPem(ctx.form.get('certificate'));
      const nextRaw = ctx.form.get('certificate_next');
      const hasNext = typeof nextRaw === 'string' && nextRaw.trim() !== '';
      certificateNext = hasNext ? signingKeyPem(nextRaw) : null;
      if (hasNext && !certificateNext) {
        return showDirectory(
          c,
          ctx.orgId,
          {
            error:
              'The next signing certificate isn’t one: paste it as PEM or base64, or leave it empty.',
          },
          400,
        );
      }
    }
    if (!idpEntityId || !url || !certificate) {
      return showDirectory(
        c,
        ctx.orgId,
        {
          error:
            'Enter the identity provider’s metadata URL, or its entity ID, an https sign-in URL and its signing certificate.',
        },
        400,
      );
    }
    const now = deps.now();
    await c.env.DB.prepare(
      `INSERT INTO org_saml (org_id, idp_entity_id, sso_url, certificate, enabled, created_at, updated_at,
                             certificate_next, certificate_expires_at, certificate_next_expires_at,
                             metadata_url, metadata_checked_at, metadata_error)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, ?8, ?9, ?10, ?11, NULL)
       ON CONFLICT (org_id) DO UPDATE SET idp_entity_id = ?2, sso_url = ?3, certificate = ?4,
         enabled = ?5, updated_at = ?6, certificate_next = ?7, certificate_expires_at = ?8,
         certificate_next_expires_at = ?9, expiry_notice = NULL, metadata_url = ?10,
         metadata_checked_at = ?11, metadata_error = NULL`,
    )
      .bind(
        ctx.orgId,
        idpEntityId,
        url,
        certificate,
        ctx.form.get('enabled') === 'on' ? 1 : 0,
        now,
        certificateNext,
        certificateExpiry(certificate),
        certificateNext ? certificateExpiry(certificateNext) : null,
        metadataAt,
        metadataAt ? now : null,
      )
      .run();
    // One way of single sign-on at a time (DESIGN §4.20).
    if (ctx.form.get('enabled') === 'on') {
      await c.env.DB.prepare('UPDATE org_oidc SET enabled = 0, updated_at = ? WHERE org_id = ?')
        .bind(now, ctx.orgId)
        .run();
    }
    await record(c, ctx.session, 'org.saml_saved', {
      org: ctx.orgId,
      enabled: ctx.form.get('enabled') === 'on',
    });
    return c.redirect(directory(ctx.orgId, 'saml'), 303);
  });

  // ---- Managed accounts (DESIGN §4.18) ----------------------------------------------------------

  app.post('/orgs/:org/domains/manage', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    // Managing decides over other people's accounts: a recent proof it's you.
    const redirect = changeCheck(ctx.session, deps.now(), `/orgs/${ctx.orgId}/directory`);
    if (redirect) return c.redirect(redirect, 303);
    const domain = normaliseDomain(ctx.form.get('domain'));
    if (!domain) return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/directory`, 303);
    const on = ctx.form.get('on') === '1';
    if (on && ctx.form.get('accept') !== 'on') {
      return showDirectory(
        c,
        ctx.orgId,
        { error: 'To manage accounts, accept the data processing terms: you decide over them.' },
        400,
      );
    }
    const now = deps.now();
    const result = await setDomainManaged(c.env.DB, now, ctx.orgId, domain, on);
    if (!result.changed) return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/directory`, 303);
    await record(c, ctx.session, on ? 'org.domain_managed' : 'org.domain_unmanaged', {
      org: ctx.orgId,
      domain,
    });
    if (on && result.notify.length > 0) {
      const found = await membership(c.env.DB, ctx.orgId, ctx.session.user.id);
      const org = found?.org.name ?? 'Your organization';
      const context = noticeContext(c, now);
      workerCtx(c).waitUntil(
        Promise.all(
          result.notify.map((userId) =>
            notify(c.env, userId, { kind: 'domain_managed', org, domain }, context),
          ),
        ).then(() => undefined),
      );
    }
    return c.redirect(directory(ctx.orgId, on ? 'managed' : 'unmanaged'), 303);
  });

  /** The organization's app access, with names (DESIGN §4.22). */
  async function appsView(c: AppContext, orgId: string): Promise<AppsView> {
    const oauth = authorizationServer(c.env).getOAuthApi(c.env);
    const names = new Map<string, string>();
    const nameOf = async (clientId: string) => {
      if (!names.has(clientId)) {
        const client = await oauth.lookupClient(clientId).catch(() => null);
        names.set(clientId, client?.clientName ?? clientId);
      }
      return names.get(clientId) ?? clientId;
    };
    const allowed = await listAllowedApps(c.env.DB, orgId);
    const forEveryone = new Set(allowed.filter((a) => a.groupId === '').map((a) => a.clientId));
    const inUse = (await appsInUse(c.env.DB, orgId)).filter((id) => !forEveryone.has(id));
    return {
      restrict: await restrictsApps(c.env.DB, orgId),
      allowed: await Promise.all(
        allowed.map(async (a) => ({ ...a, name: await nameOf(a.clientId) })),
      ),
      inUse: await Promise.all(
        inUse.map(async (clientId) => ({ clientId, name: await nameOf(clientId) })),
      ),
    };
  }

  app.post('/orgs/:org/apps', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/directory`);
    if (redirect) return c.redirect(redirect, 303);
    const action = ctx.form.get('action');
    const clientRaw = ctx.form.get('client_id');
    const clientId = typeof clientRaw === 'string' ? clientRaw.trim().slice(0, 500) : '';
    const groupRaw = ctx.form.get('group');
    const groupId = typeof groupRaw === 'string' ? groupRaw : '';
    if (action === 'restrict') {
      const on = ctx.form.get('on') === '1';
      await setRestrictApps(c.env.DB, now, ctx.orgId, on);
      await record(c, ctx.session, 'org.apps_restricted', { org: ctx.orgId, on });
      return c.redirect(directory(ctx.orgId, on ? 'apps_restricted' : 'apps_open'), 303);
    }
    if (!clientId) return showDirectory(c, ctx.orgId, { error: 'Enter the app’s client ID.' }, 400);
    if (action === 'allow') {
      // Only apps login knows: a typo would otherwise allow nothing and look like it worked.
      const known = await authorizationServer(c.env)
        .getOAuthApi(c.env)
        .lookupClient(clientId)
        .catch(() => null);
      if (!known) {
        return showDirectory(
          c,
          ctx.orgId,
          { error: 'No app with that client ID has registered with 2earl.' },
          400,
        );
      }
      const result = await allowApp(c.env.DB, now, ctx.orgId, clientId, groupId);
      if (result !== 'added') {
        return showDirectory(
          c,
          ctx.orgId,
          {
            error:
              result === 'unknown_group'
                ? 'That group no longer exists.'
                : 'An organization can allow up to 200 apps.',
          },
          400,
        );
      }
      await record(c, ctx.session, 'org.app_allowed', {
        org: ctx.orgId,
        client: clientId,
        group: groupId || null,
      });
      return c.redirect(directory(ctx.orgId, 'app_allowed'), 303);
    }
    if (action === 'remove' && (await disallowApp(c.env.DB, ctx.orgId, clientId, groupId))) {
      await record(c, ctx.session, 'org.app_disallowed', {
        org: ctx.orgId,
        client: clientId,
        group: groupId || null,
      });
    }
    return c.redirect(directory(ctx.orgId, 'app_removed'), 303);
  });

  app.post('/orgs/:org/groups/role', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    // Making people admins through the directory: a recent proof first.
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/directory`);
    if (redirect) return c.redirect(redirect, 303);
    const groupId = ctx.form.get('group');
    const raw = ctx.form.get('role');
    const role = raw === 'admin' || raw === 'auditor' ? raw : null;
    if (typeof groupId !== 'string')
      return c.redirect(`/orgs/${encodeURIComponent(ctx.orgId)}/directory`, 303);
    const group = await findGroup(c.env.DB, ctx.orgId, groupId);
    if (group && (await setGroupRole(c.env.DB, now, ctx.orgId, groupId, role))) {
      await record(c, ctx.session, 'org.group_role_changed', {
        org: ctx.orgId,
        group: groupId,
        name: group.display_name,
        role,
      });
    }
    return c.redirect(directory(ctx.orgId, 'group_role'), 303);
  });

  app.post('/orgs/:org/policy', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const now = deps.now();
    const redirect = changeCheck(ctx.session, now, `/orgs/${ctx.orgId}/directory`);
    if (redirect) return c.redirect(redirect, 303);
    const methods = ctx.form
      .getAll('methods')
      .filter((m): m is PolicyMethod => (POLICY_METHODS as readonly unknown[]).includes(m));
    const hoursText = ctx.form.get('session_hours');
    const hours = typeof hoursText === 'string' && hoursText ? Number(hoursText) : null;
    const rangesText = ctx.form.get('ip_ranges');
    const { ranges, invalid } = parseRanges(typeof rangesText === 'string' ? rangesText : '');
    const refuse = (error: string) => showDirectory(c, ctx.orgId, { error }, 400);
    if (hours !== null && !(SESSION_HOURS as readonly number[]).includes(hours)) {
      return refuse('Choose a session length from the list.');
    }
    if (invalid.length > 0) {
      return refuse(
        `These aren’t network ranges (or are wider than /8 or /16): ${invalid.slice(0, 5).join(', ')}.`,
      );
    }
    if (ranges.length > MAX_RANGES) return refuse(`Up to ${String(MAX_RANGES)} ranges.`);
    if (methods.length === 0 && !(await ssoOn(c.env.DB, ctx.orgId))) {
      return refuse('Allow at least one way to sign in, or turn on single sign-on first.');
    }
    const policy = {
      requireFactor: ctx.form.get('require_factor') === '1',
      passkeysOnly: ctx.form.get('passkeys_only') === '1',
      sessionHours: hours,
      methods,
      ipRanges: ranges,
    };
    await savePolicy(c.env.DB, now, ctx.orgId, policy);
    await record(c, ctx.session, 'org.policy_changed', {
      org: ctx.orgId,
      requireFactor: policy.requireFactor || policy.passkeysOnly,
      passkeysOnly: policy.passkeysOnly,
      sessionHours: hours,
      methods: methods.join(','),
      ranges: ranges.length,
    });
    return c.redirect(directory(ctx.orgId, 'policy'), 303);
  });

  app.post('/orgs/:org/require-sso', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const redirect = changeCheck(ctx.session, deps.now(), `/orgs/${ctx.orgId}/directory`);
    if (redirect) return c.redirect(redirect, 303);
    const on = ctx.form.get('on') === '1';
    if (on) {
      if (!(await ssoOn(c.env.DB, ctx.orgId))) {
        return showDirectory(c, ctx.orgId, { error: 'Turn on single sign-on first.' }, 409);
      }
      // Owners stay able to sign in other ways; the one turning it on must protect that way.
      if (!ctx.session.hasFactor) {
        return showDirectory(
          c,
          ctx.orgId,
          {
            error:
              'Add a second factor to your own account first. Owners can still sign in without single sign-on, so their accounts need one.',
          },
          409,
        );
      }
    }
    const ended = await setRequireSso(c.env.DB, deps.now(), ctx.orgId, on);
    await record(c, ctx.session, 'org.require_sso_changed', { org: ctx.orgId, on, ended });
    return c.redirect(directory(ctx.orgId, on ? 'sso_required' : 'sso_optional'), 303);
  });

  /** A managed member a change is about: the actor's role must allow acting on theirs. */
  async function managedTarget(
    c: AppContext,
    ctx: { session: Session; orgId: string; role: OrgRole; form: FormData },
  ) {
    const who = await target(c, ctx);
    if (who instanceof Response) return who;
    if (!canRemove(ctx.role, who.role)) {
      return showOrg(c, ctx.session, ctx.orgId, { error: 'Only owners can act on owners.' }, 403);
    }
    if (!(await isManagedBy(c.env.DB, who.userId, ctx.orgId))) {
      return showOrg(
        c,
        ctx.session,
        ctx.orgId,
        { error: 'This organization doesn’t manage that account.' },
        409,
      );
    }
    return who;
  }

  app.post('/orgs/:org/members/deactivate', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const who = await managedTarget(c, ctx);
    if (who instanceof Response) return who;
    const now = deps.now();
    const oauth = authorizationServer(c.env).getOAuthApi(c.env);
    if (
      await deactivate(c.env.DB, oauth, now, who.userId, ctx.orgId, null, () =>
        logoutEverywhere(c.env, deps.fetch, now, who.userId),
      )
    ) {
      await record(c, ctx.session, 'org.account_deactivated', {
        org: ctx.orgId,
        target: who.userId,
      });
      const found = await membership(c.env.DB, ctx.orgId, ctx.session.user.id);
      workerCtx(c).waitUntil(
        notify(
          c.env,
          who.userId,
          { kind: 'account_deactivated', org: found?.org.name ?? 'Your organization' },
          noticeContext(c, now),
        ),
      );
    }
    return c.redirect(back(ctx.orgId, 'deactivated'), 303);
  });

  app.post('/orgs/:org/members/sign-out', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const who = await managedTarget(c, ctx);
    if (who instanceof Response) return who;
    const now = deps.now();
    const oauth = authorizationServer(c.env).getOAuthApi(c.env);
    if (
      await signOutEverywhere(c.env.DB, oauth, who.userId, ctx.orgId, () =>
        logoutEverywhere(c.env, deps.fetch, now, who.userId),
      )
    ) {
      await record(c, ctx.session, 'org.account_signed_out', {
        org: ctx.orgId,
        target: who.userId,
      });
      const found = await membership(c.env.DB, ctx.orgId, ctx.session.user.id);
      workerCtx(c).waitUntil(
        notify(
          c.env,
          who.userId,
          { kind: 'account_signed_out', org: found?.org.name ?? 'Your organization' },
          noticeContext(c, now),
        ),
      );
    }
    return c.redirect(back(ctx.orgId, 'signed_out'), 303);
  });

  app.post('/orgs/:org/members/reactivate', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const who = await managedTarget(c, ctx);
    if (who instanceof Response) return who;
    const now = deps.now();
    if (await reactivate(c.env.DB, now, who.userId, ctx.orgId)) {
      await record(c, ctx.session, 'org.account_reactivated', {
        org: ctx.orgId,
        target: who.userId,
      });
      const found = await membership(c.env.DB, ctx.orgId, ctx.session.user.id);
      workerCtx(c).waitUntil(
        notify(
          c.env,
          who.userId,
          { kind: 'account_reactivated', org: found?.org.name ?? 'Your organization' },
          noticeContext(c, now),
        ),
      );
    }
    return c.redirect(back(ctx.orgId, 'reactivated'), 303);
  });

  /** Deleting a managed account: owners only, with a recent proof and a confirmation. */
  async function deletable(c: AppContext, orgId: string, userId: unknown) {
    const session = c.get('session');
    if (!session) return signIn(c);
    const found = await membership(c.env.DB, orgId, session.user.id);
    if (!found || !canManageOrganization(found.role)) return c.html(notFoundPage(), 404);
    if (typeof userId !== 'string' || userId === session.user.id)
      return c.html(notFoundPage(), 404);
    const member = (await listMembers(c.env.DB, orgId)).find((m) => m.userId === userId);
    if (!member?.managed) return c.html(notFoundPage(), 404);
    return { session, org: found.org, member };
  }

  app.get('/orgs/:org/accounts/delete', async (c) => {
    const orgId = c.req.param('org');
    const userId = c.req.query('user');
    const ctx = await deletable(c, orgId, userId);
    if (ctx instanceof Response) return ctx;
    const redirect = changeCheck(
      ctx.session,
      deps.now(),
      `/orgs/${orgId}/accounts/delete?user=${encodeURIComponent(ctx.member.userId)}`,
    );
    if (redirect) return c.redirect(redirect, 303);
    return c.html(deleteManagedAccountPage({ org: ctx.org, member: ctx.member }));
  });

  app.post('/orgs/:org/accounts/delete', async (c) => {
    const ctx = await forChange(c);
    if (ctx instanceof Response) return ctx;
    const found = await deletable(c, ctx.orgId, ctx.form.get('user'));
    if (found instanceof Response) return found;
    const now = deps.now();
    const redirect = changeCheck(
      ctx.session,
      now,
      `/orgs/${ctx.orgId}/accounts/delete?user=${encodeURIComponent(found.member.userId)}`,
    );
    if (redirect) return c.redirect(redirect, 303);
    if (ctx.form.get('confirm') !== 'on') {
      return c.html(
        deleteManagedAccountPage({
          org: found.org,
          member: found.member,
          error: 'Tick the box to confirm.',
        }),
        400,
      );
    }
    if (
      !(await removeAccount(c, now, found.member.userId, {
        reason: 'organization',
        actor: ctx.session.user.id,
      }))
    ) {
      return c.html(
        deleteManagedAccountPage({
          org: found.org,
          member: found.member,
          error: 'The account couldn’t be deleted. Nothing changed; try again.',
        }),
        500,
      );
    }
    await record(c, ctx.session, 'org.account_deleted', { org: ctx.orgId });
    return c.redirect(back(ctx.orgId, 'account_deleted'), 303);
  });

  app.post('/orgs/:org/scim-tokens/revoke', async (c) => {
    const ctx = await ownerChange(c);
    if (ctx instanceof Response) return ctx;
    const id = ctx.form.get('token');
    if (typeof id === 'string' && (await revokeScimToken(c.env.DB, ctx.orgId, id))) {
      await record(c, ctx.session, 'org.scim_token_revoked', { org: ctx.orgId, token: id });
    }
    return c.redirect(directory(ctx.orgId, 'revoked'), 303);
  });

  // ---- Answering an invitation ------------------------------------------------------------------

  const invitationGone = () =>
    messagePage(
      {
        title: 'This invitation no longer works',
        body: 'It was already used, withdrawn or declined, or it expired after 7 days. Ask the person who invited you to send a new one.',
        action: { href: '/account', label: 'Go to your account' },
      },
      'Invitation',
    );

  app.get('/invite/:token', async (c) => {
    const session = c.get('session');
    if (!session) return signIn(c);
    const token = c.req.param('token');
    const invitation = await invitationByToken(c.env, deps.now(), token);
    if (!invitation) return c.html(invitationGone(), 404);
    return c.html(invitationPage({ token, invitation, signedInAs: session.user.primaryEmail }));
  });

  app.post('/invite/:token', async (c) => {
    if (!isSameOrigin(c)) return c.json({ error: 'forbidden' }, 403);
    if (!(await underRateLimit(c, 'orgs')))
      return c.html(messagePage(MESSAGES.tooManyAttempts, 'Nothing changed'), 429);
    const session = c.get('session');
    if (!session) return signIn(c);
    const now = deps.now();
    const token = c.req.param('token');
    const invitation = await invitationByToken(c.env, now, token);
    if (!invitation) return c.html(invitationGone(), 404);
    const form = await c.req.raw.formData();

    if (form.get('decision') === 'decline') {
      // Only the invited person can decline, like accepting.
      const mine = await accountHasAddress(c.env.DB, session.user.id, invitation.email);
      if (!mine) {
        return c.html(
          invitationPage({
            token,
            invitation,
            signedInAs: session.user.primaryEmail,
            wrongAddress: true,
          }),
          403,
        );
      }
      await deleteInvitation(c.env.DB, invitation.orgId, invitation.id);
      await record(c, session, 'org.invitation_declined', {
        org: invitation.orgId,
        invitation: invitation.id,
      });
      return c.redirect('/account/orgs?saved=declined', 303);
    }

    const result = await acceptInvitation(c.env.DB, now, invitation, session.user.id);
    if (!result.ok) {
      if (result.reason === 'wrong_address') {
        return c.html(
          invitationPage({
            token,
            invitation,
            signedInAs: session.user.primaryEmail,
            wrongAddress: true,
          }),
          403,
        );
      }
      return c.html(
        messagePage(
          result.reason === 'suspended'
            ? {
                title: 'This organization is suspended',
                body: 'You can’t join it right now. The invitation still works until it expires.',
              }
            : {
                title: 'You’re in too many organizations',
                body: 'An account can be in 50 organizations. Leave one, then open the invitation again.',
                action: { href: '/account', label: 'Go to your account' },
              },
          'Invitation',
        ),
        409,
      );
    }
    await record(c, session, 'org.joined', { org: result.orgId, role: result.role });
    return c.redirect(back(result.orgId, 'joined'), 303);
  });
}

const SA_ERRORS: Record<string, string> = {
  invalid_name: 'Give the service account a name.',
  invalid_resource: 'Choose a service.',
  resource_not_granted: 'This organization is not enabled for that app.',
  invalid_scopes: 'Tick at least one permission, all for one service.',
  invalid_networks: 'Networks must be CIDR ranges (203.0.113.0/24) or addresses, at most 20.',
  invalid_keys:
    'The key must be a public signing key (ES256, EdDSA or RS256) as PEM, a certificate, a JWK or a JWK set of up to 5 keys. Never paste a private key.',
  invalid_uri: 'The JWK set URL must be https.',
  invalid_issuer: 'The issuer must be an https URL, as it appears in its tokens.',
  invalid_subject: 'Give the subject exactly as the token has it, without spaces or wildcards.',
  invalid_audience: 'The audience can’t contain spaces.',
  invalid_expiry: 'The expiry must be in the future and within two years.',
  invalid_kind: 'Choose how the server proves who it is.',
  too_many: 'That is the most there can be. Remove one first.',
  too_many_secrets: 'An account has at most two secrets. Remove the old one first.',
  last_credential:
    'This is the account’s last credential. Add another first, or disable the account.',
  not_found: 'No such service account.',
};

/** The credential the form describes (`credentialFields`). */
function credentialFromForm(form: FormData): CredentialInput {
  const get = (k: string) => {
    const v = form.get(k);
    return typeof v === 'string' ? v.trim() : '';
  };
  const expires = get('expires');
  const expiresAt = /^\d{4}-\d{2}-\d{2}$/.test(expires)
    ? Math.floor(Date.parse(`${expires}T23:59:59Z`) / 1000)
    : null;
  const common = { label: get('label'), expiresAt };
  switch (get('credential_kind')) {
    case 'secret':
      return { ...common, kind: 'secret' };
    case 'jwks_uri':
      return { ...common, kind: 'jwks_uri', uri: get('jwks_uri') };
    case 'federated':
      return {
        ...common,
        kind: 'federated',
        issuer: get('issuer'),
        subject: get('subject'),
        audience: get('audience'),
      };
    default:
      // Older forms sent a JWK set as `jwks`; without any key, a secret.
      if (get('public_key') || get('jwks'))
        return { ...common, kind: 'public_key', key: get('public_key') || get('jwks') };
      return { ...common, kind: 'secret' };
  }
}
