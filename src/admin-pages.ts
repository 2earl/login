import { clientIconPath, serviceIconPath } from './app-icons';
import type { AppGroup } from './app-groups';
import type { MailHealth } from './mail-health';
import type { AuditEvent } from './audit';
import type { PendingNotices } from './deletion-notices';
import type { ResourceServer } from './introspection';
import type { SetupInvitation } from './org-setup';
import { appIcon, escapeHtml, formatDate, page } from './pages';
import { authzOf, type Service } from './services';
import type { RegisteredServiceRecord } from './service-registry';
import { icon, type IconName } from './icons';
import { serviceName, type Team } from './customers';
import type { DeletionRow } from './deletion';
import type { TemporaryPurpose, TemporaryUser } from './temporary-users';
import type { PlatformKey } from './platform-api';
import {
  GROUPS,
  ITEMS,
  TEXT_ITEMS,
  type GroupId,
  type SettingKey,
  type TextKey,
  type Unit,
} from './config';
import { STAFF_LABEL, staffCan, type StaffMember, type StaffRole } from './staff';

/**
 * Server-rendered pages for /admin (DESIGN §4.6, §4.29). For 2earl staff; each page and action
 * shows only what the viewer's role may do (`staffCan`). Every value is escaped.
 */

export type AdminTab =
  | 'overview'
  | 'users'
  | 'invitations'
  | 'signin'
  | 'orgs'
  | 'apps'
  | 'services'
  | 'settings'
  | 'deletions'
  | 'temporary'
  | 'apikeys'
  | 'log'
  | 'team';

/** Who is looking, and the flash message. */
export interface AdminView {
  role: StaffRole;
  notice?: string | undefined;
  error?: string | undefined;
}

/** What sits in an admin page's head besides its title. */
interface Head {
  /** One sentence under the title: what the page is for. */
  lead?: string;
  /** Where the page sits, for pages one level down. */
  crumb?: { href: string; label: string };
  /** Small facts beside the title (status chips), already escaped. */
  chips?: string;
}

/**
 * An admin page: the admin navigation is in the side rail (pages.ts), so the page has one head
 * (crumb, title, lead) and its flash message where the reader looks first.
 */
function adminPage(
  _tab: AdminTab,
  title: string,
  body: string,
  flash: AdminView,
  head: Head = {},
): string {
  return page(
    `${title} · Admin`,
    '<header class="page-head">' +
      (head.crumb
        ? `<p class="crumb"><a href="${escapeHtml(head.crumb.href)}">${escapeHtml(head.crumb.label)}</a></p>`
        : '') +
      `<div class="page-title"><h1>${escapeHtml(title)}</h1>${head.chips ?? ''}</div>` +
      (head.lead ? `<p class="lead">${escapeHtml(head.lead)}</p>` : '') +
      '</header>' +
      (flash.notice
        ? `<p class="message message-good" role="status">${escapeHtml(flash.notice)}</p>`
        : '') +
      (flash.error
        ? `<p class="message message-alert" role="alert">${escapeHtml(flash.error)}</p>`
        : '') +
      body,
    { wide: true, section: 'Admin' },
  );
}

function dateTime(unixSeconds: number): string {
  return new Intl.DateTimeFormat('en-GB', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'UTC',
  }).format(new Date(unixSeconds * 1000));
}

/** A small POST form with one button. `fields` become hidden inputs. */
function actionForm(
  action: string,
  fields: Record<string, string>,
  label: string,
  style: 'secondary' | 'danger' = 'secondary',
): string {
  return (
    `<form method="post" action="${action}">` +
    Object.entries(fields)
      .map(([k, v]) => `<input type="hidden" name="${k}" value="${escapeHtml(v)}">`)
      .join('') +
    `<button class="button ${style} small" type="submit">${escapeHtml(label)}</button></form>`
  );
}

// ---- Overview -------------------------------------------------------------------------------

export interface AdminOverview {
  users: number;
  suspendedUsers: number;
  customers: number;
  suspendedOrgs: number;
  unusedOrgs: number;
  staff: number;
  apps: { service: string; name: string; active: number; suspended: number; team: string | null }[];
  waitingSetups: number;
  pendingNotices: number;
  signup: 'open' | 'invite';
  scopePolicy: 'report' | 'enforce';
  scopeReports: number;
  recent: AdminLogEvent[];
  /** Mail delivery over the last week (DESIGN §4.55). */
  mail?: MailHealth;
  /** Account events given up, across services (DESIGN §4.51). */
  deadEvents?: number;
  /** Active temporary users. */
  tempUsers?: number;
  /** Open support help requests across active organizations. */
  openSupport?: number;
}

function tile(label: string, value: number, href: string, note?: string): string {
  return (
    `<a class="stat" href="${escapeHtml(href)}">` +
    `<span class="stat-label">${escapeHtml(label)}</span>` +
    `<span class="stat-value">${String(value)}</span>` +
    (note ? `<span class="stat-note">${escapeHtml(note)}</span>` : '') +
    '</a>'
  );
}

/** Mail delivery over the last week (DESIGN §4.55). */
function mailRow(mail: MailHealth): string {
  const state =
    mail.recentFailures > 0
      ? chip('Failing', 'alert')
      : mail.failed > 0
        ? chip('Some failed', 'wait')
        : chip('Working', 'good');
  return (
    '<li class="admin-row"><div class="app-main">' +
    `<p class="app-name">Mail delivery${state}</p>` +
    facts([
      `${String(mail.sent)} sent this week`,
      mail.failed > 0 ? `<span class="warn">${String(mail.failed)} failed</span>` : null,
      mail.lastError && mail.lastFailedAt !== null
        ? `Last error ${dateTime(mail.lastFailedAt)}: <code>${escapeHtml(mail.lastError)}</code>`
        : null,
    ]) +
    '</div><div class="row-actions"><a class="button secondary small" href="/admin/settings#set-mail">Mail settings</a></div></li>'
  );
}

/** The admin home: what needs someone now, then 2earl at a glance. */
export function adminOverviewPage(params: AdminView & AdminOverview): string {
  const role = params.role;
  const todo: string[] = [];
  if (params.pendingNotices > 0) {
    todo.push(
      `<li><a href="/admin/users">${String(params.pendingNotices)} account deletions not yet confirmed by an app</a></li>`,
    );
  }
  if (params.unusedOrgs > 0 && staffCan.manageOrgs(role)) {
    todo.push(
      `<li><a href="/admin/orgs">${String(params.unusedOrgs)} ${params.unusedOrgs === 1 ? 'organization uses' : 'organizations use'} no app yet</a></li>`,
    );
  }
  if (params.waitingSetups > 0) {
    todo.push(
      `<li><a href="/admin/orgs">${String(params.waitingSetups)} setup ${params.waitingSetups === 1 ? 'invitation is' : 'invitations are'} waiting</a></li>`,
    );
  }
  if (params.mail && params.mail.recentFailures > 0) {
    todo.push(
      `<li><a href="/admin/settings#set-mail">${String(params.mail.recentFailures)} ${params.mail.recentFailures === 1 ? 'email' : 'emails'} could not be sent since yesterday</a></li>`,
    );
  }
  if ((params.deadEvents ?? 0) > 0) {
    todo.push(
      `<li><a href="/admin/services">${String(params.deadEvents)} account events given up: a service didn’t take them for two weeks</a></li>`,
    );
  }
  if ((params.openSupport ?? 0) > 0) {
    const n = params.openSupport ?? 0;
    todo.push(
      `<li><a href="/admin/temporary#temp-support-heading">${String(n)} open support ${n === 1 ? 'help request' : 'help requests'}</a></li>`,
    );
  }
  if (params.scopePolicy === 'report' && staffCan.manageApps(role)) {
    todo.push(
      `<li><a href="/admin/apps">First-party permissions are only reported${params.scopeReports > 0 ? ` (${String(params.scopeReports)} reports this week)` : ''}: enforce them when only strangers are listed</a></li>`,
    );
  }
  const apps = params.apps
    .map(
      (a) =>
        '<li class="admin-app-card">' +
        '<div class="admin-app-head">' +
        appIcon(serviceIconPath(a.service)) +
        '<div class="admin-app-title">' +
        `<p class="app-name">${escapeHtml(a.name)}</p>` +
        `<p class="app-meta"><code translate="no">${escapeHtml(a.service)}</code></p>` +
        '</div>' +
        '</div>' +
        '<div class="admin-app-metrics">' +
        `<span class="admin-app-metric"><strong>${String(a.active)}</strong> ${a.active === 1 ? 'customer' : 'customers'}</span>` +
        (a.suspended > 0
          ? `<span class="admin-app-metric warn"><strong>${String(a.suspended)}</strong> suspended</span>`
          : '') +
        '</div>' +
        '<div class="admin-app-links">' +
        (a.team
          ? `<a class="button secondary small" href="/admin/orgs/${escapeHtml(a.team)}">Its team</a>`
          : '<span class="note">No team yet</span>') +
        (staffCan.manageStaff(role)
          ? `<a class="button secondary small" href="/admin/services/${escapeHtml(a.service)}/people">People</a>`
          : '') +
        '</div></li>',
    )
    .join('');
  const recent = params.recent
    .map(
      (e) =>
        '<li class="activity-line">' +
        `<span class="activity-when">${dateTime(e.at)}</span>` +
        `<span>${eventCell(e.event)}</span>` +
        `<span class="activity-who">${escapeHtml(e.account ?? '–')}</span>` +
        '</li>',
    )
    .join('');
  const quickActions: string[] = [
    '<a class="button secondary small" href="/admin/users">Find user</a>',
  ];
  if (staffCan.createOrgs(role)) {
    quickActions.push(
      '<a class="button secondary small" href="/admin/orgs">Invite organization</a>',
    );
  }
  quickActions.push(
    '<a class="button secondary small" href="/admin/temporary">Temporary users</a>',
  );
  if (staffCan.manageStaff(role)) {
    quickActions.push(
      '<a class="button secondary small" href="/admin/services">Manage services</a>',
    );
  }
  if (staffCan.manageApps(role)) {
    quickActions.push('<a class="button secondary small" href="/admin/apps">Clients &amp; IdP</a>');
  }
  quickActions.push('<a class="button secondary small" href="/admin/log">Security log</a>');

  return adminPage(
    'overview',
    'Overview',
    (todo.length
      ? `<section class="callout" aria-labelledby="todo-heading"><h2 id="todo-heading">Needs attention</h2><ul>${todo.join('')}</ul></section>`
      : '<p class="message message-good" role="status">Nothing needs attention.</p>') +
      `<div class="quick-actions" aria-label="Quick actions">${quickActions.join('')}</div>` +
      '<div class="stats stats-4">' +
      tile(
        'Accounts',
        params.users,
        '/admin/users',
        params.suspendedUsers > 0 ? `${String(params.suspendedUsers)} suspended` : undefined,
      ) +
      tile(
        'Customer organizations',
        params.customers,
        '/admin/orgs',
        params.suspendedOrgs > 0 ? `${String(params.suspendedOrgs)} suspended` : undefined,
      ) +
      (staffCan.manageStaff(role) ? tile('Staff', params.staff, '/admin/team') : '') +
      tile(
        'Temporary users',
        params.tempUsers ?? 0,
        '/admin/temporary',
        (params.openSupport ?? 0) > 0 ? `${String(params.openSupport)} open help` : undefined,
      ) +
      '</div>' +
      '<section class="section" aria-labelledby="apps-heading">' +
      '<div class="section-head">' +
      `<h2 id="apps-heading">2earl’s apps <span class="count">${String(params.apps.length)}</span></h2>` +
      (staffCan.manageStaff(role)
        ? '<a class="button secondary small" href="/admin/services">Register or configure services</a>'
        : '') +
      '</div>' +
      `<ul class="admin-app-grid">${apps}</ul>` +
      '</section>' +
      '<div class="overview-split">' +
      '<section class="section" aria-labelledby="settings-heading">' +
      '<h2 id="settings-heading">Settings</h2>' +
      '<ul class="admin-list">' +
      `<li class="admin-row"><div class="app-main"><p class="app-name">Sign-up${params.signup === 'open' ? chip('Anyone', 'good') : chip('By invitation', 'wait')}</p></div>${staffCan.manageSignUp(role) ? '<div class="row-actions"><a class="button secondary small" href="/admin/invitations">Change</a></div>' : ''}</li>` +
      `<li class="admin-row"><div class="app-main"><p class="app-name">First-party permissions${params.scopePolicy === 'enforce' ? chip('Enforced', 'good') : chip('Reporting', 'wait')}</p></div>${staffCan.manageApps(role) ? '<div class="row-actions"><a class="button secondary small" href="/admin/apps#first-party-heading">Change</a></div>' : ''}</li>` +
      (params.mail ? mailRow(params.mail) : '') +
      '</ul></section>' +
      '<section class="section" aria-labelledby="recent-heading">' +
      '<div class="section-head"><h2 id="recent-heading">Latest in the security log</h2><a class="button secondary small" href="/admin/log">The whole log</a></div>' +
      (recent ? `<ul class="activity-lines">${recent}</ul>` : '<p class="empty">No events.</p>') +
      '</section></div>',
    params,
    { lead: 'What needs you now, and 2earl at a glance.' },
  );
}

// ---- Users ----------------------------------------------------------------------------------

export interface AdminUser {
  id: string;
  email: string | null;
  name: string | null;
  status: string;
  createdAt: number;
  lastSignInAt: number | null;
  factors: number;
  /** 'email', 'google': how the account signs in. */
  methods: string[];
  /** 2earl staff: 'owner', 'admin', 'support', or null (§4.29). */
  staff: StaffRole | null;
  /** The organization that manages the account (DESIGN §4.18), and whether it deactivated it. */
  managedBy: string | null;
  deactivatedByOrg: boolean;
}

/** A short status word for a list row; the colour only repeats what the word says. */
function chip(text: string, tone: 'good' | 'wait' | 'alert' | 'muted' | 'brand' = 'muted'): string {
  return `<span class="chip chip-${tone}">${escapeHtml(text)}</span>`;
}

/** Links to the next page and back to the first (DESIGN §4.52); nothing when all fits on one. */
function pager(
  path: string,
  keep: Record<string, string>,
  next: string | null,
  paged: boolean,
): string {
  if (!next && !paged) return '';
  const href = (after: string | null) => {
    const qs = new URLSearchParams();
    for (const [key, value] of Object.entries(keep)) if (value) qs.set(key, value);
    if (after) qs.set('after', after);
    const query = qs.toString();
    return escapeHtml(query ? `${path}?${query}` : path);
  };
  return (
    '<nav class="pager" aria-label="Pages">' +
    (paged ? `<a class="button secondary" href="${href(null)}">First page</a>` : '') +
    (next ? `<a class="button secondary" href="${href(next)}">Next page</a>` : '') +
    '</nav>'
  );
}

/** Facts about a row, as a quiet list. Values are escaped by the caller. */
function facts(items: (string | null | false)[]): string {
  const shown = items.filter((x): x is string => typeof x === 'string' && x !== '');
  return shown.length ? `<ul class="facts">${shown.map((x) => `<li>${x}</li>`).join('')}</ul>` : '';
}

/** Less frequent or destructive actions, behind one "More" button so the row stays readable. */
function moreMenu(inner: string): string {
  return inner
    ? `<details class="row-more"><summary class="button secondary small">More</summary><div class="row-more-panel">${inner}</div></details>`
    : '';
}

function userRow(user: AdminUser, viewer: StaffRole, link = true): string {
  const who = escapeHtml(user.email ?? user.id);
  const name = user.name ? escapeHtml(user.name) : who;
  const title = link ? `<a href="/admin/users/${escapeHtml(user.id)}">${name}</a>` : name;
  const methods = user.methods.map((m) => (m === 'google' ? 'Google' : 'email code')).join(' and ');
  const badges =
    (user.staff ? chip(STAFF_LABEL[user.staff], 'brand') : '') +
    (user.status === 'suspended'
      ? chip(user.deactivatedByOrg ? 'Deactivated by its organization' : 'Suspended', 'alert')
      : '') +
    (user.managedBy ? chip('Managed') : '');
  const meta = facts([
    methods ? `Signs in with ${escapeHtml(methods)}` : null,
    user.factors > 0
      ? `<span class="ok">Second factor on</span>`
      : `<span class="warn">No second factor</span>`,
    user.lastSignInAt ? `Last sign-in ${dateTime(user.lastSignInAt)} UTC` : 'Never signed in',
    `Joined ${formatDate(user.createdAt)}`,
    user.managedBy ? `Managed by <code>${escapeHtml(user.managedBy)}</code>` : null,
  ]);

  let actions: string;
  if (user.staff === 'owner') {
    actions =
      viewer === 'owner'
        ? '<p class="row-note">You: change your account on <a href="/account">its own pages</a>.</p>'
        : '<p class="row-note">Only the owner changes the owner’s account.</p>';
  } else if (!staffCan.actOn(viewer, user.staff)) {
    actions = '<p class="row-note">Staff accounts are managed by the owner.</p>';
  } else {
    const manage = staffCan.manageUsers(viewer);
    const more = manage
      ? (user.status === 'suspended'
          ? actionForm('/admin/users', { action: 'reactivate', user: user.id }, 'Reactivate')
          : actionForm('/admin/users', { action: 'suspend', user: user.id }, 'Suspend')) +
        (user.factors > 0
          ? actionForm(
              '/admin/users',
              { action: 'reset_mfa', user: user.id },
              'Reset second factor',
            )
          : '') +
        '<details class="confirm-delete"><summary>Delete…</summary>' +
        '<form method="post" action="/admin/users">' +
        '<input type="hidden" name="action" value="delete">' +
        `<input type="hidden" name="user" value="${escapeHtml(user.id)}">` +
        `<label class="confirm"><input type="checkbox" name="confirm" value="on" required><span>Delete ${who} and disconnect their apps. This can’t be undone.</span></label>` +
        '<button class="button danger small" type="submit">Delete account</button></form></details>'
      : '';
    actions =
      '<div class="row-actions">' +
      (user.status === 'active'
        ? actionForm('/admin/users', { action: 'sign_out', user: user.id }, 'Sign out everywhere')
        : '') +
      moreMenu(more) +
      '</div>';
  }

  return (
    '<li class="admin-row">' +
    `<div class="app-main"><p class="app-name">${title}${badges}</p>` +
    (user.name ? `<p class="app-sub">${who}</p>` : '') +
    meta +
    '</div>' +
    actions +
    '</li>'
  );
}

/** Everything about one account that staff need to help its person (DESIGN §4.29). */
export interface AdminUserDetail {
  user: AdminUser;
  orgs: { orgId: string; name: string; role: string; team: string | null }[];
  identities: { provider: string; email: string | null; lastLoginAt: number }[];
  /** Email and password (DESIGN §4.46). */
  password?: {
    set: boolean;
    lockedUntil: number | null;
    mustChange: boolean;
    lastUsedAt: number | null;
  };
  factors: { kind: string; label: string; createdAt: number; lastUsedAt: number | null }[];
  recoveryLeft: number;
  devices: {
    device: string | null;
    lastSeenAt: number;
    createdAt: number;
    method: string | null;
  }[];
  /** Apps the account allowed to act for it, one entry per app however often it was allowed. */
  apps: AppGroup[];
  /** 2earl services the account signed in to or connected an app to (DESIGN §4.58). */
  services: { id: string; name: string; firstAt: number; lastAt: number }[];
  events: AdminLogEvent[];
}

const ORG_ROLE_NAME: Record<string, string> = {
  owner: 'Owner',
  admin: 'Admin',
  member: 'Member',
  auditor: 'Auditor',
};

/** When an app was allowed: once, or first and last. */
function allowedWhen(a: AppGroup): string {
  return a.grantIds.length > 1 && formatDate(a.firstAllowedAt) !== formatDate(a.lastAllowedAt)
    ? `First allowed ${formatDate(a.firstAllowedAt)} · Last allowed ${formatDate(a.lastAllowedAt)}`
    : `Allowed on ${formatDate(a.lastAllowedAt)}`;
}

export function adminUserPage(params: AdminView & AdminUserDetail): string {
  const { user } = params;
  const list = (items: string[], empty: string) =>
    items.length
      ? `<ul class="admin-list">${items.join('')}</ul>`
      : `<p class="empty">${escapeHtml(empty)}</p>`;
  const row = (main: string, sub: string | string[], aside = '') =>
    `<li class="admin-row"><div class="app-main"><p class="app-name">${main}</p>${(Array.isArray(
      sub,
    )
      ? sub
      : [sub]
    )
      .filter(Boolean)
      .map((line) => `<p class="app-sub">${line}</p>`)
      .join('')}</div>${aside}</li>`;
  const section = (id: string, title: string, count: number | null, body: string) =>
    `<section class="section" aria-labelledby="${id}-heading"><h2 id="${id}-heading">${escapeHtml(title)}${count === null ? '' : ` <span class="count">${String(count)}</span>`}</h2>${body}</section>`;

  const orgs = params.orgs.map((o) =>
    row(
      `<a href="/admin/orgs/${escapeHtml(o.orgId)}">${escapeHtml(o.name)}</a>${o.team ? chip(`${serviceName(o.team)} team`, 'brand') : ''}`,
      '',
      `<span class="role-badge role-${escapeHtml(o.role)}">${escapeHtml(ORG_ROLE_NAME[o.role] ?? o.role)}</span>`,
    ),
  );
  const ways = params.identities.map((i) =>
    row(
      escapeHtml(i.provider === 'google' ? 'Google' : 'Email code'),
      `${escapeHtml(i.email ?? '')} · Last used ${dateTime(i.lastLoginAt)} UTC`,
    ),
  );
  const pw = params.password;
  const manageUser = staffCan.manageUsers(params.role) && params.user.staff !== 'owner';
  if (pw?.set) {
    ways.push(
      row(
        'Password' +
          (pw.lockedUntil ? chip('Locked', 'alert') : '') +
          (pw.mustChange ? chip('Must change', 'wait') : ''),
        pw.lastUsedAt ? `Last used ${dateTime(pw.lastUsedAt)} UTC` : 'Never used',
        manageUser
          ? '<div class="row-actions">' +
              (pw.lockedUntil
                ? actionForm(
                    '/admin/users',
                    { action: 'unlock_password', user: params.user.id },
                    'Unlock',
                  )
                : '') +
              (pw.mustChange
                ? ''
                : actionForm(
                    '/admin/users',
                    { action: 'require_password_change', user: params.user.id },
                    'Require a new password',
                  )) +
              '</div>'
          : '',
      ),
    );
  }
  const factors = params.factors.map((f) =>
    row(
      escapeHtml(f.kind === 'totp' ? 'Authenticator app' : f.label || 'Passkey'),
      `Added ${formatDate(f.createdAt)}${f.lastUsedAt ? ` · Last used ${formatDate(f.lastUsedAt)}` : ''}`,
    ),
  );
  const devices = params.devices.map((d) =>
    row(
      escapeHtml(d.device ?? 'Unknown device'),
      `Last seen ${dateTime(d.lastSeenAt)} UTC · Signed in ${formatDate(d.createdAt)}`,
    ),
  );
  const apps = params.apps.map(
    (a) =>
      '<li class="admin-row"><div class="app-main">' +
      `<p class="app-name"><span class="app-title">${appIcon(clientIconPath(a.clientId), 'sm', 'app-icon-xs')}<span>${escapeHtml(a.name)}</span></span>` +
      (a.grantIds.length > 1 ? chip(`Allowed ${String(a.grantIds.length)} times`) : '') +
      '</p>' +
      `<p class="app-sub">${a.domain ? `${escapeHtml(a.domain)} · ` : ''}${allowedWhen(a)}</p>` +
      (a.scopes.length
        ? `<ul class="app-scopes">${a.scopes.map((x) => `<li>${escapeHtml(x)}</li>`).join('')}</ul>`
        : '') +
      '</div></li>',
  );
  const grantCount = params.apps.reduce((n, a) => n + a.grantIds.length, 0);
  const seePeople = staffCan.manageStaff(params.role);
  const services = params.services.map((sv) =>
    row(
      seePeople
        ? `<a href="/admin/services/${escapeHtml(encodeURIComponent(sv.id))}/people">${escapeHtml(sv.name)}</a>`
        : escapeHtml(sv.name),
      sv.firstAt === sv.lastAt
        ? `First signed in ${dateTime(sv.firstAt)} UTC`
        : `First signed in ${dateTime(sv.firstAt)} UTC · Last signed in ${dateTime(sv.lastAt)} UTC`,
    ),
  );
  const events = params.events
    .map(
      (e) =>
        '<li class="activity-line">' +
        `<span class="activity-when">${dateTime(e.at)}</span>` +
        `<span>${eventCell(e.event)}</span>` +
        `<span class="activity-who">${escapeHtml(e.ipPrefix ?? '')}</span>` +
        '</li>',
    )
    .join('');

  return adminPage(
    'users',
    user.name ?? user.email ?? 'Account',
    '<section class="summary-card">' +
      `<ul class="admin-list">${userRow(user, params.role, false)}</ul>` +
      '</section>' +
      '<p class="hint">Opening this page is in the security log, with your name.</p>' +
      section('orgs', 'Organizations', params.orgs.length, list(orgs, 'Not in an organization.')) +
      section(
        'ways',
        'Ways to sign in',
        ways.length,
        list(ways, 'No way to sign in: only single sign-on or a passkey.'),
      ) +
      section(
        'factors',
        'Second factor',
        params.factors.length,
        list(factors, 'No second factor.') +
          (params.factors.length
            ? `<p class="hint">${String(params.recoveryLeft)} of 10 recovery codes left.</p>`
            : ''),
      ) +
      section(
        'devices',
        'Signed-in devices',
        params.devices.length,
        list(devices, 'Signed in nowhere.'),
      ) +
      section(
        'services',
        '2earl services',
        params.services.length,
        list(services, 'Hasn’t signed in to a 2earl service yet.') +
          (params.services.length
            ? '<p class="hint">Last sign-in is updated at most once a day, when the service gets a new token.</p>'
            : ''),
      ) +
      section(
        'apps',
        'Connected apps',
        params.apps.length,
        list(apps, 'No connected apps.') +
          (grantCount > params.apps.length
            ? `<p class="hint">Every sign-in to an app records a new approval, so one app can have many: ${String(grantCount)} in all.</p>`
            : ''),
      ) +
      section(
        'events',
        'Recent security events',
        null,
        events
          ? `<ol class="activity-lines">${events}</ol>`
          : '<p class="empty">Nothing in the last 90 days.</p>',
      ),
    params,
    user.name && user.email
      ? { crumb: { href: '/admin/users', label: 'Users' }, lead: user.email }
      : { crumb: { href: '/admin/users', label: 'Users' } },
  );
}

export function adminUsersPage(
  params: AdminView & {
    users: AdminUser[];
    pending: PendingNotices[];
    query?: string;
    filter?: 'all' | 'active' | 'suspended' | 'staff' | 'managed' | 'no_mfa';
    sort?: 'newest' | 'oldest';
    limit?: number;
    /** Every account that matches, on all pages (DESIGN §4.52). */
    total?: number;
    /** The cursor of the next page. */
    next?: string | null;
    /** This is not the first page. */
    paged?: boolean;
  },
): string {
  const query = params.query ?? '';
  const filter = params.filter ?? 'all';
  const sort = params.sort ?? 'newest';
  const limit = params.limit ?? 100;
  const total = params.total ?? params.users.length;
  const keep: Record<string, string> = {
    ...(query ? { q: query } : {}),
    ...(filter !== 'all' ? { filter } : {}),
    ...(sort !== 'newest' ? { sort } : {}),
    ...(limit !== 100 ? { limit: String(limit) } : {}),
  };
  const filterHref = (f: string) => {
    const qs = new URLSearchParams();
    if (query) qs.set('q', query);
    if (f !== 'all') qs.set('filter', f);
    if (sort !== 'newest') qs.set('sort', sort);
    if (limit !== 100) qs.set('limit', String(limit));
    const s = qs.toString();
    return escapeHtml(s ? `/admin/users?${s}` : '/admin/users');
  };
  const filterPills = (
    [
      ['all', 'All'],
      ['active', 'Active'],
      ['suspended', 'Suspended'],
      ['staff', 'Staff'],
      ['managed', 'Managed'],
      ['no_mfa', 'No second factor'],
    ] as const
  )
    .map(
      ([key, label]) =>
        `<a class="filter" href="${filterHref(key)}"${filter === key ? ' aria-current="true"' : ''}>${escapeHtml(label)}</a>`,
    )
    .join('');
  return adminPage(
    'users',
    'Users',
    '<form method="get" action="/admin/users" class="search-bar search-bar-wrap" role="search">' +
      (filter !== 'all'
        ? `<input type="hidden" name="filter" value="${escapeHtml(filter)}">`
        : '') +
      '<label class="field search-grow"><span class="visually-hidden">Find by email address, name or user ID</span>' +
      `<input name="q" type="search" maxlength="254" autocomplete="off" spellcheck="false" placeholder="Find by email, name or user ID" value="${escapeHtml(query)}"></label>` +
      '<label class="field field-compact"><span class="visually-hidden">Sort order</span>' +
      '<select name="sort">' +
      `<option value="newest"${sort === 'newest' ? ' selected' : ''}>Newest first</option>` +
      `<option value="oldest"${sort === 'oldest' ? ' selected' : ''}>Oldest first</option>` +
      '</select></label>' +
      '<label class="field field-compact"><span class="visually-hidden">Per page</span>' +
      '<select name="limit">' +
      `<option value="25"${limit === 25 ? ' selected' : ''}>25 / page</option>` +
      `<option value="50"${limit === 50 ? ' selected' : ''}>50 / page</option>` +
      `<option value="100"${limit === 100 ? ' selected' : ''}>100 / page</option>` +
      '</select></label>' +
      '<button class="button primary" type="submit">Find</button>' +
      (query || filter !== 'all' || sort !== 'newest' || limit !== 100
        ? '<a class="button secondary" href="/admin/users">Reset</a>'
        : '') +
      '</form>' +
      `<nav class="filters" aria-label="Filter accounts">${filterPills}</nav>` +
      `<p class="list-count">${String(total)} ${total === 1 ? 'account' : 'accounts'}${query ? ` matching “${escapeHtml(query)}”` : ''}</p>` +
      (params.users.length > 0
        ? `<ul class="admin-list">${params.users.map((u) => userRow(u, params.role)).join('')}</ul>`
        : '<p class="empty">No account matches.</p>') +
      pager('/admin/users', keep, params.next ?? null, params.paged ?? false) +
      pendingSection(params.pending),
    params,
    {
      lead: staffCan.manageUsers(params.role)
        ? 'Everyone with a 2earl account. Signing someone out ends their sessions and disconnects their apps; suspending also stops them signing in again.'
        : 'Everyone with a 2earl account. Signing someone out ends their sessions and disconnects their apps; they can sign in again at once. Admins suspend and delete accounts.',
    },
  );
}

/** Deletion notices not yet confirmed by a service (DESIGN §4.8). Shown only when there are any. */
function pendingSection(pending: PendingNotices[]): string {
  if (pending.length === 0) return '';
  const rows = pending
    .map((p) => {
      const state =
        p.attempts === 0
          ? 'not delivered yet: the service has no binding in login, or delivery is about to run'
          : `${String(p.attempts)} failed ${p.attempts === 1 ? 'attempt' : 'attempts'}${p.lastError ? `, last error ${escapeHtml(p.lastError)}` : ''}`;
      return (
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(p.name)}: ${String(p.count)} waiting</p>` +
        `<p class="app-meta">Oldest from ${formatDate(p.oldest)} · ${state}</p>` +
        '</div></li>'
      );
    })
    .join('');
  return (
    '<section class="section" aria-labelledby="notices-heading">' +
    '<h2 id="notices-heading">Deletion notices waiting</h2>' +
    '<p class="section-text">Deleted accounts whose data a service hasn’t confirmed deleting yet. Delivery retries every 15 minutes.</p>' +
    `<ul class="admin-list">${rows}</ul></section>`
  );
}

// ---- Sign-in methods ---------------------------------------------------------------------------

/** One sign-in method as the admin page shows it (DESIGN §4.36). */
export interface AdminSignInMethod {
  id: string;
  name: string;
  what: string;
  state: 'on' | 'off' | 'not_set_up' | 'planned';
  /** Accounts with no other way in. */
  onlyWay: number;
  /** Why it can't be turned off now, if it can't. */
  locked: string | null;
  planned?: string;
  facts: { label: string; value: string; code?: boolean }[];
}

const METHOD_ICON: Record<string, IconName> = {
  google: 'globe',
  email: 'mail',
  passkey: 'passkey',
  microsoft: 'apps',
  apple: 'user',
};

const LOCK_REASON: Record<string, string> = {
  last_method: 'It’s the last way to sign in that is on.',
  owner_locked_out:
    'You, the owner, would have no way left to sign in. Add another way to your account first.',
};

/** The ways people sign in (DESIGN §4.36): on, off, and what the next ones need. */
export function adminSignInPage(
  params: AdminView & { methods: AdminSignInMethod[]; sso: number },
): string {
  const canChange = staffCan.manageSignUp(params.role);
  const row = (m: AdminSignInMethod) => {
    const state =
      m.state === 'on'
        ? chip('On', 'good')
        : m.state === 'off'
          ? chip('Off', 'alert')
          : m.state === 'not_set_up'
            ? chip('Not set up', 'wait')
            : chip('Coming', 'muted');
    const action =
      !canChange || m.state === 'planned' || m.state === 'not_set_up'
        ? ''
        : m.state === 'off'
          ? actionForm('/admin/sign-in', { action: 'on', method: m.id }, 'Turn on')
          : m.locked
            ? `<p class="hint">${escapeHtml(LOCK_REASON[m.locked] ?? '')}</p>`
            : '<details class="confirm-delete"><summary>Turn off…</summary>' +
              ('<form method="post" action="/admin/sign-in" class="stack-form">' +
                `<input type="hidden" name="action" value="off"><input type="hidden" name="method" value="${escapeHtml(m.id)}">` +
                '<p class="section-text">Its button disappears from the sign-in page and new sign-ins this way stop at once. People already signed in stay signed in.' +
                (m.onlyWay > 0
                  ? ` <strong>${String(m.onlyWay)} ${m.onlyWay === 1 ? 'account signs' : 'accounts sign'} in only this way</strong> and can’t sign in until it’s back on.`
                  : '') +
                '</p>' +
                '<button class="button danger small" type="submit">Turn off</button></form>') +
              '</details>';
    return (
      '<li class="admin-row method-row">' +
      `<span class="row-icon">${icon(METHOD_ICON[m.id] ?? 'key')}</span>` +
      '<div class="app-main">' +
      `<p class="app-name">${escapeHtml(m.name)}${state}</p>` +
      `<p class="app-sub">${escapeHtml(m.what)}</p>` +
      (m.facts.length
        ? `<dl class="method-facts">${m.facts
            .map(
              (f) =>
                `<div><dt>${escapeHtml(f.label)}</dt><dd>${f.code ? `<code>${escapeHtml(f.value)}</code>` : escapeHtml(f.value)}</dd></div>`,
            )
            .join('')}</dl>`
        : '') +
      (m.planned ? `<p class="hint">${escapeHtml(m.planned)}</p>` : '') +
      '</div>' +
      (action ? `<div class="row-actions">${action}</div>` : '') +
      '</li>'
    );
  };
  const live = params.methods.filter((m) => m.state !== 'planned');
  const planned = params.methods.filter((m) => m.state === 'planned');
  return adminPage(
    'signin',
    'Sign-in methods',
    '<section class="section" aria-labelledby="methods-heading">' +
      '<h2 id="methods-heading">Ways to sign in</h2>' +
      '<p class="section-text">What the sign-in page offers everyone. A provider’s client ID is set in wrangler.jsonc and its secret as a Worker secret; this page shows whether they’re there and never holds them.</p>' +
      `<ul class="admin-list">${live.map(row).join('')}</ul>` +
      '</section>' +
      '<section class="section" aria-labelledby="sso-heading">' +
      '<h2 id="sso-heading">Organizations’ own sign-in</h2>' +
      '<p class="section-text">Okta, Microsoft Entra ID and other company sign-ins are connected by each organization on its Domains &amp; SSO page, not here. Whoever types an address at one of its verified domains on the sign-in page is sent straight to it; everyone else gets a code by email.</p>' +
      facts([
        params.sso === 1
          ? '1 organization signs in with its own provider'
          : `${String(params.sso)} organizations sign in with their own provider`,
      ]) +
      '</section>' +
      (planned.length
        ? '<section class="section" aria-labelledby="planned-heading">' +
          '<h2 id="planned-heading">Coming next</h2>' +
          `<ul class="admin-list">${planned.map(row).join('')}</ul>` +
          '</section>'
        : ''),
    params,
    {
      lead: 'The ways people can sign in to 2earl. Turning one off takes effect at once, without a deploy.',
    },
  );
}

// ---- Invitations --------------------------------------------------------------------------------

export interface AdminInvitation {
  id: string;
  kind: 'email' | 'google_sub';
  value: string;
  /** For a pinned invitation: the email of the account that used it. */
  accountEmail: string | null;
  /** Someone signed in with it. */
  used: boolean;
  createdAt: number;
  isOwner: boolean;
}

export function adminInvitationsPage(
  params: AdminView & {
    invitations: AdminInvitation[];
    locked: boolean;
  },
): string {
  const rows = params.invitations
    .map((inv) => {
      const label =
        inv.kind === 'email'
          ? `${escapeHtml(inv.value)}${inv.used ? chip('Signed in', 'good') : chip('Not signed in yet', 'wait')}`
          : `${escapeHtml(inv.accountEmail ?? `Google account ${inv.value}`)}${chip('Signed in', 'good')}`;
      return (
        '<li class="admin-row">' +
        `<div class="app-main"><p class="app-name">${label}</p>` +
        facts([`Invited ${formatDate(inv.createdAt)}`]) +
        '</div>' +
        (inv.isOwner
          ? '<p class="row-note">Your own invitation</p>'
          : `<div class="row-actions">${actionForm('/admin/invitations', { action: 'remove', id: inv.id }, 'Withdraw')}</div>`) +
        '</li>'
      );
    })
    .join('');
  return adminPage(
    'invitations',
    'Sign-up',
    '<div class="summary-card summary-split">' +
      `<div><p class="summary-label">Who can create an account</p><p class="summary-value">${
        params.locked ? chip('By invitation', 'wait') : chip('Anyone', 'good')
      }</p><p class="app-sub">${
        params.locked
          ? 'New accounts need an invitation below. Accounts that already exist keep working.'
          : 'Anyone can create an account with Google or an email code. Invitations below aren’t checked.'
      }</p></div>` +
      actionForm(
        '/admin/invitations',
        { action: 'signup', mode: params.locked ? 'open' : 'invite' },
        params.locked ? 'Open sign-up to everyone' : 'Close sign-up (invitation only)',
      ) +
      '</div>' +
      '<section class="section" aria-labelledby="invite-heading">' +
      `<h2 id="invite-heading">Invitations <span class="count">${String(params.invitations.length)}</span></h2>` +
      '<form method="post" action="/admin/invitations" class="search-bar">' +
      '<input type="hidden" name="action" value="add">' +
      '<label class="field"><span class="visually-hidden">Email address to invite</span>' +
      '<input name="email" type="email" required maxlength="254" autocomplete="off" spellcheck="false" placeholder="Email address to invite"></label>' +
      '<button class="button primary" type="submit">Invite</button></form>' +
      '<p class="hint">A Google address is pinned to that Google account at its first sign-in. Withdrawing an invitation doesn’t sign anyone out; suspend the user for that.</p>' +
      (rows ? `<ul class="admin-list">${rows}</ul>` : '<p class="empty">No invitations.</p>') +
      '</section>' +
      '<p class="hint">Accounts for an app directory’s reviewers, a demo or a pilot are on <a href="/admin/temporary">Temporary users</a>.</p>',
    params,
    { lead: 'Whether anyone can make a 2earl account, or only the people you invite.' },
  );
}

// ---- Organizations (DESIGN §4.14) -----------------------------------------------------------

export interface AdminOrg {
  id: string;
  name: string;
  status: 'active' | 'suspended';
  members: number;
  invitations: number;
  owners: string[];
  createdAt: number;
  /** The company setup (DESIGN §4.16–§4.19). */
  domains: number;
  verifiedDomains: number;
  managedDomains: number;
  managedAccounts: number;
  sso: 'off' | 'on' | 'required';
  directoryTokens: number;
  rules: boolean;
  /** The app whose team this is (DESIGN §4.35), or null for a customer. */
  team: string | null;
  /** The apps a customer is enrolled in. */
  apps: { service: string; status: 'active' | 'suspended' }[];
  /** Scheduled for deletion (DESIGN §4.45): when its data goes. Null otherwise. */
  purgeAfter: number | null;
}

/** The organization's chips: suspended, its team, the apps it uses. */
function orgChips(org: AdminOrg): string {
  return (
    (org.purgeAfter !== null
      ? chip(`Deleted on ${formatDate(org.purgeAfter)}`, 'alert')
      : org.status === 'suspended'
        ? chip('Suspended', 'alert')
        : '') +
    (org.team ? chip(`${serviceName(org.team)} team`, 'brand') : '') +
    org.apps
      .map((a) =>
        chip(
          `${serviceName(a.service)}${a.status === 'suspended' ? ' (suspended)' : ''}`,
          a.status === 'active' ? 'good' : 'wait',
        ),
      )
      .join('')
  );
}

/** Suspend, reactivate and delete an organization; behind "More" on lists. */
function orgManageForms(org: AdminOrg): string {
  // Scheduled for deletion: only restoring it is left (DESIGN §4.45).
  if (org.purgeAfter !== null) {
    return actionForm('/admin/orgs', { action: 'restore', org: org.id }, 'Restore organization');
  }
  return (
    (org.status === 'suspended'
      ? actionForm('/admin/orgs', { action: 'reactivate', org: org.id }, 'Reactivate')
      : actionForm('/admin/orgs', { action: 'suspend', org: org.id }, 'Suspend')) +
    '<details class="confirm-delete"><summary>Delete…</summary>' +
    '<form method="post" action="/admin/orgs">' +
    '<input type="hidden" name="action" value="delete">' +
    `<input type="hidden" name="org" value="${escapeHtml(org.id)}">` +
    '<label class="field"><span>Type the organization’s name to confirm</span>' +
    '<input name="confirm_name" type="text" required autocomplete="off" spellcheck="false"></label>' +
    '<p class="hint">Access ends at once; its data is deleted after the grace period set on Settings, and it can be restored until then. Members keep their accounts.</p>' +
    '<button class="button danger small" type="submit">Delete organization</button></form></details>'
  );
}

function orgFacts(org: AdminOrg): string {
  return facts([
    `${String(org.members)} ${org.members === 1 ? 'member' : 'members'}`,
    org.invitations > 0
      ? `${String(org.invitations)} open ${org.invitations === 1 ? 'invitation' : 'invitations'}`
      : null,
    org.owners.length > 0 ? `Owners: ${org.owners.map(escapeHtml).join(', ')}` : 'No owner',
    org.domains > 0
      ? `${String(org.verifiedDomains)} of ${String(org.domains)} domains verified`
      : 'No domains',
    org.managedAccounts > 0 ? `${String(org.managedAccounts)} managed accounts` : null,
    org.sso === 'off' ? null : org.sso === 'required' ? 'SSO required' : 'SSO on',
    org.directoryTokens > 0 ? 'Directory sync' : null,
    org.rules ? 'Security rules set' : null,
    `Created ${formatDate(org.createdAt)}`,
  ]);
}

function orgRow(org: AdminOrg, viewer: StaffRole): string {
  return (
    '<li class="admin-row">' +
    `<div class="app-main"><p class="app-name"><a href="/admin/orgs/${escapeHtml(org.id)}">${escapeHtml(org.name)}</a>${orgChips(org)}</p>` +
    (org.team === null && org.apps.length === 0 ? '<p class="app-sub">Uses no app yet</p>' : '') +
    orgFacts(org) +
    '</div>' +
    '<div class="row-actions">' +
    `<a class="button secondary small" href="/admin/orgs/${escapeHtml(org.id)}">Open</a>` +
    (staffCan.manageOrgs(viewer) ? moreMenu(orgManageForms(org)) : '') +
    '</div>' +
    '</li>'
  );
}

function setupRow(inv: SetupInvitation, viewer: StaffRole, now: number): string {
  const open = inv.usedAt === null && inv.expiresAt > now;
  const state = inv.usedAt
    ? inv.orgId
      ? `<span class="tag">Set up</span> as <a href="/admin/orgs/${escapeHtml(inv.orgId)}">${escapeHtml(inv.orgNow ?? 'an organization')}</a> on ${formatDate(inv.usedAt)}`
      : `<span class="tag tag-muted">Set up</span> on ${formatDate(inv.usedAt)} (organization since deleted)`
    : open
      ? `<span class="tag tag-muted">Waiting</span> until ${formatDate(inv.expiresAt)}`
      : `<span class="tag tag-alert">Expired</span> ${formatDate(inv.expiresAt)}`;
  const meta = [
    inv.orgName ? `suggested name “${escapeHtml(inv.orgName)}”` : null,
    `invited ${formatDate(inv.createdAt)}${inv.invitedBy ? ` by ${escapeHtml(inv.invitedBy)}` : ''}`,
    inv.sentAt > inv.createdAt ? `sent again ${dateTime(inv.sentAt)} UTC` : null,
  ]
    .filter(Boolean)
    .join(' · ');
  return (
    '<li class="admin-row">' +
    `<div class="app-main"><p class="app-name">${escapeHtml(inv.email)}</p>` +
    `<p class="app-meta">${state}</p><p class="app-meta">${meta}</p></div>` +
    (open
      ? '<div class="row-actions">' +
        (staffCan.resendOrgInvitations(viewer)
          ? actionForm('/admin/orgs', { action: 'setup_resend', invitation: inv.id }, 'Send again')
          : '') +
        (staffCan.createOrgs(viewer)
          ? actionForm(
              '/admin/orgs',
              { action: 'setup_withdraw', invitation: inv.id },
              'Withdraw',
              'danger',
            )
          : '') +
        '</div>'
      : '') +
    '</li>'
  );
}

/** Each app's own team (DESIGN §4.35). Only the 2earl owner makes one. */
function teamsSection(
  list: Team[],
  viewer: StaffRole,
  teamServices: readonly Pick<Service, 'id' | 'name'>[] = [],
): string {
  const rows = teamServices
    .map((service) => {
      const team = list.find((t) => t.service === service.id);
      return (
        '<li class="admin-row"><div class="app-main">' +
        (team
          ? `<p class="app-name"><a href="/admin/orgs/${escapeHtml(team.orgId)}">${escapeHtml(team.name)}</a></p>` +
            facts([`${String(team.members)} ${team.members === 1 ? 'member' : 'members'}`])
          : `<p class="app-name">${escapeHtml(service.name)}${chip('No team')}</p>` +
            '<p class="app-sub">Its staff are 2earl staff with roles given on Staff.</p>') +
        '</div>' +
        (!team && staffCan.manageStaff(viewer)
          ? `<div class="row-actions">${actionForm('/admin/orgs', { action: 'team_create', service: service.id }, 'Make the team')}</div>`
          : '') +
        '</li>'
      );
    })
    .join('');
  return (
    '<section class="section" aria-labelledby="teams-heading"><h2 id="teams-heading">App teams</h2>' +
    '<p class="section-text">Each app can have one team: an organization whose members are the app’s staff. Its owners invite people and give them the app’s roles there, without making them 2earl staff.</p>' +
    `<ul class="admin-list">${rows}</ul></section>`
  );
}

export function adminOrgsPage(
  params: AdminView & {
    orgs: AdminOrg[];
    counts?: { all: number; active: number; suspended: number; unused: number };
    /** Customers that match the search and filter, on all pages (DESIGN §4.52). */
    matched?: number;
    /** The cursor of the next page. */
    next?: string | null;
    /** This is not the first page. */
    paged?: boolean;
    query?: string;
    filter?: 'all' | 'active' | 'suspended' | 'unused';
    teams?: Team[];
    teamServices?: readonly Pick<Service, 'id' | 'name'>[];
    setup: SetupInvitation[];
    now: number;
    form?: { email: string; name: string };
  },
): string {
  const canCreate = staffCan.createOrgs(params.role);
  const query = params.query ?? '';
  const filter = params.filter ?? 'all';
  const counts = params.counts ?? {
    all: params.orgs.length,
    active: params.orgs.filter((o) => o.status === 'active').length,
    suspended: params.orgs.filter((o) => o.status === 'suspended').length,
    unused: params.orgs.filter((o) => o.apps.length === 0).length,
  };
  const filterHref = (nextFilter: string) => {
    const qs = new URLSearchParams();
    if (nextFilter !== 'all') qs.set('filter', nextFilter);
    if (query) qs.set('q', query);
    const s = qs.toString();
    return `/admin/orgs${s ? `?${s}` : ''}`;
  };
  const filterPills = (
    [
      ['all', 'All', counts.all],
      ['active', 'Active', counts.active],
      ['suspended', 'Suspended', counts.suspended],
      ['unused', 'No apps yet', counts.unused],
    ] as const
  )
    .map(
      ([key, label, count]) =>
        `<a class="filter" href="${filterHref(key)}"${filter === key ? ' aria-current="true"' : ''}>${escapeHtml(label)} <span class="count">${String(count)}</span></a>`,
    )
    .join('');
  const waiting = params.setup.filter((i) => i.usedAt === null && i.expiresAt > params.now);
  const invite = canCreate
    ? `<details class="panel"${params.form || params.error ? ' open' : ''}>` +
      '<summary class="panel-summary"><span>Invite an organization</span></summary>' +
      '<div class="panel-body">' +
      '<p class="section-text">The person you invite signs in with that address (or creates an account with it), names the organization and becomes its owner. Then turn on the apps it has an agreement for.</p>' +
      '<form method="post" action="/admin/orgs" class="stack-form">' +
      '<input type="hidden" name="action" value="setup_invite">' +
      '<label class="field"><span>Email address of its future owner</span>' +
      `<input name="email" type="email" required maxlength="254" autocomplete="off" spellcheck="false" value="${escapeHtml(params.form?.email ?? '')}"></label>` +
      '<label class="field"><span>Organization name (optional; they can change it)</span>' +
      `<input name="name" type="text" maxlength="60" autocomplete="off" value="${escapeHtml(params.form?.name ?? '')}"></label>` +
      '<div class="action-row"><button class="button primary" type="submit">Send invitation</button>' +
      '<a class="button secondary" href="/orgs/new">Make one yourself instead</a></div></form></div></details>'
    : '';
  return adminPage(
    'orgs',
    'Organizations',
    invite +
      '<section class="section section-first" aria-labelledby="orgs-heading">' +
      `<h2 id="orgs-heading">Customers <span class="count">${String(params.matched ?? params.orgs.length)}</span></h2>` +
      '<form method="get" action="/admin/orgs" class="search-bar" role="search">' +
      (filter !== 'all'
        ? `<input type="hidden" name="filter" value="${escapeHtml(filter)}">`
        : '') +
      '<label class="field"><span class="visually-hidden">Find by organization name, ID, or domain</span>' +
      `<input name="q" type="search" maxlength="100" autocomplete="off" spellcheck="false" placeholder="Find by name, ID, or domain" value="${escapeHtml(query)}"></label>` +
      '<button class="button secondary" type="submit">Find</button>' +
      (query || filter !== 'all'
        ? '<a class="button secondary" href="/admin/orgs">Reset</a>'
        : '') +
      '</form>' +
      `<nav class="filters" aria-label="Filter organizations">${filterPills}</nav>` +
      (params.orgs.length > 0
        ? `<ul class="admin-list">${params.orgs.map((o) => orgRow(o, params.role)).join('')}</ul>`
        : `<p class="empty">${query || filter !== 'all' ? 'No organization matches this filter.' : 'No organizations yet. Invite the first one above.'}</p>`) +
      pager(
        '/admin/orgs',
        { q: query, filter: filter === 'all' ? '' : filter },
        params.next ?? null,
        params.paged ?? false,
      ) +
      '</section>' +
      '<section class="section" aria-labelledby="setup-heading">' +
      `<h2 id="setup-heading">Setup invitations <span class="count">${String(waiting.length)} waiting</span></h2>` +
      (canCreate
        ? ''
        : '<p class="section-text">Owners and admins of 2earl invite organizations. You can send one that is still waiting again.</p>') +
      (params.setup.length > 0
        ? `<ul class="admin-list">${params.setup.map((i) => setupRow(i, params.role, params.now)).join('')}</ul>`
        : '<p class="empty">No invitations yet.</p>') +
      '</section>' +
      teamsSection(params.teams ?? [], params.role, params.teamServices),
    params,
    {
      lead: 'Every company or institution that uses 2earl’s apps is one organization. Suspending one freezes it: members can only leave, and the apps stop seeing it.',
    },
  );
}

export interface AdminOrgDetail {
  org: AdminOrg;
  members: {
    userId: string;
    email: string | null;
    name: string | null;
    role: string;
    joinedAt: number;
    managed: boolean;
  }[];
  invitations: { email: string; role: string; expiresAt: number }[];
  domains: { domain: string; verified: boolean; managed: boolean }[];
  activity: { at: number; event: string; actor: string | null }[];
  /** How the organization came to be: the org.created event (DESIGN §4.35). */
  origin: { at: number; via: string | null; by: string | null } | null;
  /** When and how each app was turned on. */
  enrolments: { service: string; at: number; by: string | null; via: string | null }[];
  /** Open "Help from 2earl" grants (support_access) for this organization. */
  support?: { id: string; service: string; reason: string; createdAt: number; expiresAt: number }[];
}

/** Where an organization came from, in words, from org.created's `via`. */
export function originText(via: string | null): string {
  if (!via) return 'Created on login.2earl.com';
  if (via === 'invitation') return 'Created from an invitation to set one up';
  if (via.endsWith(':self_service')) {
    return `Created when signing up on ${serviceName(via.slice(0, -':self_service'.length))}`;
  }
  return `Created on ${serviceName(via)}’s invitation`;
}

/** How an app was turned on, from admin.org_app_enrolled's `via`. */
function enrolVia(via: string | null): string | null {
  if (via === 'created') return 'when the organization was created';
  if (via === 'app') return 'by the app’s staff';
  return null;
}

/** Which of 2earl's apps the organization uses, and the switches (DESIGN §4.35). */
function appsSection(
  org: AdminOrg,
  viewer: StaffRole,
  enrolments: AdminOrgDetail['enrolments'] = [],
  customerServices: readonly Pick<Service, 'id' | 'name'>[] = [],
): string {
  if (org.team) {
    return (
      '<section class="section" aria-labelledby="apps-heading"><h2 id="apps-heading">Apps</h2>' +
      `<p class="section-text">This is ${escapeHtml(serviceName(org.team))}’s team: its members are the app’s staff. Its owners and admins give them the app’s roles on the organization’s <a href="/orgs/${escapeHtml(org.id)}/access">Roles in apps</a> page. A team is never a customer.</p></section>`
    );
  }
  const can = staffCan.manageOrgs(viewer);
  const base = `/admin/orgs/${escapeHtml(org.id)}/apps`;
  const rows = customerServices
    .map((service) => {
      const enrolment = org.apps.find((a) => a.service === service.id);
      const status = enrolment
        ? enrolment.status === 'active'
          ? chip('In use', 'good')
          : chip('Suspended', 'alert')
        : chip('Not used');
      const actions = !can
        ? ''
        : !enrolment
          ? actionForm(base, { action: 'enrol', service: service.id }, `Turn on ${service.name}`)
          : (enrolment.status === 'active'
              ? actionForm(base, { action: 'suspend', service: service.id }, 'Suspend')
              : actionForm(base, { action: 'resume', service: service.id }, 'Resume')) +
            '<details class="confirm-delete"><summary>Turn off…</summary>' +
            `<form method="post" action="${base}">` +
            '<input type="hidden" name="action" value="remove">' +
            `<input type="hidden" name="service" value="${escapeHtml(service.id)}">` +
            `<label class="confirm"><input type="checkbox" name="confirm" value="on" required><span>${escapeHtml(org.name)} stops using ${escapeHtml(service.name)}: its people lose every permission there at once. Their roles stay, and count again if you turn it back on.</span></label>` +
            '<button class="button danger small" type="submit">Turn off</button></form></details>';
      const how = enrolments.find((e) => e.service === service.id);
      const by = how ? enrolVia(how.via) : null;
      return (
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(service.name)}${status}</p>` +
        (enrolment && how
          ? facts([
              `Turned on ${formatDate(how.at)}`,
              by ? escapeHtml(by) : how.by ? `By ${escapeHtml(how.by)}` : null,
            ])
          : '') +
        '</div>' +
        (actions ? `<div class="row-actions">${actions}</div>` : '') +
        '</li>'
      );
    })
    .join('');
  return (
    '<section class="section" aria-labelledby="apps-heading"><h2 id="apps-heading">Services</h2>' +
    '<p class="section-text">The organization uses only the services turned on here. Turn one on once the agreement with the organization is in place: from then it appears in the organization (service accounts, roles), and its people have its roles. Suspended, they have none until you resume it.</p>' +
    `<ul class="admin-list">${rows}</ul></section>`
  );
}

/** One organization, for helping it (§4.29). Opening it is in the organization's own activity. */
export function adminOrgPage(
  params: AdminView & {
    detail: AdminOrgDetail;
    customerServices?: readonly Pick<Service, 'id' | 'name'>[];
  },
): string {
  const d = params.detail;
  const members = d.members
    .map(
      (m) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name"><a href="/admin/users/${escapeHtml(m.userId)}">${escapeHtml(m.name ?? m.email ?? m.userId)}</a>${chip(m.role.charAt(0).toUpperCase() + m.role.slice(1), m.role === 'owner' ? 'brand' : 'muted')}${m.managed ? chip('Managed') : ''}</p>` +
        (m.name && m.email ? `<p class="app-sub">${escapeHtml(m.email)}</p>` : '') +
        facts([`Joined ${formatDate(m.joinedAt)}`]) +
        '</div></li>',
    )
    .join('');
  const rows = d.activity
    .map(
      (e) =>
        '<tr>' +
        `<td class="nowrap" data-label="Time (UTC)">${dateTime(e.at)}</td>` +
        `<td data-label="Event">${eventCell(e.event)}</td>` +
        `<td data-label="By">${escapeHtml(e.actor ?? '–')}</td>` +
        '</tr>',
    )
    .join('');
  const manage = staffCan.manageOrgs(params.role);
  const canMakeTemp = staffCan.manageUsers(params.role) && d.org.status === 'active';
  const supportList = d.support ?? [];
  const supportSection =
    supportList.length > 0
      ? '<section class="section" aria-labelledby="org-support-heading">' +
        `<h2 id="org-support-heading">Open help requests <span class="count">${String(supportList.length)}</span></h2>` +
        `<ul class="admin-list">${supportList
          .map((s) => {
            const tempHref = `/admin/temporary?org=${encodeURIComponent(d.org.id)}&purpose=support&label=${encodeURIComponent(`Support: ${d.org.name}`)}#temp-create`;
            return (
              '<li class="admin-row"><div class="app-main">' +
              `<p class="app-name">${escapeHtml(s.service)}${chip('Ticket', 'brand')} <code translate="no">${escapeHtml(s.id)}</code></p>` +
              `<p class="app-sub">${escapeHtml(s.reason)}</p>` +
              facts([`Expires ${dateTime(s.expiresAt)} UTC`, `Made ${formatDate(s.createdAt)}`]) +
              '</div>' +
              (canMakeTemp
                ? `<div class="row-actions"><a class="button primary small" href="${tempHref}">Make temporary user</a></div>`
                : '') +
              '</li>'
            );
          })
          .join('')}</ul></section>`
      : '';
  return adminPage(
    'orgs',
    d.org.name,
    '<div class="summary-card">' +
      orgFacts(d.org) +
      (d.origin
        ? `<div class="summary-origin">${facts([
            escapeHtml(originText(d.origin.via)),
            d.origin.by ? escapeHtml(d.origin.by) : null,
            formatDate(d.origin.at),
          ])}</div>`
        : '') +
      `<p class="summary-id">ID <code>${escapeHtml(d.org.id)}</code></p>` +
      (manage ? `<div class="action-row">${orgManageForms(d.org)}</div>` : '') +
      '</div>' +
      '<p class="note">Opening this page shows in the organization’s activity as 2earl staff (not who).</p>' +
      supportSection +
      appsSection(d.org, params.role, d.enrolments, params.customerServices) +
      '<section class="section" aria-labelledby="members-heading">' +
      `<h2 id="members-heading">Members <span class="count">${String(d.members.length)}</span></h2>` +
      (members ? `<ul class="admin-list">${members}</ul>` : '<p class="empty">No members.</p>') +
      (d.invitations.length > 0
        ? '<h3 class="subhead">Open invitations</h3><ul class="admin-list">' +
          d.invitations
            .map(
              (i) =>
                `<li class="admin-row"><div class="app-main"><p class="app-name">${escapeHtml(i.email)}${chip(i.role)}</p>${facts([`Until ${formatDate(i.expiresAt)}`])}</div></li>`,
            )
            .join('') +
          '</ul>'
        : '') +
      '</section>' +
      '<section class="section" aria-labelledby="domains-heading">' +
      '<h2 id="domains-heading">Domains</h2>' +
      (d.domains.length > 0
        ? '<ul class="admin-list">' +
          d.domains
            .map(
              (x) =>
                `<li class="admin-row"><div class="app-main"><p class="app-name">${escapeHtml(x.domain)}${x.verified ? chip('Verified', 'good') : chip('Not verified', 'wait')}${x.managed ? chip('Managed') : ''}</p></div></li>`,
            )
            .join('') +
          '</ul>'
        : '<p class="empty">No domains.</p>') +
      '</section>' +
      '<section class="section" aria-labelledby="activity-heading">' +
      '<h2 id="activity-heading">Recent activity</h2>' +
      (rows
        ? '<div class="table-wrap"><table class="log log-cards"><thead><tr><th scope="col">Time (UTC)</th><th scope="col">Event</th><th scope="col">By</th></tr></thead>' +
          `<tbody>${rows}</tbody></table></div>`
        : '<p class="empty">No activity.</p>') +
      '</section>',
    params,
    {
      crumb: { href: '/admin/orgs', label: 'Organizations' },
      chips: orgChips(d.org),
    },
  );
}

// ---- Staff (DESIGN §4.29) -------------------------------------------------------------------

export interface PlatformRoleView {
  /** Platform roles staff can be given, by app. */
  roles: { id: string; name: string; service: string; permissions: string[] }[];
  /** Who holds which, now. */
  held: {
    id: string;
    person: string;
    role: string;
    service: string;
    expiresAt: number | null;
    reason: string;
  }[];
  /** Staff who can be given one: the owner and everyone on staff. */
  people: { id: string; label: string }[];
  permissionLabels?: Record<string, string>;
  /** Apps whose staff roles are given in their own team, with the team if it exists. */
  teams?: { name: string; teamId: string | null }[];
}

/** Platform roles in 2earl's apps for staff (DESIGN §4.32, phase 13b). */
function platformRolesSection(view: PlatformRoleView | undefined): string {
  if (!view) return '';
  const teams = view.teams ?? [];
  const inTeams =
    teams.length > 0
      ? '<p class="section-text">These apps are run by their own team, not by 2earl staff: a staff role gives nothing there. To let someone work in one, add them to its team.</p>' +
        `<ul class="admin-list">${teams
          .map(
            (t) =>
              '<li class="admin-row"><div class="app-main">' +
              `<p class="app-name">${escapeHtml(t.name)}</p></div><div class="row-actions">` +
              (t.teamId !== null
                ? `<a class="button secondary small" href="/admin/orgs/${escapeHtml(t.teamId)}">Open its team</a>`
                : '<a class="button secondary small" href="/admin/orgs">Make its team</a>') +
              '</div></li>',
          )
          .join('')}</ul>`
      : '';
  if (view.roles.length === 0) {
    return inTeams
      ? '<section class="section" aria-labelledby="platform-heading">' +
          '<h2 id="platform-heading">Roles in 2earl’s apps</h2>' +
          inTeams +
          '</section>'
      : '';
  }
  const permissionLabel = (permission: string) =>
    view.permissionLabels?.[permission] ??
    authzOf(permission.slice(0, permission.indexOf(':')))?.permissions[permission] ??
    permission;
  const held = view.held.length
    ? `<ul class="admin-list">${view.held
        .map(
          (h) =>
            '<li class="admin-row"><div class="app-main">' +
            `<p class="app-name">${escapeHtml(h.person)}${chip(h.role, 'brand')}</p>` +
            facts([
              escapeHtml(h.service),
              h.expiresAt ? `Until ${formatDate(h.expiresAt)}` : 'Until taken back',
              h.reason ? `“${escapeHtml(h.reason)}”` : null,
            ]) +
            '</div><div class="row-actions">' +
            actionForm('/admin/team', { action: 'platform_revoke', id: h.id }, 'Take back') +
            '</div></li>',
        )
        .join('')}</ul>`
    : '<p class="empty">No app roles given beyond what staff roles give.</p>';
  return (
    '<section class="section" aria-labelledby="platform-heading">' +
    '<h2 id="platform-heading">Roles in 2earl’s apps</h2>' +
    '<p class="section-text">Admins and support get each app’s default staff role. Give more here, for one app. A role ends when it runs out, when you take it back, or when the person leaves staff.</p>' +
    inTeams +
    held +
    '<details class="panel"><summary class="panel-summary"><span>Give an app role</span></summary><div class="panel-body">' +
    '<form method="post" action="/admin/team" class="stack-form">' +
    '<input type="hidden" name="action" value="platform_grant">' +
    `<label class="field"><span>Who</span><select name="user" required>${view.people
      .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.label)}</option>`)
      .join('')}</select></label>` +
    `<label class="field"><span>Role</span><select name="role" required>${[
      ...new Set(view.roles.map((r) => r.service)),
    ]
      .map(
        (service) =>
          `<optgroup label="${escapeHtml(service)}">${view.roles
            .filter((r) => r.service === service)
            .map((r) => `<option value="${escapeHtml(r.id)}">${escapeHtml(r.name)}</option>`)
            .join('')}</optgroup>`,
      )
      .join('')}</select></label>` +
    '<label class="field field-narrow"><span>For how many days (empty: until taken back)</span><input name="days" type="number" min="1" max="365" inputmode="numeric"></label>' +
    '<label class="field"><span>Why (optional, kept with the role)</span><input name="reason" type="text" maxlength="300" autocomplete="off"></label>' +
    '<div class="action-row"><button class="button primary" type="submit">Give role</button></div></form></div></details>' +
    '<details class="disclosure"><summary>What each role allows</summary>' +
    `<ul class="role-list">${view.roles
      .map(
        (r) =>
          `<li><p class="app-name"><span translate="no">${escapeHtml(r.service)}</span> · ${escapeHtml(r.name)}</p><ul class="permission-list">${r.permissions
            .map((p) => `<li>${escapeHtml(permissionLabel(p))}</li>`)
            .join('')}</ul></li>`,
      )
      .join('')}</ul></details>` +
    '</section>'
  );
}

export function adminTeamPage(
  params: AdminView & {
    staff: StaffMember[];
    form?: { email: string };
    platform?: PlatformRoleView;
  },
): string {
  const rows = params.staff
    .map(
      (m) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name"><a href="/admin/users/${escapeHtml(m.userId)}">${escapeHtml(m.name ?? m.email ?? m.userId)}</a>${chip(STAFF_LABEL[m.role], 'brand')}</p>` +
        (m.name && m.email ? `<p class="app-sub">${escapeHtml(m.email)}</p>` : '') +
        facts([
          `Since ${formatDate(m.grantedAt)}`,
          m.grantedBy ? `Given by ${escapeHtml(m.grantedBy)}` : null,
        ]) +
        '</div><div class="row-actions">' +
        actionForm(
          '/admin/team',
          { action: 'grant_user', user: m.userId, role: m.role === 'admin' ? 'support' : 'admin' },
          m.role === 'admin' ? 'Make support' : 'Make admin',
        ) +
        moreMenu(
          '<details class="confirm-delete"><summary>Remove from staff…</summary>' +
            '<form method="post" action="/admin/team">' +
            '<input type="hidden" name="action" value="revoke">' +
            `<input type="hidden" name="user" value="${escapeHtml(m.userId)}">` +
            `<p class="section-text">${escapeHtml(m.name ?? m.email ?? 'This person')} loses the admin area and every app role given as staff. They keep their account and are told by email.</p>` +
            '<button class="button danger small" type="submit">Remove from staff</button></form></details>',
        ) +
        '</div></li>',
    )
    .join('');
  return adminPage(
    'team',
    'Staff',
    '<dl class="role-guide">' +
      '<div><dt>Admin</dt><dd>Runs 2earl: users, sign-up, organizations and their apps, registered apps. Can’t change who is staff or act on other staff.</dd></div>' +
      '<div><dt>Support</dt><dd>Helps people and organizations: sees users, organizations and the security log, signs a person out everywhere, sends a waiting invitation again.</dd></div>' +
      '</dl>' +
      '<section class="section" aria-labelledby="staff-heading">' +
      `<h2 id="staff-heading">Staff <span class="count">${String(params.staff.length)}</span></h2>` +
      '<form method="post" action="/admin/team" class="search-bar">' +
      '<input type="hidden" name="action" value="grant">' +
      '<label class="field"><span class="visually-hidden">Email address of an existing account</span>' +
      `<input name="email" type="email" required maxlength="254" autocomplete="off" spellcheck="false" placeholder="Email address of an existing account" value="${escapeHtml(params.form?.email ?? '')}"></label>` +
      '<label class="field field-narrow"><span class="visually-hidden">Role</span><select name="role"><option value="support">Support</option><option value="admin">Admin</option></select></label>' +
      '<button class="button primary" type="submit">Add to staff</button></form>' +
      (rows
        ? `<ul class="admin-list">${rows}</ul>`
        : '<p class="empty">No staff besides you.</p>') +
      '</section>' +
      platformRolesSection(params.platform),
    params,
    {
      lead: 'Who runs 2earl with you. Only you, the owner, change who is staff; staff need a second factor. An app’s own staff can instead be members of its team (Organizations → App teams).',
    },
  );
}

// ---- Apps -----------------------------------------------------------------------------------

export interface AdminTrustedApp {
  clientId: string;
  note: string | null;
  createdAt: number;
}

export interface AdminRegisteredApp {
  clientId: string;
  name: string | null;
  redirectUris: string[];
  createdAt: number | null;
}

/** An app's address, as people recognise it: the host of its client ID when that is a URL. */
function hostOf(clientId: string): string {
  try {
    return new URL(clientId).host;
  } catch {
    return clientId;
  }
}

function scopePolicySection(
  policy:
    | { mode: 'report' | 'enforce'; reports: { clientId: string; scope: string; count: number }[] }
    | undefined,
): string {
  if (!policy) return '';
  const enforcing = policy.mode === 'enforce';
  const reports =
    policy.reports.length === 0
      ? '<p class="empty">No app asked for another app’s permissions in the last 7 days.</p>'
      : `<ul class="admin-list">${policy.reports
          .map(
            (r) =>
              '<li class="admin-row"><div class="app-main">' +
              `<p class="app-name"><code>${escapeHtml(r.clientId)}</code></p>` +
              `<p class="app-meta">asked for <code>${escapeHtml(r.scope)}</code> · ${String(r.count)} times</p>` +
              '</div></li>',
          )
          .join('')}</ul>`;
  return (
    '<section class="section" aria-labelledby="first-party-heading">' +
    '<h2 id="first-party-heading">First-party permissions</h2>' +
    `<p class="section-text">${enforcing ? chip('Enforced', 'good') : chip('Reporting', 'wait')} Each 2earl app’s own sign-in permission is for that app only. ` +
    (enforcing
      ? 'Any other app asking for one is refused.'
      : 'Nothing is refused yet; apps that would be are listed below. Enforce once only strangers are listed.') +
    '</p>' +
    reports +
    actionForm(
      '/admin/apps',
      { action: 'scope_policy', mode: enforcing ? 'report' : 'enforce' },
      enforcing ? 'Go back to reporting' : 'Enforce',
    ) +
    '</section>'
  );
}

export function adminAppsPage(
  params: AdminView & {
    trusted: AdminTrustedApp[];
    registered: AdminRegisteredApp[];
    samlIdpApps?: {
      id: string;
      name: string;
      entityId: string;
      acsUrl: string;
      enabled: boolean;
    }[];
    resourceServers?: ResourceServer[];
    /** Resources a resource server can be created for. */
    resources?: { resource: string; label: string }[];
    /** Just-created credentials: the only time the secret is shown. */
    created?: { id: string; secret: string } | undefined;
    /** Whether the AuthZEN API over HTTP is on (DESIGN §4.34). */
    authzen?: boolean;
    /** Which client may ask for which scope (DESIGN §4.32). */
    scopePolicy?: {
      mode: 'report' | 'enforce';
      reports: { clientId: string; scope: string; count: number }[];
    };
    notice?: string | undefined;
    error?: string | undefined;
  },
): string {
  const servers = params.resourceServers ?? [];
  const resourceServers =
    (params.created
      ? '<div class="secret-once" role="status">' +
        '<p><strong>Copy the secret now.</strong> It isn’t stored and won’t be shown again.</p>' +
        `<p>ID <code>${escapeHtml(params.created.id)}</code></p>` +
        `<p>Secret <code>${escapeHtml(params.created.secret)}</code></p></div>`
      : '') +
    (servers.length === 0
      ? '<p class="empty">No resource servers.</p>'
      : `<ul class="admin-list">${servers
          .map(
            (rs) =>
              '<li class="admin-row">' +
              `<div class="app-main"><p class="app-name">${escapeHtml(rs.name)}</p>` +
              `<p class="app-meta">ID <code>${escapeHtml(rs.id)}</code> · for <code>${escapeHtml(rs.resource)}</code></p>` +
              `<p class="app-meta">Created ${formatDate(rs.createdAt)} · ${rs.lastUsedAt ? `last used ${formatDate(rs.lastUsedAt)}` : 'never used'}</p></div>` +
              '<div class="row-actions">' +
              '<details class="confirm-delete"><summary>Revoke…</summary>' +
              '<form method="post" action="/admin/apps" class="stack-form">' +
              '<input type="hidden" name="action" value="rs_delete">' +
              `<input type="hidden" name="id" value="${escapeHtml(rs.id)}">` +
              `<p class="section-text">${escapeHtml(rs.name)} stops being able to introspect tokens or call the authorization API at once. This can’t be undone.</p>` +
              '<button class="button danger small" type="submit">Revoke credentials</button></form></details>' +
              '</div>' +
              '</li>',
          )
          .join('')}</ul>`) +
    '<details class="panel"><summary class="panel-summary"><span>Create resource server credentials</span></summary><div class="panel-body">' +
    '<form method="post" action="/admin/apps" class="stack-form">' +
    '<input type="hidden" name="action" value="rs_create">' +
    '<label class="field"><span>Name</span>' +
    '<input name="name" type="text" required maxlength="100" autocomplete="off" placeholder="e.g. Prompt Share backup server"></label>' +
    '<label class="field"><span>Checks tokens for</span><select name="resource" required>' +
    (params.resources ?? [])
      .map(
        (r) =>
          `<option value="${escapeHtml(r.resource)}" translate="no">${escapeHtml(r.label)}</option>`,
      )
      .join('') +
    '</select></label>' +
    '<div class="action-row"><button class="button primary" type="submit">Create credentials</button></div></form></div></details>';
  const trusted =
    params.trusted.length === 0
      ? '<p class="empty">No verified apps.</p>'
      : `<ul class="admin-list">${params.trusted
          .map(
            (app) =>
              '<li class="admin-row">' +
              appIcon(clientIconPath(app.clientId)) +
              `<div class="app-main"><p class="app-name">${escapeHtml(hostOf(app.clientId))}${chip('Verified', 'good')}</p>` +
              `<p class="app-sub"><code>${escapeHtml(app.clientId)}</code></p>` +
              facts([
                app.note ? escapeHtml(app.note) : null,
                `Verified ${formatDate(app.createdAt)}`,
              ]) +
              '</div>' +
              `<div class="row-actions">${actionForm('/admin/apps', { action: 'untrust', client_id: app.clientId }, 'Remove verification')}</div>` +
              '</li>',
          )
          .join('')}</ul>`;
  const registered =
    params.registered.length === 0
      ? '<p class="empty">No registered apps.</p>'
      : `<ul class="admin-list">${params.registered
          .map(
            (app) =>
              '<li class="admin-row">' +
              appIcon(clientIconPath(app.clientId)) +
              `<div class="app-main"><p class="app-name">${escapeHtml(app.name ?? 'Unnamed app')}</p>` +
              `<p class="app-meta">Client ID <code>${escapeHtml(app.clientId)}</code></p>` +
              `<p class="app-meta">${app.redirectUris.map((u) => escapeHtml(u)).join('<br>')}</p></div>` +
              '<div class="row-actions">' +
              '<details class="confirm-delete"><summary>Delete…</summary>' +
              '<form method="post" action="/admin/apps" class="stack-form">' +
              '<input type="hidden" name="action" value="unregister">' +
              `<input type="hidden" name="client_id" value="${escapeHtml(app.clientId)}">` +
              `<p class="section-text">Removes ${escapeHtml(app.name ?? 'this app')} so it can no longer sign people in. This can’t be undone.</p>` +
              '<button class="button danger small" type="submit">Delete app</button></form></details>' +
              '</div></li>',
          )
          .join('')}</ul>`;

  const jumpNav =
    '<nav class="filters" aria-label="Jump to section">' +
    `<a class="filter" href="#verified-heading">Verified apps <span class="count">${String(params.trusted.length)}</span></a>` +
    `<a class="filter" href="#registered-heading">Registered clients <span class="count">${String(params.registered.length)}</span></a>` +
    `<a class="filter" href="#saml-idp-heading">SAML IdP <span class="count">${String((params.samlIdpApps ?? []).length)}</span></a>` +
    `<a class="filter" href="#rs-heading">Resource servers <span class="count">${String(servers.length)}</span></a>` +
    '<a class="filter" href="#first-party-heading">Scope policy</a>' +
    '</nav>';

  return adminPage(
    'apps',
    'Clients & IdP',
    jumpNav +
      '<section class="section" aria-labelledby="verified-heading">' +
      '<h2 id="verified-heading">Verified apps</h2>' +
      '<p class="section-text">The consent page shows these as verified instead of “This app named itself”. Verify only apps whose publisher you have checked.</p>' +
      trusted +
      '<details class="panel"><summary class="panel-summary"><span>Verify an app</span></summary><div class="panel-body">' +
      '<form method="post" action="/admin/apps" class="stack-form">' +
      '<input type="hidden" name="action" value="trust">' +
      '<label class="field"><span>Client ID (the app’s metadata URL, or a registered client ID)</span>' +
      '<input name="client_id" type="text" required maxlength="2000" autocomplete="off" spellcheck="false" placeholder="https://app.example/oauth/client.json"></label>' +
      '<label class="field"><span>Note (optional)</span>' +
      '<input name="note" type="text" maxlength="200" autocomplete="off" placeholder="e.g. Checked with the publisher on …"></label>' +
      '<div class="action-row"><button class="button primary" type="submit">Mark as verified</button></div></form></div></details>' +
      '</section>' +
      '<section class="section" aria-labelledby="registered-heading">' +
      '<h2 id="registered-heading">Registered apps</h2>' +
      '<p class="section-text">For apps that can’t publish a client metadata document. Public clients only: they use PKCE and have no secret.</p>' +
      registered +
      '<details class="panel"><summary class="panel-summary"><span>Register an app</span></summary><div class="panel-body">' +
      '<form method="post" action="/admin/apps" class="stack-form">' +
      '<input type="hidden" name="action" value="register">' +
      '<label class="field"><span>App name</span>' +
      '<input name="name" type="text" required maxlength="100" autocomplete="off"></label>' +
      '<label class="field"><span>Redirect URIs, one per line (https, or http on localhost)</span>' +
      '<textarea name="redirect_uris" rows="3" required spellcheck="false"></textarea></label>' +
      '<label class="field"><span>Back-channel logout URI (optional, https or http://localhost)</span>' +
      '<input name="backchannel_logout_uri" type="url" autocomplete="off" spellcheck="false" placeholder="https://app.example/oidc/backchannel-logout"></label>' +
      '<div class="action-row"><button class="button primary" type="submit">Register app</button></div></form></div></details>' +
      '</section>' +
      '<section class="section" aria-labelledby="saml-idp-heading">' +
      '<h2 id="saml-idp-heading">SAML 2.0 Service Providers</h2>' +
      '<p class="section-text">Third-party SAML 2.0 apps that sign in through 2earl as their Identity Provider. IdP metadata is published at <a href="/saml/idp/metadata"><code>/saml/idp/metadata</code></a>.</p>' +
      ((params.samlIdpApps ?? []).length === 0
        ? '<p class="empty">No SAML service providers.</p>'
        : `<ul class="admin-list">${(params.samlIdpApps ?? [])
            .map(
              (sp) =>
                '<li class="admin-row">' +
                `<div class="app-main"><p class="app-name">${escapeHtml(sp.name)}${sp.enabled ? '' : ` ${chip('Disabled', 'muted')}`}</p>` +
                `<p class="app-meta">Entity ID <code>${escapeHtml(sp.entityId)}</code></p>` +
                `<p class="app-meta">ACS <code>${escapeHtml(sp.acsUrl)}</code></p></div>` +
                '<div class="row-actions">' +
                actionForm(
                  '/admin/apps',
                  { action: 'saml_idp_toggle', id: sp.id, enabled: sp.enabled ? '0' : '1' },
                  sp.enabled ? 'Disable' : 'Enable',
                ) +
                '<details class="confirm-delete"><summary>Delete…</summary>' +
                '<form method="post" action="/admin/apps" class="stack-form">' +
                '<input type="hidden" name="action" value="saml_idp_delete">' +
                `<input type="hidden" name="id" value="${escapeHtml(sp.id)}">` +
                `<p class="section-text">Removes ${escapeHtml(sp.name)} so it can no longer use SAML SSO here.</p>` +
                '<button class="button danger small" type="submit">Delete service provider</button></form></details>' +
                '</div></li>',
            )
            .join('')}</ul>`) +
      '<details class="panel"><summary class="panel-summary"><span>Add SAML service provider</span></summary><div class="panel-body">' +
      '<form method="post" action="/admin/apps" class="stack-form">' +
      '<input type="hidden" name="action" value="saml_idp_create">' +
      '<label class="field"><span>Name</span>' +
      '<input name="name" type="text" required maxlength="80" autocomplete="off" placeholder="e.g. Acme Dashboard"></label>' +
      '<label class="field"><span>Entity ID</span>' +
      '<input name="entity_id" type="text" required maxlength="256" autocomplete="off" spellcheck="false" placeholder="https://sp.example/saml/metadata"></label>' +
      '<label class="field"><span>ACS URL (https, or http on localhost)</span>' +
      '<input name="acs_url" type="url" required autocomplete="off" spellcheck="false" placeholder="https://sp.example/saml/acs"></label>' +
      '<div class="action-row"><button class="button primary" type="submit">Add SAML service provider</button></div></form></div></details>' +
      '</section>' +
      scopePolicySection(params.scopePolicy) +
      '<section class="section" aria-labelledby="rs-heading">' +
      '<h2 id="rs-heading">Resource servers</h2>' +
      '<p class="section-text">Credentials for a service that checks tokens at <code>/oauth/introspect</code> (RFC 7662) instead of a Service Binding. Each sees only tokens issued for its own resource.</p>' +
      resourceServers +
      '<h3>Authorization API over HTTP</h3>' +
      `<p class="section-text">With these credentials a resource server can also ask what someone may do in its own service (OpenID AuthZEN, <code>/access/v1</code>). ${params.authzen ? '<strong>On.</strong>' : '<strong>Off.</strong>'}</p>` +
      actionForm(
        '/admin/apps',
        { action: 'authzen', on: params.authzen ? '0' : '1' },
        params.authzen ? 'Turn off' : 'Turn on',
      ) +
      '</section>',
    params,
  );
}

// ---- Security log ---------------------------------------------------------------------------------

export interface AdminLogEvent {
  at: number;
  event: string;
  actorUserId?: string | null;
  account: string | null;
  clientId: string | null;
  ipPrefix: string | null;
  detail: string | null;
}

export const LOG_FILTERS: [string, string][] = [
  ['', 'All events'],
  ['login.', 'Sign-in'],
  ['mfa.', 'Second factor'],
  ['consent.', 'Consent'],
  ['grant.', 'App access'],
  ['account.', 'Account'],
  ['user.', 'Users'],
  ['org.', 'Organizations'],
  ['scim.', 'Directory sync'],
  ['admin.', 'Admin actions'],
];

/** What each event means, in words; the event's own name stays on hover. */
const EVENT_LABEL: Record<AuditEvent, string> = {
  'login.started': 'Sign-in started',
  'login.succeeded': 'Signed in',
  'login.denied': 'Sign-in refused (not invited)',
  'login.failed': 'Sign-in failed',
  'login.code_sent': 'Email code sent',
  'login.code_failed': 'Wrong email code',
  'login.code_refused': 'Email code not sent (limit)',
  'identity.added': 'Sign-in method added',
  'identity.removed': 'Sign-in method removed',
  'allowlist.pinned': 'Invitation used',
  'user.created': 'Account created',
  logout: 'Signed out',
  'device.approved': 'Signed in on a device',
  'agent.registered': 'AI agent asked for access',
  'session.ended': 'Signed out other devices',
  'consent.approved': 'App allowed',
  'consent.denied': 'App refused by the user',
  'consent.reused': 'App allowed (remembered)',
  'grant.revoked': 'App disconnected',
  'grant.refused': 'App access refused',
  'authz.scope_policy_would_refuse': 'An app asked for another app’s permissions (reported)',
  'authz.scope_policy_refused': 'An app asked for another app’s permissions (refused)',
  'admin.scope_policy_changed': 'First-party permissions rule changed',
  'service_account.used': 'Service account signed in',
  'sts.token_exchanged': 'Token exchanged (STS)',
  'sts.policy_created': 'STS delegation policy saved',
  'sts.policy_deleted': 'STS delegation policy removed',
  'oauth.token_revoked': 'OAuth token revoked',
  'oauth.client_registered': 'OAuth client dynamically registered',
  'oidc.backchannel_logout_sent': 'OIDC back-channel logout sent',
  'saml_idp.app_created': 'SAML service provider added',
  'saml_idp.app_deleted': 'SAML service provider removed',
  'saml_idp.sso_issued': 'SAML assertion issued',
  'iam.policy_created': 'IAM policy created',
  'iam.policy_deleted': 'IAM policy deleted',
  'iam.policy_attached': 'IAM policy attached',
  'iam.policy_detached': 'IAM policy detached',
  'org.service_account_created': 'Service account created',
  'org.service_account_deleted': 'Service account deleted',
  'org.service_account_credential_added': 'Service account credential added',
  'org.service_account_credential_removed': 'Service account credential removed',
  'org.service_account_updated': 'Service account changed',
  'authz.assigned': 'Role in an app given',
  'authz.unassigned': 'Role in an app taken back',
  'authz.role_created': 'Role created',
  'authz.role_deleted': 'Role deleted',
  'admin.platform_role_given': 'App role given to staff',
  'admin.platform_role_taken': 'App role taken back from staff',
  'authz.group_created': 'Group created',
  'authz.group_deleted': 'Group deleted',
  'authz.group_member_added': 'Added to a group',
  'authz.group_member_removed': 'Removed from a group',
  'authz.access_requested': 'Role asked for',
  'authz.access_request_decided': 'Role request decided',
  'org.support_access_granted': '2earl staff let in to help',
  'org.support_access_ended': 'Help access ended',
  'admin.support_access_used': 'Staff helped in an organization',
  'admin.authzen_changed': 'Authorization API over HTTP switched',
  'authz.review_started': 'Access review started',
  'authz.review_finished': 'Access review finished',
  'account.exported': 'Data downloaded',
  'account.deletion_started': 'Account deletion started',
  'account.deletion_stopped': 'Account deletion stopped',
  'user.deleted': 'Account deleted',
  'password.set': 'Password added',
  'password.changed': 'Password changed',
  'password.removed': 'Password removed',
  'password.reset': 'Password reset by email',
  'admin.password_unlocked': 'Password unlocked by staff',
  'admin.password_change_required': 'New password required by staff',
  'org.deletion_scheduled': 'Organization scheduled for deletion',
  'org.restored': 'Organization restored',
  'org.purged': 'Organization’s data deleted',
  'admin.deletion_retried': 'Deletion tried again',
  'admin.notices_retried': 'Deletion notices sent again',
  'admin.webhook_secret_rotated': 'Webhook signing secret made',
  'admin.service_removed_everywhere': 'Service removed from every organization',
  'user.deletion_delivered': 'Deletion delivered to a service',
  'mfa.enrolled': 'Second factor added',
  'mfa.removed': 'Second factor removed',
  'mfa.verified': 'Second factor used',
  'mfa.failed': 'Second factor failed',
  'mfa.locked': 'Second factor locked after failures',
  'mfa.recovery_codes_created': 'Recovery codes created',
  'mfa.recovery_code_used': 'Recovery code used',
  'admin.invitation_added': 'Invitation added',
  'admin.test_account_created': 'Test account made',
  'admin.test_account_password_reset': 'Test account password changed',
  'admin.test_account_deleted': 'Test account deleted',
  'admin.temp_user_created': 'Temporary user made',
  'admin.temp_user_password_reset': 'Temporary user’s password changed',
  'admin.temp_user_extended': 'Temporary user extended',
  'admin.temp_user_deleted': 'Temporary user deleted',
  'user.temporary_expired': 'Temporary user expired',
  'mfa.device_remembered': 'Browser remembered for the second factor',
  'device.forgotten': 'Browsers forgotten',
  'admin.api_key_created': 'Platform API key made',
  'admin.api_key_revoked': 'Platform API key revoked',
  'admin.invitation_removed': 'Invitation removed',
  'admin.user_suspended': 'User suspended',
  'admin.user_reactivated': 'User reactivated',
  'admin.user_deleted': 'User deleted',
  'admin.mfa_reset': 'Second factor reset',
  'admin.client_trusted': 'App marked verified',
  'admin.client_untrusted': 'App unmarked',
  'admin.client_registered': 'App registered',
  'admin.service_registered': 'Service registered',
  'admin.service_updated': 'Service updated',
  'admin.service_deleted': 'Service deleted',
  'admin.setting_changed': 'Setting changed',
  'admin.client_deleted': 'App removed',
  'admin.resource_server_created': 'Resource server credentials created',
  'admin.resource_server_deleted': 'Resource server credentials revoked',
  'admin.signup_changed': 'Sign-up switched',
  'admin.sign_in_method_changed': 'Sign-in method switched',
  'admin.org_suspended': 'Organization suspended',
  'admin.org_reactivated': 'Organization reactivated',
  'admin.org_deleted': 'Organization deleted by admin',
  'admin.org_viewed': 'Organization opened by staff',
  'admin.user_viewed': 'Account opened by staff',
  'admin.org_setup_invited': 'Invited someone to set up an organization',
  'admin.org_setup_resent': 'Organization setup invitation sent again',
  'admin.org_setup_withdrawn': 'Organization setup invitation withdrawn',
  'admin.org_app_enrolled': 'Organization started using an app',
  'admin.org_app_suspended': 'Organization’s use of an app suspended',
  'admin.org_app_resumed': 'Organization’s use of an app resumed',
  'admin.org_app_removed': 'Organization stopped using an app',
  'admin.team_created': 'App team created',
  'admin.user_signed_out': 'User signed out everywhere by staff',
  'admin.staff_granted': 'Staff role given',
  'admin.staff_revoked': 'Staff role removed',
  'org.created': 'Organization created',
  'org.renamed': 'Organization renamed',
  'org.deleted': 'Organization deleted',
  'org.deletion_delivered': 'Organization deletion delivered to a service',
  'org.invited': 'Invited to an organization',
  'org.invitation_revoked': 'Organization invitation withdrawn',
  'org.invitation_declined': 'Organization invitation declined',
  'org.joined': 'Joined an organization',
  'org.role_changed': 'Organization role changed',
  'org.member_removed': 'Removed from an organization',
  'org.left': 'Left an organization',
  'org.ownership_passed': 'Became owner (previous owner deleted)',
  'org.domain_added': 'Organization domain added',
  'org.domain_verified': 'Organization domain verified',
  'org.domain_removed': 'Organization domain removed',
  'org.scim_token_created': 'Directory sync token created',
  'org.scim_token_revoked': 'Directory sync token revoked',
  'org.saml_saved': 'Single sign-on settings saved',
  'org.domain_managed': 'Organization manages a domain',
  'org.domain_unmanaged': 'Organization stopped managing a domain',
  'org.require_sso_changed': 'Organization changed required SSO',
  'org.policy_changed': 'Organization changed its security rules',
  'org.oidc_saved': 'Organization saved OpenID Connect sign-on',
  'org.account_created': 'Created login account',
  'org.account_managed': 'Account became managed',
  'org.account_kept_personal': 'Account kept personal',
  'org.accounts_released': 'Managed accounts released',
  'org.account_deactivated': 'Organization deactivated an account',
  'org.account_reactivated': 'Organization reactivated an account',
  'org.account_signed_out': 'Organization signed an account out everywhere',
  'org.sso_expiry_warned': 'Owners warned that SSO credentials expire',
  'org.saml_metadata_refreshed': 'SAML certificates refreshed from metadata',
  'org.account_deleted': 'Organization deleted an account',
  'org.account_deletion_due': 'Scheduled deletion of a managed account',
  'scim.account_created': 'Directory created a managed account',
  'scim.group_created': 'Directory created a group',
  'scim.group_updated': 'Directory changed a group',
  'scim.group_deleted': 'Directory deleted a group',
  'scim.role_changed': 'Directory changed a role',
  'org.group_role_changed': 'Organization gave a directory group a role',
  'org.apps_restricted': 'Organization changed which apps its accounts may use',
  'org.app_allowed': 'Organization allowed an app',
  'org.app_disallowed': 'Organization removed an allowed app',
  'org.audit_exported': 'Organization downloaded its audit log',
  'org.audit_stream_changed': 'Organization changed its audit stream',
  'org.api_key_created': 'Organization created an API key',
  'org.api_key_revoked': 'Organization revoked an API key',
  'scim.account_deactivated': 'Directory deactivated an account',
  'scim.account_reactivated': 'Directory reactivated an account',
  'scim.account_deletion_scheduled': 'Directory scheduled an account deletion',
  'scim.user_created': 'Directory provisioned a user',
  'scim.user_updated': 'Directory updated a user',
  'scim.user_deleted': 'Directory removed a user',
  'scim.member_added': 'Directory added a member',
  'scim.member_removed': 'Directory removed a member',
};

/** Events worth a second look when scanning the log. */
const ALERT_EVENTS =
  /\.(failed|denied|locked|refused|code_refused|code_failed)$|^admin\.(user_deleted|mfa_reset|signup_changed|staff_granted|staff_revoked)$/;

function eventCell(event: string): string {
  const label = (EVENT_LABEL as Record<string, string | undefined>)[event] ?? event;
  return `<span title="${escapeHtml(event)}"${ALERT_EVENTS.test(event) ? ' class="log-alert"' : ''}>${escapeHtml(label)}</span>`;
}

/** An app's client ID as its host (a URL for CIMD clients), the full ID on hover. */
function appCell(clientId: string | null): string {
  if (!clientId) return '–';
  let shown = clientId;
  try {
    shown = new URL(clientId).host;
  } catch {
    // A pre-registered client's ID isn't a URL; show it as it is.
  }
  return `<span title="${escapeHtml(clientId)}">${escapeHtml(shown)}</span>`;
}

/** The detail JSON as `key: value` lines; anything else as written. */
function detailCell(detail: string | null): string {
  if (!detail) return '';
  try {
    const parsed = JSON.parse(detail) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return Object.entries(parsed as Record<string, unknown>)
        .map(
          ([key, value]) =>
            `<span class="kv"><span class="k">${escapeHtml(key)}</span> ${
              key === 'org' && typeof value === 'string' && /^org_[\w-]+$/.test(value)
                ? `<a href="/admin/orgs/${escapeHtml(value)}"><code>${escapeHtml(value)}</code></a>`
                : escapeHtml(typeof value === 'string' ? value : JSON.stringify(value))
            }</span>`,
        )
        .join('');
    }
  } catch {
    // Not JSON: shown below as written.
  }
  return `<code>${escapeHtml(detail)}</code>`;
}

export function adminLogPage(
  params: AdminView & {
    events: AdminLogEvent[];
    filter: string;
    query?: string;
    range?: 'all' | '24h' | '7d' | '30d';
    limit: number;
    next?: string | null;
    paged?: boolean;
  },
): string {
  const query = params.query ?? '';
  const range = params.range ?? 'all';
  const keep: Record<string, string> = {
    ...(params.filter ? { event: params.filter } : {}),
    ...(query ? { q: query } : {}),
    ...(range !== 'all' ? { range } : {}),
    ...(params.limit !== 200 ? { limit: String(params.limit) } : {}),
  };
  const filterHref = (ev: string) => {
    const qs = new URLSearchParams();
    if (ev) qs.set('event', ev);
    if (query) qs.set('q', query);
    if (range !== 'all') qs.set('range', range);
    if (params.limit !== 200) qs.set('limit', String(params.limit));
    const s = qs.toString();
    return escapeHtml(s ? `/admin/log?${s}` : '/admin/log');
  };
  const filters = LOG_FILTERS.map(
    ([value, label]) =>
      `<a class="filter" href="${filterHref(value)}"${value === params.filter ? ' aria-current="true"' : ''}>${escapeHtml(label)}</a>`,
  ).join('');
  const rows = params.events
    .map(
      (e) =>
        '<tr>' +
        `<td class="nowrap" data-label="Time">${dateTime(e.at)}</td>` +
        `<td data-label="Event">${eventCell(e.event)}</td>` +
        `<td data-label="Account">${
          e.actorUserId
            ? `<a href="/admin/users/${escapeHtml(e.actorUserId)}">${escapeHtml(e.account ?? e.actorUserId)}</a>`
            : escapeHtml(e.account ?? '–')
        }</td>` +
        `<td class="clip" data-label="App">${appCell(e.clientId)}</td>` +
        `<td class="nowrap" data-label="Network">${escapeHtml(e.ipPrefix ?? '–')}</td>` +
        `<td class="clip" data-label="Detail">${detailCell(e.detail)}</td>` +
        '</tr>',
    )
    .join('');
  return adminPage(
    'log',
    'Security log',
    '<form method="get" action="/admin/log" class="search-bar search-bar-wrap" role="search">' +
      (params.filter
        ? `<input type="hidden" name="event" value="${escapeHtml(params.filter)}">`
        : '') +
      '<label class="field search-grow"><span class="visually-hidden">Search events by email, user ID, IP, app or detail</span>' +
      `<input name="q" type="search" maxlength="200" autocomplete="off" spellcheck="false" placeholder="Search email, user ID, IP, org or detail" value="${escapeHtml(query)}"></label>` +
      '<label class="field field-compact"><span class="visually-hidden">Time range</span>' +
      '<select name="range">' +
      `<option value="all"${range === 'all' ? ' selected' : ''}>All (90 days)</option>` +
      `<option value="24h"${range === '24h' ? ' selected' : ''}>Last 24 hours</option>` +
      `<option value="7d"${range === '7d' ? ' selected' : ''}>Last 7 days</option>` +
      `<option value="30d"${range === '30d' ? ' selected' : ''}>Last 30 days</option>` +
      '</select></label>' +
      '<label class="field field-compact"><span class="visually-hidden">Per page</span>' +
      '<select name="limit">' +
      `<option value="50"${params.limit === 50 ? ' selected' : ''}>50 / page</option>` +
      `<option value="100"${params.limit === 100 ? ' selected' : ''}>100 / page</option>` +
      `<option value="200"${params.limit === 200 ? ' selected' : ''}>200 / page</option>` +
      '</select></label>' +
      '<button class="button primary" type="submit">Filter</button>' +
      (query || params.filter || range !== 'all' || params.limit !== 200
        ? '<a class="button secondary" href="/admin/log">Reset</a>'
        : '') +
      '</form>' +
      `<nav class="filters" aria-label="Show">${filters}</nav>` +
      `<p class="list-count">Showing ${String(params.events.length)} events (up to ${String(params.limit)} per page, times in UTC)</p>` +
      (params.events.length === 0
        ? '<p class="empty">No events.</p>'
        : '<div class="table-wrap"><table class="log log-cards"><thead><tr>' +
          '<th scope="col">Time</th><th scope="col">Event</th><th scope="col">Account</th>' +
          '<th scope="col">App</th><th scope="col">Network</th><th scope="col">Detail</th>' +
          `</tr></thead><tbody>${rows}</tbody></table></div>`) +
      pager('/admin/log', keep, params.next ?? null, params.paged ?? false),
    params,
    {
      lead: 'Sign-ins, changes to accounts and organizations, and what staff did. Kept for 90 days.',
    },
  );
}

export function adminNeedsFactorPage(): string {
  return page(
    'Admin',
    '<h1>Admin needs a second factor</h1>' +
      '<p class="lede">The admin area opens only after you confirm it’s you with a passkey or authenticator app.</p>' +
      '<a class="button primary" href="/account/security">Set up a second factor</a>',
    { section: 'Admin' },
  );
}

/** Who may use a service (DESIGN §4.58): everyone, everyone but its staff side, or its team. */
function serviceAccess(
  s: Pick<RegisteredServiceRecord, 'teamOnly' | 'staffTeamOnly'> | null,
): 'open' | 'staff' | 'team' {
  return s?.teamOnly ? 'team' : s?.staffTeamOnly ? 'staff' : 'open';
}

const ACCESS_LABEL = {
  open: 'Anyone with a 2earl account',
  staff: 'Anyone, but its staff side only its team',
  team: 'Only its team',
} as const;

/**
 * Who may use the service and who does: the rule, its team, its people. Where the rule needs a
 * team and there is none, it says who is left: only the 2earl owner.
 */
function serviceAccessLine(
  s: RegisteredServiceRecord,
  use: { teamId: string | null; teamMembers: number },
  people: number,
): string {
  const access = serviceAccess(s);
  const team =
    use.teamId !== null
      ? `<a href="/admin/orgs/${escapeHtml(use.teamId)}">Its team</a> (${String(use.teamMembers)})`
      : access === 'open'
        ? ''
        : `${chip('No team yet: only the 2earl owner gets in', 'alert')} <a href="/admin/orgs">Make its team</a>`;
  return (
    `<p class="app-meta">Who may use it: ${chip(ACCESS_LABEL[access], access === 'open' ? 'muted' : 'brand')}</p>` +
    `<p class="app-meta">${team ? `${team} · ` : ''}<a href="/admin/services/${escapeHtml(s.id)}/people">Its people</a> (${String(people)})</p>`
  );
}

/** The fields of one service, for registering it and for changing it. */
function serviceFields(s: RegisteredServiceRecord | null): string {
  const id = s?.id ?? '<id>';
  const scopesText = s
    ? Object.entries(s.scopes)
        .map(([k, v]) => `${k} = ${v}`)
        .join('\n')
    : '';
  const json = (value: unknown, empty: boolean) => (empty ? '' : JSON.stringify(value, null, 2));
  return (
    '<div class="field-row">' +
    (s
      ? `<input type="hidden" name="id" value="${escapeHtml(s.id)}">`
      : '<label class="field"><span>Service ID (lowercase, e.g. billing; never changes)</span><input name="id" type="text" required pattern="[a-z][a-z0-9_-]{1,30}" maxlength="31" placeholder="billing" autocomplete="off" spellcheck="false"></label>') +
    `<label class="field"><span>Display name</span><input name="name" type="text" required maxlength="80" value="${escapeHtml(s?.name ?? '')}" placeholder="2earl Billing" autocomplete="off"></label>` +
    '</div>' +
    '<div class="field-row">' +
    `<label class="field"><span>Canonical resource URL (https): the audience of its tokens</span><input name="resource" type="url" required value="${escapeHtml(s?.resource ?? '')}" placeholder="https://billing.2earl.com" autocomplete="off"></label>` +
    `<label class="field"><span>Icon URL (optional, https: PNG, JPEG, WebP, ICO or SVG; empty uses the site’s own icon)</span><input name="icon_url" type="url" maxlength="500" value="${escapeHtml(s?.iconUrl ?? '')}" placeholder="https://billing.2earl.com/icon.png" autocomplete="off"></label>` +
    '</div>' +
    `<label class="field"><span>Scopes (one per line: <code>${escapeHtml(id)}:&lt;scope&gt; = Consent description</code>)</span>` +
    `<textarea name="scopes" rows="${String(Math.max(3, Object.keys(s?.scopes ?? {}).length + 1))}" required spellcheck="false" placeholder="billing:invoices.read = Read your organization’s invoices">${escapeHtml(scopesText)}</textarea></label>` +
    '<label class="field"><span>Endpoints (optional JSON): narrower addresses of the service, each with some of its scopes</span>' +
    `<textarea name="endpoints_json" rows="3" spellcheck="false" placeholder='[{"name":"Billing API","resource":"https://api.billing.2earl.com","scopes":["billing:invoices.read"]}]'>${escapeHtml(json(s?.endpoints, !s || s.endpoints.length === 0))}</textarea></label>` +
    '<label class="field"><span>First-party clients (optional JSON): scopes only these client IDs may ask for, such as the app’s own sign-in. Organizations can’t give these scopes to service accounts</span>' +
    `<textarea name="first_party_clients_json" rows="3" spellcheck="false" placeholder='{"billing:console":["https://billing.2earl.com/oauth/client.json"]}'>${escapeHtml(json(s?.firstPartyClients, !s || Object.keys(s.firstPartyClients).length === 0))}</textarea></label>` +
    `<label class="field"><span>Account deletion and export: Service Binding name (optional; must exist in login’s wrangler.jsonc)</span><input name="deletion_binding" type="text" pattern="[A-Z][A-Z0-9_]{0,62}" value="${escapeHtml(s?.deletionBinding ?? '')}" placeholder="BILLING_EVENTS" autocomplete="off" spellcheck="false"></label>` +
    '<fieldset class="field"><legend>Account events it hears (by its binding’s <code>accountEvent</code>, else its signed webhook)</legend>' +
    (
      [
        ['user', 'Accounts: created, suspended, reactivated'],
        ['membership', 'Memberships of organizations that use it'],
        ['organization', 'Organizations that use it: created, renamed, suspended, deleted, apps'],
      ] as const
    )
      .map(
        ([key, label]) =>
          `<label class="confirm"><input type="checkbox" name="ev_${key}" value="1"${s?.events.includes(key) ? ' checked' : ''}><span>${label}</span></label>`,
      )
      .join('') +
    '</fieldset>' +
    '<fieldset class="field"><legend>People directory (the <code>Directory</code> entrypoint)</legend>' +
    (
      [
        ['findByEmail', 'Find an account by its verified address'],
        ['profiles', 'Read accounts’ address and name by ID'],
        ['search', 'Search people by address or name'],
        ['searchOrganizations', 'Search customer organizations'],
      ] as const
    )
      .map(
        ([key, label]) =>
          `<label class="confirm"><input type="checkbox" name="dir_${key}" value="1"${s?.directory[key] ? ' checked' : ''}><span>${label}</span></label>`,
      )
      .join('') +
    '</fieldset>' +
    `<label class="field"><span>Account deletion: webhook URL (optional, https; needs no deploy)</span><input name="deletion_webhook_url" type="url" value="${escapeHtml(s?.deletionWebhookUrl ?? '')}" placeholder="https://billing.2earl.com/webhooks/account-events" autocomplete="off"></label>` +
    `<label class="confirm"><input type="checkbox" name="dpop" value="1"${s?.dpop ? ' checked' : ''}><span>The resource checks DPoP proofs</span></label>` +
    `<label class="confirm"><input type="checkbox" name="organization_events" value="1"${s?.organizationEvents ? ' checked' : ''}><span>Keeps data for organizations: tell it when one is deleted</span></label>` +
    '<fieldset class="field"><legend>Who may use it</legend>' +
    (
      [
        [
          'open',
          'Anyone with a 2earl account',
          'People sign up by themselves and are added to its people the first time they sign in.',
        ],
        [
          'staff',
          'Anyone, but its staff side only its team',
          'Customers sign up as above. Its back office (what its staff roles let someone do) is for the people on its team and the 2earl owner; 2earl staff roles give nothing there.',
        ],
        [
          'team',
          'Only its team',
          'Nobody else can sign in to it or connect an app to it. There is no sign-up: you add people on its team’s page.',
        ],
      ] as const
    )
      .map(
        ([value, label, help]) =>
          `<label class="confirm"><input type="radio" name="access" value="${value}"${serviceAccess(s) === value ? ' checked' : ''}><span><strong>${label}</strong><br><span class="muted">${help}</span></span></label>`,
      )
      .join('') +
    '</fieldset>' +
    '<label class="field"><span>Permissions and roles (optional JSON manifest: permissions, roles, orgDefaults, staffDefaults, teamDefaults, scopeGrants, customers, enrolPermission, enrolOnInvite, selfService, supportRole, exclusive, resourceTypes)</span>' +
    `<textarea name="authz_json" rows="${s?.authz ? '12' : '6'}" spellcheck="false" placeholder='{"permissions":{"billing:invoices.read":"Read invoices"},"roles":{"billing:viewer":{"name":"Billing viewer","assignable":"org","permissions":["billing:invoices.read"]}},"orgDefaults":{"owner":"billing:viewer"},"scopeGrants":{"billing:invoices.read":["billing:invoices.read"]}}'>${escapeHtml(json(s?.authz, !s?.authz))}</textarea></label>`
  );
}

/** A service's people: who has used it, and who may. */
export function adminServicePeoplePage(
  params: AdminView & {
    service: RegisteredServiceRecord;
    use: { teamId: string | null; teamMembers: number };
    total: number;
    people: {
      userId: string;
      email: string | null;
      name: string | null;
      firstAt: number;
      lastAt: number;
      team: boolean;
    }[];
  },
): string {
  const { service, use } = params;
  const access = serviceAccess(service);
  const lead = {
    open: 'Anyone with a 2earl account may use it. Each person is added here the first time they sign in to it or connect an app to it; nobody is added by hand.',
    staff:
      'Anyone may use it as a customer and is added here the first time they sign in. Its staff side is only for the people on its team and the 2earl owner.',
    team: 'Only the people on its team and the 2earl owner may use it. This list shows who of them has, and when.',
  }[access];
  const teamCard =
    access === 'open'
      ? ''
      : '<section class="section"><h2>Who may get in</h2>' +
        (use.teamId !== null
          ? `<p class="section-text">People on its team: ${String(use.teamMembers)}</p>` +
            `<p class="section-text">${
              access === 'staff'
                ? 'They, and the 2earl owner, may use its staff side. To let someone in or take someone out, change the team.'
                : 'They, and the 2earl owner, may use it. To let someone in or take someone out, change the team.'
            }</p>` +
            `<a class="button primary small" href="/admin/orgs/${escapeHtml(use.teamId)}">Open its team</a>`
          : '<p class="message message-alert" role="status">It has no team yet, so only the 2earl owner gets in.</p>' +
            '<a class="button primary small" href="/admin/orgs">Make its team</a>') +
        '</section>';
  const rows = params.people
    .map(
      (p) =>
        `<tr><td data-label="Person"><a href="/admin/users/${escapeHtml(p.userId)}">${escapeHtml(p.name ?? p.email ?? p.userId)}</a>` +
        (p.name && p.email ? `<br><span class="muted">${escapeHtml(p.email)}</span>` : '') +
        `</td><td data-label="Team">${p.team ? chip('On its team', 'good') : ''}</td>` +
        `<td data-label="First used">${dateTime(p.firstAt)}</td><td data-label="Last used">${dateTime(p.lastAt)}</td></tr>`,
    )
    .join('');
  return adminPage(
    'services',
    'Its people',
    teamCard +
      '<section class="section"><h2>People who have used it</h2>' +
      (params.people.length === 0
        ? '<p class="empty">Nobody has used it since this list began (5 December 2026).</p>'
        : '<div class="table-wrap"><table class="log log-cards"><thead><tr>' +
          '<th scope="col">Person</th><th scope="col">Team</th><th scope="col">First used (UTC)</th><th scope="col">Last used (UTC)</th>' +
          `</tr></thead><tbody>${rows}</tbody></table></div>` +
          (params.total > params.people.length
            ? `<p class="section-text">The ${String(params.people.length)} most recent of ${String(params.total)}.</p>`
            : '')) +
      '</section>',
    params,
    {
      lead,
      crumb: { href: '/admin/services', label: 'Services' },
      chips:
        chip(service.name, 'muted') +
        chip(ACCESS_LABEL[access], access === 'open' ? 'muted' : 'brand'),
    },
  );
}

export function adminServicesPage(
  params: AdminView & {
    services: (RegisteredServiceRecord & {
      use: {
        organizations: number;
        serviceAccounts: number;
        team: boolean;
        teamId: string | null;
        teamMembers: number;
      };
      /** How many accounts have used it (DESIGN §4.58). */
      people: number;
      /** The webhook has a signing secret (DESIGN §4.45). */
      signed?: boolean;
      /** Account events waiting and given up (DESIGN §4.51). */
      backlog?: { pending: number; dead: number; lastError: string | null };
    })[];
    /** A signing secret just made: shown once. */
    newSecret?: { service: string; secret: string };
  },
): string {
  const rows =
    params.services.length === 0
      ? '<p class="empty">No services yet.</p>'
      : `<ul class="admin-list">${params.services
          .map((s) => {
            const inUse = s.use.organizations > 0 || s.use.serviceAccounts > 0 || s.use.team;
            return (
              '<li class="admin-row">' +
              appIcon(serviceIconPath(s.id)) +
              '<div class="app-main">' +
              `<p class="app-name">${escapeHtml(s.name)} ${chip(s.enabled ? 'Enabled' : 'Disabled', s.enabled ? 'good' : 'alert')}` +
              (s.authz?.customers ? ` ${chip('Customer app', 'good')}` : '') +
              (s.authz ? ` ${chip('Roles', 'muted')}` : '') +
              (s.dpop ? ` ${chip('DPoP', 'muted')}` : '') +
              (s.organizationEvents ? ` ${chip('Org events', 'muted')}` : '') +
              (s.endpoints.length > 0
                ? ` ${chip(`Endpoints: ${String(s.endpoints.length)}`, 'muted')}`
                : '') +
              (s.use.team ? ` ${chip('Has a team', 'muted')}` : '') +
              '</p>' +
              `<p class="app-meta">ID <code>${escapeHtml(s.id)}</code> · <code>${escapeHtml(s.resource)}</code></p>` +
              serviceAccessLine(s, s.use, s.people) +
              `<p class="app-meta">Organizations it is on for: ${String(s.use.organizations)} · Service accounts: ${String(s.use.serviceAccounts)}</p>` +
              `<p class="app-meta">Scopes: ${Object.entries(s.scopes)
                .map(
                  ([sc, desc]) =>
                    `<span class="scope-pill" translate="no"><code>${escapeHtml(sc)}</code> <span class="muted">— ${escapeHtml(desc)}</span></span>`,
                )
                .join(' ')}</p>` +
              (s.deletionBinding
                ? `<p class="app-meta">Deletion binding: <code>${escapeHtml(s.deletionBinding)}</code></p>`
                : '') +
              (s.deletionWebhookUrl
                ? `<p class="app-meta">Deletion webhook: <code>${escapeHtml(s.deletionWebhookUrl)}</code> ${s.signed ? chip('Signed', 'good') : chip('No signing secret: nothing is sent', 'alert')}</p>`
                : '') +
              (s.events.length > 0
                ? `<p class="app-meta">${s.events
                    .map((g) =>
                      chip(
                        g === 'user'
                          ? 'Accounts'
                          : g === 'membership'
                            ? 'Memberships'
                            : 'Organizations',
                        'muted',
                      ),
                    )
                    .join(
                      '',
                    )}${s.backlog && s.backlog.pending > 0 ? chip(`${String(s.backlog.pending)} waiting`, 'muted') : ''}</p>` +
                  (s.backlog && s.backlog.dead > 0
                    ? `<p class="app-meta">${chip(`${String(s.backlog.dead)} events given up`, 'alert')}</p>` +
                      (s.backlog.lastError
                        ? `<p class="app-meta">Last error: ${escapeHtml(s.backlog.lastError)}</p>`
                        : '') +
                      actionForm(
                        '/admin/services',
                        { action: 'retry_events', id: s.id },
                        'Send again',
                      )
                    : '')
                : '') +
              (params.newSecret?.service === s.id
                ? '<div class="secret-once" role="status"><p class="section-text">The webhook’s signing secret, shown once. Give it to the service: it checks <code>X-2earl-Signature</code> (<code>t=…,v1=</code> HMAC-SHA-256 of <code>t.body</code>).</p>' +
                  `<p><span id="svc-new-sec" translate="no"><code class="secret">${escapeHtml(params.newSecret.secret)}</code></span> <button class="button secondary small temp-copy" type="button" data-copy="svc-new-sec" hidden>Copy</button></p></div>`
                : '') +
              '<details class="panel service-edit-panel"><summary class="panel-summary"><span>Edit service</span></summary><div class="panel-body">' +
              '<form method="post" action="/admin/services" class="stack-form service-form">' +
              '<input type="hidden" name="action" value="register">' +
              serviceFields(s) +
              '<button class="button primary small" type="submit">Save changes</button></form></div></details>' +
              '</div><div class="row-actions">' +
              actionForm(
                '/admin/services',
                { action: s.enabled ? 'disable' : 'enable', id: s.id },
                s.enabled ? 'Disable' : 'Enable',
              ) +
              (s.deletionWebhookUrl
                ? actionForm(
                    '/admin/services',
                    { action: 'webhook_secret', id: s.id },
                    s.signed ? 'New signing secret' : 'Make signing secret',
                  )
                : '') +
              (inUse
                ? s.use.team
                  ? ''
                  : '<details class="confirm-delete"><summary>Remove everywhere…</summary>' +
                    '<form method="post" action="/admin/services" class="stack-form">' +
                    '<input type="hidden" name="action" value="delete_everywhere">' +
                    `<input type="hidden" name="id" value="${escapeHtml(s.id)}">` +
                    `<p class="section-text">Turns <strong>${escapeHtml(s.name)}</strong> off for every organization using it (${String(s.use.organizations)}), deletes its service accounts (${String(s.use.serviceAccounts)}) and its roles, then removes it from the catalog. Tokens for it stop working. This can’t be undone.</p>` +
                    '<label class="field"><span>Type the service ID to confirm</span><input name="confirm_id" type="text" required autocomplete="off" spellcheck="false"></label>' +
                    '<button class="button danger small" type="submit">Remove everywhere</button></form></details>'
                : '<details class="confirm-delete"><summary>Delete…</summary>' +
                  '<form method="post" action="/admin/services" class="stack-form">' +
                  '<input type="hidden" name="action" value="delete">' +
                  `<input type="hidden" name="id" value="${escapeHtml(s.id)}">` +
                  `<p class="section-text">Removes <strong>${escapeHtml(s.name)}</strong> (<code>${escapeHtml(s.id)}</code>) from the catalog. Tokens for it stop working.</p>` +
                  '<button class="button danger small" type="submit">Delete service</button></form></details>') +
              '</div></li>'
            );
          })
          .join('')}</ul>`;

  const enabledCount = params.services.filter((s) => s.enabled).length;
  const customerAppCount = params.services.filter((s) => s.authz?.customers).length;
  const totalOrgsEnabled = params.services.reduce((n, s) => n + s.use.organizations, 0);
  const serviceStats =
    params.services.length > 0
      ? '<div class="temp-stats">' +
        `<div class="temp-stat"><span class="temp-stat-label">Total services</span><strong class="temp-stat-value" translate="no">${String(params.services.length)}</strong></div>` +
        `<div class="temp-stat"><span class="temp-stat-label">Enabled</span><strong class="temp-stat-value" translate="no">${String(enabledCount)}</strong></div>` +
        `<div class="temp-stat"><span class="temp-stat-label">Customer apps</span><strong class="temp-stat-value" translate="no">${String(customerAppCount)}</strong></div>` +
        `<div class="temp-stat"><span class="temp-stat-label">Org enrollments</span><strong class="temp-stat-value" translate="no">${String(totalOrgsEnabled)}</strong></div>` +
        '</div>'
      : '';
  return adminPage(
    'services',
    'Services',
    serviceStats +
      '<section class="section section-first" aria-labelledby="services-h">' +
      `<h2 id="services-h">Services <span class="count">${String(params.services.length)}</span></h2>` +
      '<p class="section-text">Every 2earl service is defined here, not in login’s code: its address, scopes, permissions and roles. A service is then turned on for each organization that uses it, on the organization’s page under Organizations. Disabling a service stops it for everyone at once and keeps what organizations set up.</p>' +
      rows +
      '<details class="panel service-edit-panel"><summary class="panel-summary"><span>Register a new service</span></summary><div class="panel-body">' +
      '<form method="post" action="/admin/services" class="stack-form service-form">' +
      '<input type="hidden" name="action" value="register">' +
      serviceFields(null) +
      '<div class="action-row"><button class="button primary" type="submit">Register service</button></div></form></div></details>' +
      '</section>',
    params,
    {
      lead: 'The catalog of 2earl services: resources, consent scopes, permissions and roles.',
    },
  );
}

/** The hint under a field: its unit, default and bounds, as one sentence. */
function settingHint(unit: Unit, def: number, min: number, max: number): string {
  const range = `Default ${String(def)}, from ${String(min)} to ${String(max)}.`;
  switch (unit) {
    case 'minutes':
      return `In minutes. ${range}`;
    case 'hours':
      return `In hours. ${range}`;
    case 'days':
      return `In days. ${range}`;
    default:
      return range;
  }
}

export interface AdminSetting {
  key: SettingKey;
  value: number;
  /** The owner changed it; otherwise the default holds. */
  set: boolean;
}

export interface AdminTextSetting {
  key: TextKey;
  value: string;
  set: boolean;
}

/** A words-and-addresses field (DESIGN §4.44). */
function textField(s: AdminTextSetting, can: boolean): string {
  const item = TEXT_ITEMS[s.key] as (typeof TEXT_ITEMS)[TextKey] & {
    optional?: boolean;
    hint?: string;
    choices?: readonly string[];
  };
  const name = escapeHtml(`t.${s.key}`);
  const state = s.set ? chip('Changed', 'brand') : '';
  const off = can ? '' : ' disabled';
  const hint = item.hint
    ? item.hint
    : item.kind === 'url'
      ? item.optional
        ? 'An https address. {locale} is replaced by the page’s language. Empty hides the link.'
        : 'An https address.'
      : '';
  let control: string;
  if (item.kind === 'list') {
    control = `<textarea name="${name}" rows="3" spellcheck="false"${off}>${escapeHtml(s.value)}</textarea>`;
  } else if (item.kind === 'choice') {
    control =
      `<select name="${name}"${off}>` +
      (item.choices ?? [])
        .map(
          (c) =>
            `<option value="${escapeHtml(c)}"${c === s.value ? ' selected' : ''}>${escapeHtml(c)}</option>`,
        )
        .join('') +
      '</select>';
  } else {
    const type = item.kind === 'url' ? 'url' : item.kind === 'email' ? 'email' : 'text';
    control = `<input name="${name}" type="${type}" maxlength="${String(item.max)}"${item.optional ? '' : ' required'} spellcheck="false" value="${escapeHtml(s.value)}"${off}>`;
  }
  return (
    `<label class="field"><span>${escapeHtml(item.label)}${state}</span>${control}` +
    (hint ? `<span class="hint">${escapeHtml(hint)}</span>` : '') +
    '</label>'
  );
}

/** /admin/settings: the limits and lifetimes the owner changes without a deploy (§4.39). */
export function adminSettingsPage(
  params: AdminView & {
    settings: AdminSetting[];
    texts?: AdminTextSetting[];
    /** Whether Turnstile's secret key is set (DESIGN §4.46). Never the key itself. */
    captchaSecret?: boolean;
  },
): string {
  const can = staffCan.manageStaff(params.role);
  const groupIds = Object.keys(GROUPS) as GroupId[];
  const navLinks: string[] = [];
  const groups = groupIds
    .map((groupId) => {
      const group = GROUPS[groupId];
      const texts = (params.texts ?? [])
        .filter((s) => TEXT_ITEMS[s.key].group === groupId)
        .map((s) => textField(s, can))
        .join('');
      // The captcha's secret key: written here, never shown (DESIGN §4.46).
      const secret =
        groupId === 'captcha'
          ? '<label class="field"><span>Turnstile secret key' +
            (params.captchaSecret ? chip('Set', 'good') : chip('Not set', 'alert')) +
            '</span>' +
            `<input name="captcha_secret" type="password" autocomplete="off" spellcheck="false" maxlength="200"${can ? '' : ' disabled'}>` +
            '<span class="hint">Leave empty to keep it. It is stored encrypted and never shown again.</span></label>' +
            (params.captchaSecret
              ? `<label class="confirm"><input type="checkbox" name="captcha_secret_clear" value="1"${can ? '' : ' disabled'}><span>Remove the secret key: no form asks for a captcha until a new one is set.</span></label>`
              : '')
          : '';
      const fields =
        texts +
        secret +
        params.settings
          .filter((s) => ITEMS[s.key].group === groupId)
          .map((s) => {
            const item = ITEMS[s.key];
            const name = `v.${s.key}`;
            const state = s.set ? chip('Changed', 'brand') : '';
            if (item.unit === 'flag') {
              return (
                `<label class="field"><span>${escapeHtml(item.label)}${state}</span>` +
                `<select name="${escapeHtml(name)}"${can ? '' : ' disabled'}>` +
                `<option value="1"${s.value === 1 ? ' selected' : ''}>On</option>` +
                `<option value="0"${s.value === 1 ? '' : ' selected'}>Off</option>` +
                '</select></label>'
              );
            }
            return (
              `<label class="field"><span>${escapeHtml(item.label)}${state}</span>` +
              `<input name="${escapeHtml(name)}" type="number" inputmode="numeric" required min="${String(item.min)}" max="${String(item.max)}" step="1" value="${String(s.value)}"${can ? '' : ' disabled'}>` +
              `<span class="hint">${settingHint(item.unit, item.default, item.min, item.max)}</span></label>`
            );
          })
          .join('');
      if (!fields) return '';
      const changedCount =
        (params.texts ?? []).filter((s) => TEXT_ITEMS[s.key].group === groupId && s.set).length +
        params.settings.filter((s) => ITEMS[s.key].group === groupId && s.set).length;
      navLinks.push(`<a href="#set-${groupId}">${escapeHtml(group.name)}</a>`);
      return (
        `<section class="section" aria-labelledby="set-${groupId}"><h2 id="set-${groupId}">${escapeHtml(group.name)}${changedCount > 0 ? chip(`${String(changedCount)} changed`, 'brand') : ''}</h2>` +
        `<p class="section-text">${escapeHtml(group.about)}</p>` +
        '<form method="post" action="/admin/settings" class="stack-form settings-form">' +
        `<input type="hidden" name="group" value="${groupId}">` +
        `<div class="settings-grid">${fields}</div>` +
        (can
          ? '<div class="row-actions"><button class="button primary" type="submit" name="action" value="save">Save</button>' +
            '<details class="confirm-delete inline-confirm"><summary>Reset group…</summary>' +
            '<button class="button secondary small" type="submit" name="action" value="reset" formnovalidate>Back to defaults</button></details></div>'
          : '') +
        '</form></section>'
      );
    })
    .join('');
  const jump =
    navLinks.length > 1
      ? `<nav class="jump-nav" aria-label="On this page">${navLinks.join('')}</nav>`
      : '';
  return adminPage('settings', 'Settings', jump + groups, params, {
    lead: 'Names, links, limits and lifetimes for the whole service. A change counts from the next request; no deploy.',
  });
}

// ---- Deletions (DESIGN §4.45) --------------------------------------------------------------------

const KIND_LABEL: Record<DeletionRow['kind'], string> = {
  user: 'Account',
  organization: 'Organization',
  service: 'Service',
  client: 'App',
};

const REASON_LABEL: Record<DeletionRow['reason'], string> = {
  self: 'By its person',
  staff: 'By staff',
  organization: 'By its organization',
  directory: 'By the directory',
  temporary_expired: 'Temporary account expired',
  api: 'Through the API',
  owner_left: 'Its only owner left',
  owner: 'By its owner',
};

const STATE_CHIP: Record<DeletionRow['state'], [string, 'good' | 'wait' | 'alert' | 'muted']> = {
  scheduled: ['Scheduled', 'wait'],
  running: ['Running', 'wait'],
  done: ['Done', 'good'],
  failed: ['Failed', 'alert'],
  cancelled: ['Restored', 'muted'],
};

/** /admin/deletions: every deletion, while it runs and after, and notices services still owe. */
export function adminDeletionsPage(
  params: AdminView & {
    deletions: DeletionRow[];
    pending: PendingNotices[];
    maxAttempts: number;
    filter: { state: string | null; kind: string | null };
  },
): string {
  const canManage = staffCan.manageOrgs(params.role);
  const filterLink = (label: string, state: string | null, kind: string | null) => {
    const q = [state ? `state=${state}` : '', kind ? `kind=${kind}` : ''].filter(Boolean).join('&');
    const current = params.filter.state === state && params.filter.kind === kind;
    return `<a class="filter${current ? ' current' : ''}" href="/admin/deletions${q ? `?${q}` : ''}"${current ? ' aria-current="true"' : ''}>${escapeHtml(label)}</a>`;
  };
  const filters =
    '<nav class="filters" aria-label="Show">' +
    filterLink('All', null, null) +
    filterLink('Open', 'scheduled', null) +
    filterLink('Failed', 'failed', null) +
    filterLink('Accounts', null, 'user') +
    filterLink('Organizations', null, 'organization') +
    filterLink('Services', null, 'service') +
    filterLink('Apps', null, 'client') +
    '</nav>';
  const rows = params.deletions
    .map((d) => {
      const [state, tone] = STATE_CHIP[d.state];
      const name =
        d.kind === 'user'
          ? d.state === 'done'
            ? 'Deleted account'
            : 'Account being deleted'
          : (d.subjectLabel ?? d.subjectId);
      const link =
        d.kind === 'organization' && d.state === 'scheduled'
          ? `<a href="/admin/orgs/${escapeHtml(d.subjectId)}">${escapeHtml(name)}</a>`
          : d.kind === 'user' && d.state !== 'done'
            ? `<a href="/admin/users/${escapeHtml(d.subjectId)}">${escapeHtml(name)}</a>`
            : escapeHtml(name);
      const actions =
        canManage && d.kind === 'organization' && d.state === 'scheduled'
          ? actionForm('/admin/orgs', { action: 'restore', org: d.subjectId }, 'Restore')
          : canManage && d.state === 'failed' && d.attempts >= params.maxAttempts
            ? actionForm('/admin/deletions', { action: 'retry', id: d.id }, 'Try again')
            : '';
      return (
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${link}${chip(KIND_LABEL[d.kind], 'muted')}${chip(state, tone)}</p>` +
        facts([
          REASON_LABEL[d.reason],
          `Asked ${dateTime(d.requestedAt)}`,
          d.purgeAfter && d.state === 'scheduled'
            ? `Data deleted on ${dateTime(d.purgeAfter)}`
            : null,
          d.finishedAt ? `Finished ${dateTime(d.finishedAt)}` : null,
          d.state === 'failed' || d.state === 'running'
            ? `Step: ${d.step ?? '–'} · tries: ${String(d.attempts)}`
            : null,
          d.lastError ? `Last error: ${d.lastError}` : null,
        ]) +
        `</div>${actions ? `<div class="row-actions">${actions}</div>` : ''}</li>`
      );
    })
    .join('');
  const notices = params.pending
    .map(
      (p) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(p.name)}${p.dead > 0 ? chip(`${String(p.dead)} given up`, 'alert') : ''}</p>` +
        facts([
          `${String(p.count)} waiting`,
          `Oldest ${dateTime(p.oldest)}`,
          p.attempts > 0 ? `Tries: ${String(p.attempts)}` : null,
          p.lastError ? `Last error: ${p.lastError}` : null,
        ]) +
        '</div>' +
        (canManage && p.dead > 0
          ? `<div class="row-actions">${actionForm('/admin/deletions', { action: 'retry_notices', service: p.service }, 'Send again')}</div>`
          : '') +
        '</li>',
    )
    .join('');
  const activeDeletions = params.deletions.filter(
    (d) => d.state === 'scheduled' || d.state === 'running',
  ).length;
  const failedDeletions = params.deletions.filter((d) => d.state === 'failed').length;
  const pendingNoticeCount = params.pending.reduce((sum, p) => sum + p.count, 0);
  const deletionStats =
    '<div class="temp-stats">' +
    `<div class="temp-stat"><span class="temp-stat-label">Shown</span><strong class="temp-stat-value" translate="no">${String(params.deletions.length)}</strong></div>` +
    `<div class="temp-stat"><span class="temp-stat-label">Scheduled / running</span><strong class="temp-stat-value" translate="no">${String(activeDeletions)}</strong></div>` +
    `<div class="temp-stat${failedDeletions > 0 ? ' is-warn' : ''}"><span class="temp-stat-label">Failed</span><strong class="temp-stat-value" translate="no">${String(failedDeletions)}</strong></div>` +
    `<div class="temp-stat${pendingNoticeCount > 0 ? ' is-warn' : ''}"><span class="temp-stat-label">Pending notices</span><strong class="temp-stat-value" translate="no">${String(pendingNoticeCount)}</strong></div>` +
    '</div>';
  return adminPage(
    'deletions',
    'Deletions',
    deletionStats +
      filters +
      '<section class="section" aria-labelledby="del-heading">' +
      '<h2 id="del-heading">Deletions</h2>' +
      '<p class="section-text">Access is taken away first, then the data. A step that fails is tried again on its own every 15 minutes; after eight tries it waits here.</p>' +
      (rows ? `<ul class="admin-list">${rows}</ul>` : '<p class="empty">No deletions.</p>') +
      '</section>' +
      '<section class="section" aria-labelledby="notice-heading">' +
      '<h2 id="notice-heading">Notices services still owe</h2>' +
      '<p class="section-text">Each service is told to delete its data. Failures are tried again, less often each time; after two weeks a notice is given up until someone sends it again.</p>' +
      (notices
        ? `<ul class="admin-list">${notices}</ul>`
        : '<p class="empty">Every service has been told.</p>') +
      '</section>',
    params,
    {
      lead: 'Accounts, organizations, services and apps being deleted, and what is left to do.',
    },
  );
}

// ---- Temporary users (DESIGN §4.47) -------------------------------------------------------------

const PURPOSE_LABEL: Record<TemporaryPurpose, string> = {
  review: 'App review',
  demo: 'Demo',
  pilot: 'Pilot',
  support: 'Support',
  other: 'Other',
};

/** /admin/temporary: accounts made for a while, with a generated address and password. */
export function adminTemporaryPage(
  params: AdminView & {
    users: TemporaryUser[];
    orgs: { id: string; name: string }[];
    supportTickets?: {
      id: string;
      orgId: string;
      orgName: string;
      service: string;
      reason: string;
      grantedBy: string | null;
      createdAt: number;
      expiresAt: number;
    }[];
    domain: string;
    defaultDays: number;
    maxDays: number;
    now: number;
    /** Just made, or a new password: shown once. */
    made?: { email: string; password: string; expiresAt: number } | null;
    /** Pre-filled from an open support ticket or link. */
    prefill?: { org?: string; purpose?: TemporaryPurpose; label?: string };
  },
): string {
  const can = staffCan.manageUsers(params.role);
  const soon = params.now + 7 * 86_400;
  const expiringCount = params.users.filter((u) => u.expiresAt <= soon).length;
  const unusedCount = params.users.filter((u) => !u.lastLoginAt).length;
  const stats =
    params.users.length > 0
      ? '<div class="temp-stats">' +
        `<div class="temp-stat"><span class="temp-stat-label">Total</span><strong class="temp-stat-value" translate="no">${String(params.users.length)}</strong></div>` +
        `<div class="temp-stat${expiringCount > 0 ? ' is-warn' : ''}"><span class="temp-stat-label">Expires soon</span><strong class="temp-stat-value" translate="no">${String(expiringCount)}</strong></div>` +
        `<div class="temp-stat"><span class="temp-stat-label">Never signed in</span><strong class="temp-stat-value" translate="no">${String(unusedCount)}</strong></div>` +
        '</div>'
      : '';
  const rows = params.users
    .map((u, idx) => {
      const isExpiring = u.expiresAt <= soon;
      const emailId = `temp-email-${String(idx)}`;
      const chips =
        (u.status === 'suspended' ? chip('Suspended', 'alert') : '') +
        (isExpiring ? chip('Expires soon', 'wait') : '') +
        (u.mfaExempt ? chip('No second factor', 'muted') : '') +
        (u.captchaExempt ? chip('No captcha', 'muted') : '');
      return (
        `<li class="admin-row temp-row${isExpiring ? ' is-expiring' : ''}"><div class="app-main">` +
        `<p class="app-name"><a href="/admin/users/${escapeHtml(u.userId)}">${escapeHtml(u.label)}</a>${chip(PURPOSE_LABEL[u.purpose], 'brand')}${chips}</p>` +
        `<div class="temp-email-row"><code id="${emailId}" translate="no">${escapeHtml(u.email)}</code><button class="button secondary small temp-copy" type="button" data-copy="${emailId}" hidden>Copy</button></div>` +
        facts([
          `Expires ${dateTime(u.expiresAt)} UTC`,
          u.lastLoginAt ? `Last sign-in ${dateTime(u.lastLoginAt)} UTC` : 'Never signed in',
          u.orgs.length ? `In ${u.orgs.map(escapeHtml).join(', ')}` : null,
          `Made ${formatDate(u.createdAt)}`,
        ]) +
        '</div>' +
        (can
          ? '<div class="row-actions temp-actions">' +
            actionForm('/admin/temporary', { action: 'reset', user: u.userId }, 'New password') +
            '<form method="post" action="/admin/temporary" class="inline-form extend-form">' +
            '<input type="hidden" name="action" value="extend">' +
            `<input type="hidden" name="user" value="${escapeHtml(u.userId)}">` +
            `<label class="field compact"><span class="visually-hidden">Days from now</span><input name="days" type="number" min="1" max="${String(params.maxDays)}" value="${String(params.defaultDays)}" required></label>` +
            '<button class="button secondary small" type="submit">Extend</button></form>' +
            '<details class="confirm-delete inline-confirm"><summary>Delete…</summary>' +
            '<p class="section-text">This deletes the account and its data across services.</p>' +
            actionForm(
              '/admin/temporary',
              { action: 'delete', user: u.userId },
              'Delete permanently',
              'danger',
            ) +
            '</details>' +
            '</div>'
          : '') +
        '</li>'
      );
    })
    .join('');
  const made = params.made
    ? '<div class="secret-once temp-credentials" role="status">' +
      '<p class="section-text">Copy these now: the password isn’t shown again. Nothing is emailed: the address has no mailbox.</p>' +
      '<div class="temp-cred-grid">' +
      '<div class="temp-cred-row"><span class="temp-cred-label">Address</span><code id="temp-made-email" class="secret" translate="no">' +
      escapeHtml(params.made.email) +
      '</code><button class="button secondary small" type="button" data-copy="temp-made-email" hidden>Copy</button></div>' +
      '<div class="temp-cred-row"><span class="temp-cred-label">Password</span><code id="temp-made-password" class="secret" translate="no">' +
      escapeHtml(params.made.password) +
      '</code><button class="button secondary small" type="button" data-copy="temp-made-password" hidden>Copy</button></div>' +
      '</div>' +
      `<p class="hint">Sign in at <a href="/login/password" translate="no">/login/password</a>. Expires ${dateTime(params.made.expiresAt)} UTC.</p></div>`
    : '';
  const prefill = params.prefill;
  const orgOptions =
    '<option value="">No organization</option>' +
    params.orgs
      .map(
        (o) =>
          `<option value="${escapeHtml(o.id)}"${prefill?.org === o.id ? ' selected' : ''}>${escapeHtml(o.name)}</option>`,
      )
      .join('');
  const openCreate = params.users.length === 0 || Boolean(params.error) || Boolean(prefill);
  const form = can
    ? `<details id="temp-create" class="panel temp-create"${openCreate ? ' open' : ''}><summary class="panel-summary"><span>New temporary user</span></summary><div class="panel-body">` +
      '<form method="post" action="/admin/temporary" class="stack-form">' +
      '<input type="hidden" name="action" value="create">' +
      '<div class="field-row">' +
      `<label class="field"><span>Who it’s for</span><input name="label" type="text" required maxlength="80" autocomplete="off" placeholder="e.g. OpenAI review" value="${escapeHtml(prefill?.label ?? '')}"></label>` +
      '<label class="field"><span>Purpose</span><select name="purpose">' +
      (Object.keys(PURPOSE_LABEL) as TemporaryPurpose[])
        .map(
          (p) =>
            `<option value="${p}"${prefill?.purpose === p ? ' selected' : ''}>${escapeHtml(PURPOSE_LABEL[p])}</option>`,
        )
        .join('') +
      '</select></label>' +
      '</div>' +
      '<div class="field-row">' +
      `<label class="field"><span>Days until it is deleted</span><input name="days" type="number" min="1" max="${String(params.maxDays)}" value="${String(params.defaultDays)}" required></label>` +
      `<label class="field"><span>Organization</span><select name="org">${orgOptions}</select><span class="hint">It joins as a member, to see what members see.</span></label>` +
      '</div>' +
      '<div class="temp-options">' +
      '<label class="confirm temp-option"><input type="checkbox" name="mfa_exempt" value="1" checked><span>Signs in with the password alone (app directories’ reviewers can’t use a second factor)</span></label>' +
      '<label class="confirm temp-option"><input type="checkbox" name="captcha_exempt" value="1"><span>Isn’t asked for a captcha (automated reviews)</span></label>' +
      '</div>' +
      `<p class="hint temp-domain-note">Its address will be at <code>${escapeHtml(params.domain)}</code>, such as <code>${escapeHtml(`calm-otter-42@${params.domain}`)}</code>. No mailbox is needed: login never sends mail there.</p>` +
      '<div class="temp-form-actions"><button class="button primary" type="submit">Make temporary user</button></div></form></div></details>'
    : '';
  const tickets = params.supportTickets ?? [];
  const supportTicketsSection =
    tickets.length > 0
      ? '<section class="section" aria-labelledby="temp-support-heading">' +
        `<h2 id="temp-support-heading">Open help requests <span class="count">${String(tickets.length)}</span></h2>` +
        '<p class="section-text">Organizations that let 2earl staff in to help. Create a temporary user for the organization if you need to sign in and assist them.</p>' +
        `<ul class="admin-list">${tickets
          .map((t) => {
            const href = `/admin/temporary?org=${encodeURIComponent(t.orgId)}&purpose=support&label=${encodeURIComponent(`Support: ${t.orgName}`)}#temp-create`;
            return (
              '<li class="admin-row"><div class="app-main">' +
              `<p class="app-name"><a href="/admin/orgs/${escapeHtml(t.orgId)}">${escapeHtml(t.orgName)}</a>${chip(t.service, 'brand')} <code translate="no">${escapeHtml(t.id)}</code></p>` +
              `<p class="app-sub">${escapeHtml(t.reason)}</p>` +
              facts([
                `Expires ${dateTime(t.expiresAt)} UTC`,
                t.grantedBy ? escapeHtml(t.grantedBy) : null,
                `Made ${formatDate(t.createdAt)}`,
              ]) +
              '</div>' +
              (can
                ? `<div class="row-actions"><a class="button primary small" href="${href}">Make temporary user</a></div>`
                : '') +
              '</li>'
            );
          })
          .join('')}</ul></section>`
      : '';
  return adminPage(
    'temporary',
    'Temporary users',
    made +
      stats +
      supportTicketsSection +
      '<section class="section" aria-labelledby="temp-list">' +
      `<h2 id="temp-list">Temporary users <span class="count">${String(params.users.length)}</span></h2>` +
      (rows ? `<ul class="admin-list">${rows}</ul>` : '<p class="empty">No temporary users.</p>') +
      form +
      '</section>',
    params,
    {
      lead: 'Accounts for an app directory’s reviewers, a demo or a pilot: a generated address and password, deleted with their data when they expire.',
    },
  );
}

// ---- Platform API keys (DESIGN §4.49) -----------------------------------------------------------

/** /admin/api-keys: keys for the platform API, made by the owner. */
export function adminApiKeysPage(
  params: AdminView & {
    keys: PlatformKey[];
    now: number;
    issuer: string;
    made?: { name: string; key: string } | null;
  },
): string {
  const rows = params.keys
    .map(
      (k) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(k.name)}${chip(k.role === 'admin' ? 'Admin' : 'Support', 'brand')}${k.expiresAt !== null && k.expiresAt <= params.now ? chip('Expired', 'alert') : ''}</p>` +
        facts([
          `Made ${formatDate(k.createdAt)}`,
          k.expiresAt ? `Expires ${formatDate(k.expiresAt)}` : 'Doesn’t expire',
          k.lastUsedAt ? `Last used ${dateTime(k.lastUsedAt)} UTC` : 'Never used',
        ]) +
        '</div><div class="row-actions">' +
        actionForm('/admin/api-keys', { action: 'revoke', id: k.id }, 'Revoke', 'danger') +
        '</div></li>',
    )
    .join('');
  return adminPage(
    'apikeys',
    'Platform API',
    (params.made
      ? '<div class="secret-once" role="status"><p class="section-text">Copy the key now: it isn’t shown again.</p>' +
        `<p><span id="api-key-new" translate="no"><code class="secret">${escapeHtml(params.made.key)}</code></span> <button class="button secondary small temp-copy" type="button" data-copy="api-key-new" hidden>Copy</button></p></div>`
      : '') +
      '<section class="section" aria-labelledby="key-list">' +
      `<h2 id="key-list">Keys <span class="count">${String(params.keys.length)}</span></h2>` +
      (rows ? `<ul class="admin-list">${rows}</ul>` : '<p class="empty">No keys.</p>') +
      '<details class="panel api-key-panel"><summary class="panel-summary"><span>New key</span></summary><div class="panel-body">' +
      '<form method="post" action="/admin/api-keys" class="stack-form">' +
      '<input type="hidden" name="action" value="create">' +
      '<div class="field-row">' +
      '<label class="field"><span>Name</span><input name="name" type="text" required maxlength="80" autocomplete="off" placeholder="e.g. Support desk sync"></label>' +
      '<label class="field"><span>Days until it expires</span><input name="days" type="number" min="1" max="730" placeholder="Never"></label>' +
      '</div>' +
      '<label class="field"><span>Role</span><select name="role"><option value="support">Support: read, and sign people out</option><option value="admin">Admin: users, organizations, sign-up, apps</option></select></label>' +
      '<div class="action-row"><button class="button primary" type="submit">Make key</button></div></form></div></details>' +
      `<p class="hint">Base URL <code>${escapeHtml(params.issuer)}/api/v1/admin</code>, with <code>Authorization: Bearer</code> and the key. The reference is at <a href="/docs/api">/docs/api</a>, the OpenAPI document at <a href="/docs/openapi.json">/docs/openapi.json</a>.</p>` +
      '</section>',
    params,
    {
      lead: 'Keys for scripts that do what staff do here. A key acts with its role, never on the owner or staff, and never changes settings or staff.',
    },
  );
}
