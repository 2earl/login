import { serviceName } from './customers';
import { icon, type IconName } from './icons';
import { ZONES } from './authz/conditions';
import type { ServiceAccountView } from './service-accounts';
import { serviceAccountsSection } from './service-account-pages';
import type { CustomRole } from './authz/store';
import {
  ORG_NAME_MAX,
  ROLE_LABEL,
  canInvite,
  canManageOrganization,
  canRemove,
  canSeeActivity,
  canSetRole,
  type Member,
  type OpenInvitation,
  type OrgRole,
  type OrgSummary,
  type Organization,
  type InvitationView,
} from './orgs';
import { challengeRecordName, type OrgDomain } from './org-domains';
import {
  MAX_RANGES,
  POLICY_METHODS,
  SESSION_HOURS,
  isDefaultPolicy,
  type OrgPolicy,
  type PolicyMethod,
} from './org-policy';
import { emptyState, escapeHtml, formatDate, formatDateTime, page } from './pages';
import type { ScimTokenInfo } from './scim';
import type { GroupSummary } from './scim-groups';
import { STREAM_CATEGORIES, type AuditStream, type StreamCategory } from './org-audit';
import { type ApiKeyInfo } from './org-api';
import { dateValue } from './sso-upkeep';
import { setting } from './config';

/** The organization roles a default is for, as the page names them. */
const DEFAULT_BASE: Record<string, string> = {
  owner: 'Owners',
  admin: 'Admins',
  member: 'Members',
  auditor: 'Auditors',
};

/** Server-rendered pages for organizations (DESIGN §4.14). Every value is escaped. */

const ROLE_HELP: Record<OrgRole, string> = {
  owner: 'Owners can do everything, including renaming and deleting the organization.',
  admin: 'Admins can invite people, remove members and admins, and change their roles.',
  auditor:
    'Auditors see the members and the activity, and can download it, but can’t change anything.',
  member: 'Members can see who else is in the organization.',
};

function firstLetter(text: string | null): string {
  return (Array.from((text ?? '?').trim())[0] ?? '?').toUpperCase();
}

export function hidden(fields: Record<string, string>): string {
  return Object.entries(fields)
    .map(([k, v]) => `<input type="hidden" name="${k}" value="${escapeHtml(v)}">`)
    .join('');
}

export function flash(params: { notice?: string | undefined; error?: string | undefined }): string {
  return (
    (params.notice ? `<p class="notice" role="status">${escapeHtml(params.notice)}</p>` : '') +
    (params.error ? `<p class="warning" role="alert">${escapeHtml(params.error)}</p>` : '')
  );
}

export type OrgTab = 'members' | 'activity' | 'access' | 'iam' | 'directory' | 'settings';

/** The organization's name, your role, and its tabs: the same on each of its pages. */
export function orgHeader(org: Organization, role: OrgRole, tab: OrgTab): string {
  const base = `/orgs/${escapeHtml(org.id)}`;
  const tabs: [OrgTab, string, string, boolean, IconName][] = [
    ['members', 'Members', base, true, 'users'],
    ['activity', 'Activity', `${base}/activity`, canSeeActivity(role), 'activity'],
    ['access', 'Roles in apps', `${base}/access`, true, 'lock'],
    ['iam', 'IAM policies', `${base}/iam`, role === 'owner', 'lock'],
    ['directory', 'Domains & SSO', `${base}/directory`, role === 'owner', 'globe'],
    ['settings', 'Settings', `${base}/settings`, true, 'sliders'],
  ];
  return (
    '<header class="org-head">' +
    '<p class="crumb"><a href="/account/orgs">Organizations</a></p>' +
    `<div class="org-title"><span class="avatar avatar-square org-avatar" aria-hidden="true">${escapeHtml(firstLetter(org.name))}</span><div class="org-title-body"><div class="org-title-line"><h1>${escapeHtml(org.name)}</h1><span class="role-badge role-${role}">${escapeHtml(ROLE_LABEL[role])}</span>` +
    (org.team
      ? `<span class="tag tag-muted">${escapeHtml(serviceName(org.team))} app team</span>`
      : '') +
    `</div><div class="org-id-bar"><span class="org-id-label">Organization ID</span><code id="org-id-code" translate="no">${escapeHtml(org.id)}</code><button class="button secondary small org-id-copy" type="button" data-copy="org-id-code" hidden>Copy</button></div></div></div>` +
    (org.status === 'active'
      ? ''
      : '<p class="warning" role="alert">This organization is suspended by 2earl. Nothing in it can be changed, and 2earl services don’t see it. Write to us through the contact form on 2earl.com if you think that’s a mistake.</p>') +
    '<nav class="tabs" aria-label="Organization">' +
    tabs
      .filter(([, , , shown]) => shown)
      .map(
        ([key, label, href, , iconName]) =>
          `<a href="${href}"${key === tab ? ' aria-current="page"' : ''}>${icon(iconName)}<span>${escapeHtml(label)}</span></a>`,
      )
      .join('') +
    '</nav></header>'
  );
}

/** The account page's list of the account's organizations. */
/** An organization the account is invited to set up (DESIGN §4.30). */
export interface SetupOffer {
  id: string;
  orgName: string | null;
  expiresAt: number;
}

/**
 * One organization per row, the whole row a link: its name and your role, and what tells it
 * apart from another of the same name (members, when it was made, its verified domains, the
 * 2earl services it uses, its sign-in rules, the end of its ID).
 */
export function orgRows(orgs: OrgSummary[], limit = orgs.length): string {
  const key = (name: string) => name.trim().toLocaleLowerCase('tr-TR');
  const counts = new Map<string, number>();
  for (const o of orgs) counts.set(key(o.name), (counts.get(key(o.name)) ?? 0) + 1);
  return orgs
    .slice(0, limit)
    .map((o) => {
      const twin = (counts.get(key(o.name)) ?? 0) > 1;
      const meta = [
        `<span>${String(o.members)} ${o.members === 1 ? 'member' : 'members'}</span>`,
        o.createdAt
          ? `<span>Created <time translate="no">${formatDate(o.createdAt)}</time></span>`
          : '',
        o.joinedAt
          ? `<span>You joined <time translate="no">${formatDate(o.joinedAt)}</time></span>`
          : '',
      ].filter(Boolean);
      const facts = [
        ...(o.kind === 'internal' && o.internalService
          ? [
              `<span class="tag tag-muted">2earl team · <span translate="no">${escapeHtml(serviceName(o.internalService))}</span></span>`,
            ]
          : []),
        ...(o.domains ?? [])
          .slice(0, 3)
          .map((d) => `<span class="tag" translate="no">${escapeHtml(d)}</span>`),
        ...((o.domains ?? []).length > 3
          ? [
              `<span class="tag tag-muted" translate="no">+${String((o.domains ?? []).length - 3)}</span>`,
            ]
          : []),
        ...(o.services ?? []).map(
          (svc) =>
            `<span class="tag tag-good" translate="no">${escapeHtml(serviceName(svc))}</span>`,
        ),
        o.requireFactor ? '<span class="tag tag-muted">Two-step sign-in required</span>' : '',
        o.sso ? '<span class="tag tag-muted">Single sign-on</span>' : '',
      ].filter(Boolean);
      const id = `<span class="org-id${twin ? ' org-id-twin' : ''}" title="${escapeHtml(o.id)}" translate="no">ID <code>…${escapeHtml(o.id.slice(-6))}</code></span>`;
      return (
        `<li><a class="org-row" href="/orgs/${escapeHtml(o.id)}">` +
        `<span class="avatar avatar-sm avatar-square" aria-hidden="true">${escapeHtml(firstLetter(o.name))}</span>` +
        `<span class="org-row-main"><span class="person-name"><span translate="no">${escapeHtml(o.name)}</span>` +
        (o.status === 'suspended' ? ' <span class="tag tag-alert">Suspended</span>' : '') +
        ` ${id}</span>` +
        `<span class="person-meta">${meta.join(' · ')}</span>` +
        (facts.length ? `<span class="org-facts">${facts.join('')}</span>` : '') +
        '</span>' +
        `<span class="role-badge role-${o.role}">${escapeHtml(ROLE_LABEL[o.role])}</span>` +
        '</a></li>'
      );
    })
    .join('');
}

/** Whether some of these organizations share a name. */
export const hasTwins = (orgs: OrgSummary[]): boolean =>
  new Set(orgs.map((o) => o.name.trim().toLocaleLowerCase('tr-TR'))).size < orgs.length;

export function organizationsSection(
  orgs: OrgSummary[],
  options: { canCreate?: boolean; setup?: SetupOffer[] } = {},
): string {
  const setup = (options.setup ?? [])
    .map(
      (s) =>
        '<li class="setup-offer"><div><p class="person-name">' +
        (s.orgName ? `Set up “${escapeHtml(s.orgName)}”` : 'Set up your organization') +
        `</p><p class="person-meta">2earl invited you. The invitation works until ${formatDate(s.expiresAt)}.</p></div>` +
        `<a class="button primary small" href="/orgs/setup/${escapeHtml(s.id)}">Set up</a></li>`,
    )
    .join('');
  const items = orgRows(orgs);
  return (
    (setup
      ? '<section class="section section-first" aria-labelledby="setup-heading">' +
        '<h2 id="setup-heading">Waiting for you</h2>' +
        `<ul class="setup-offers">${setup}</ul></section>`
      : '') +
    '<section class="card" aria-labelledby="your-orgs-heading">' +
    `<header class="card-head"><div><h2 id="your-orgs-heading">Your organizations <span class="count">${String(orgs.length)}</span></h2></div>` +
    (options.canCreate && orgs.length > 0
      ? '<a class="button primary small" href="/orgs/new">Create an organization</a>'
      : '') +
    '</header>' +
    (orgs.length > 0
      ? (hasTwins(orgs)
          ? '<p class="card-note">Some of your organizations have the same name. Tell them apart by their ID, domains, services and the date they were created.</p>'
          : '') + `<ul class="people card-list">${items}</ul>`
      : `<div class="card-body">${emptyState(
          'building',
          'You’re not in an organization yet',
          options.canCreate
            ? 'Create one, or invite someone to set one up from the admin pages.'
            : 'Accept an invitation someone sends you. Organizations are set up by invitation from 2earl.',
          options.canCreate
            ? '<a class="button primary" href="/orgs/new">Create an organization</a>'
            : '',
        )}</div>`) +
    '</section>'
  );
}

/** For accounts that may not create organizations (DESIGN §4.30). */
export function orgCreationClosedPage(): string {
  return page(
    'Organizations are set up by invitation',
    '<p class="crumb"><a href="/account/orgs">Organizations</a></p>' +
      '<h1>Organizations are set up by invitation</h1>' +
      '<p class="lede">2earl invites the person who will run an organization. They get an email, sign in with that address and name the organization; they then add the admins and members.</p>' +
      '<p class="section-text">To set one up for your company, write to us through the contact form on 2earl.com. To join an organization that exists, ask one of its owners or admins to invite you.</p>' +
      '<div class="consent-actions"><a class="button secondary" href="/account/orgs">Back to your organizations</a></div>',
  );
}

/** Setting up an organization from 2earl's invitation (DESIGN §4.30). */
export function orgSetupPage(params: {
  id: string;
  email: string;
  suggested: string | null;
  expiresAt: number;
  signedInAs: string | null;
  wrongAddress?: boolean;
  name?: string;
  error?: string;
}): string {
  const action = `/orgs/setup/${escapeHtml(params.id)}`;
  const value = params.name ?? params.suggested ?? '';
  return page(
    'Set up your organization',
    '<h1>Set up your organization</h1>' +
      `<p class="lede">2earl invited ${escapeHtml(params.email)} to set up an organization. You’ll be its owner: you add the admins who help you run it, and everyone else, and connect your company’s sign-in and directory when you’re ready.</p>` +
      (params.wrongAddress
        ? `<p class="warning" role="alert">You’re signed in as ${escapeHtml(params.signedInAs ?? 'another account')}, which doesn’t sign in with ${escapeHtml(params.email)}. Sign in with the account that uses that address, or add the address to this account first.</p>` +
          '<div class="consent-actions">' +
          '<a class="button secondary" href="/account/methods/email">Add an email address</a>' +
          '<form method="post" action="/logout"><button class="button secondary" type="submit">Sign out</button></form>' +
          '</div>'
        : `<form method="post" action="${action}" class="code-form" novalidate>` +
          '<label class="field"><span>Organization name</span>' +
          `<input name="name" type="text" required maxlength="${String(ORG_NAME_MAX)}" autocomplete="organization" value="${escapeHtml(value)}"${params.error ? ' aria-invalid="true" aria-describedby="name-error"' : ''}></label>` +
          (params.error
            ? `<p class="field-error" id="name-error">${escapeHtml(params.error)}</p>`
            : '') +
          '<p class="fine">You can change the name later in the organization’s settings.</p>' +
          '<div class="consent-actions"><button class="button primary" type="submit">Set up organization</button>' +
          '<a class="button secondary" href="/account/orgs">Not now</a></div>' +
          '</form>') +
      `<p class="fine">This invitation works until ${formatDate(params.expiresAt)}, once.</p>`,
    { section: 'Organization' },
  );
}

export function newOrgPage(params: { name?: string; error?: string } = {}): string {
  return page(
    'Create an organization',
    '<p class="crumb"><a href="/account/orgs">Organizations</a></p>' +
      '<h1>Create an organization</h1>' +
      '<p class="lede">You become its owner. Then invite people by email; each one joins with their own 2earl account. To have someone else own it, invite them to set it up from the admin pages instead.</p>' +
      '<form method="post" action="/orgs" class="code-form" novalidate>' +
      '<label class="field"><span>Name</span>' +
      `<input name="name" type="text" required maxlength="${String(ORG_NAME_MAX)}" autocomplete="organization" value="${escapeHtml(params.name ?? '')}"${params.error ? ' aria-invalid="true" aria-describedby="name-error"' : ''}></label>` +
      (params.error
        ? `<p class="field-error" id="name-error">${escapeHtml(params.error)}</p>`
        : '') +
      '<div class="consent-actions"><button class="button primary" type="submit">Create organization</button>' +
      '<a class="button secondary" href="/account/orgs">Cancel</a></div>' +
      '</form>',
  );
}

function memberRow(
  base: string,
  member: Member,
  actor: { userId: string; role: OrgRole },
  editable: boolean,
): string {
  const me = member.userId === actor.userId;
  const who = escapeHtml(member.name ?? member.email ?? 'A 2earl account');
  const meta = [
    member.name && member.email ? escapeHtml(member.email) : null,
    `joined ${formatDate(member.joinedAt)}`,
    member.lastSignInAt !== undefined
      ? member.lastSignInAt
        ? `last sign-in ${formatDate(member.lastSignInAt)}`
        : 'never signed in'
      : null,
  ]
    .filter(Boolean)
    .join(' · ');
  // A role the directory decides can only become owner here (DESIGN §4.21).
  const roles = (['member', 'auditor', 'admin', 'owner'] as const).filter(
    (r) =>
      r !== member.role &&
      canSetRole(actor.role, member.role, r) &&
      (!member.roleFromDirectory || r === 'owner'),
  );
  const actions =
    !editable || me
      ? ''
      : '<div class="row-actions">' +
        (roles.length > 0
          ? `<form method="post" action="${base}/members/role" class="role-form">` +
            hidden({ user: member.userId }) +
            `<select class="role-select" name="role" aria-label="New role for ${who}">` +
            roles
              .map((r) => `<option value="${r}">Make ${ROLE_LABEL[r].toLowerCase()}</option>`)
              .join('') +
            '</select><button class="button secondary small" type="submit">Change</button></form>'
          : '') +
        (canRemove(actor.role, member.role)
          ? member.managed
            ? // A managed account is deactivated, not removed (DESIGN §4.18).
              (member.deactivated
                ? ''
                : `<form method="post" action="${base}/members/sign-out">` +
                  hidden({ user: member.userId }) +
                  `<button class="button secondary small" type="submit" aria-label="Sign ${who} out everywhere">Sign out everywhere</button></form>`) +
              (member.deactivated
                ? `<form method="post" action="${base}/members/reactivate">` +
                  hidden({ user: member.userId }) +
                  '<button class="button secondary small" type="submit">Reactivate</button></form>'
                : '<details class="confirm-delete inline-confirm"><summary>Deactivate…</summary>' +
                  `<form method="post" action="${base}/members/deactivate">` +
                  hidden({ user: member.userId }) +
                  '<button class="button danger small" type="submit">Deactivate account</button></form></details>') +
              (actor.role === 'owner'
                ? `<a class="button danger-outline small" href="${base}/accounts/delete?user=${encodeURIComponent(member.userId)}">Delete account…</a>`
                : '')
            : '<details class="confirm-delete inline-confirm"><summary>Remove…</summary>' +
              `<form method="post" action="${base}/members/remove">` +
              hidden({ user: member.userId }) +
              '<button class="button danger small" type="submit">Remove from organization</button></form></details>'
          : '') +
        '</div>';
  return (
    '<li class="person">' +
    `<span class="avatar avatar-sm avatar-role-${member.role}" aria-hidden="true">${escapeHtml(firstLetter(member.name ?? member.email))}</span>` +
    `<div class="person-main"><p class="person-name">${who}${me ? ' <span class="tag">You</span>' : ''} <span class="role-badge role-${member.role}">${escapeHtml(ROLE_LABEL[member.role])}</span>` +
    (member.managed ? ' <span class="tag tag-muted">Managed</span>' : '') +
    (member.roleFromDirectory ? ' <span class="tag tag-muted">Role from directory</span>' : '') +
    (member.deactivated ? ' <span class="tag tag-alert">Deactivated</span>' : '') +
    '</p>' +
    `<p class="person-meta">${meta}</p></div>` +
    actions +
    '</li>'
  );
}

function invitationRow(
  base: string,
  invitation: OpenInvitation,
  editable: boolean,
  index: number,
): string {
  const emailId = `inv-email-${String(index)}`;
  return (
    '<li class="person person-pending">' +
    '<span class="avatar avatar-sm avatar-pending" aria-hidden="true">@</span>' +
    `<div class="person-main"><div class="inv-email-row"><p class="person-name"><span id="${emailId}" translate="no">${escapeHtml(invitation.email)}</span> <span class="tag tag-muted">Invited</span></p><button class="button secondary small temp-copy" type="button" data-copy="${emailId}" hidden>Copy</button></div>` +
    `<p class="person-meta">${escapeHtml(ROLE_LABEL[invitation.role])}` +
    (invitation.invitedBy ? ` · by ${escapeHtml(invitation.invitedBy)}` : '') +
    ` · until ${formatDate(invitation.expiresAt)}</p></div>` +
    (editable
      ? '<div class="row-actions">' +
        `<form method="post" action="${base}/invitations/revoke">` +
        hidden({ invitation: invitation.id }) +
        '<button class="button secondary small" type="submit">Withdraw</button></form></div>'
      : '') +
    '</li>'
  );
}

/** The lines of a bulk invitation that weren't sent (DESIGN §4.53). */
function bulkSkippedList(skipped: { email: string; reason: string }[]): string {
  if (skipped.length === 0) return '';
  return (
    '<div class="bulk-skipped" role="status">' +
    `<p class="app-name">Not invited <span class="count">${String(skipped.length)}</span></p>` +
    '<ul>' +
    skipped
      .slice(0, 100)
      .map(
        (s) =>
          `<li><span translate="no">${escapeHtml(s.email || '—')}</span> <span class="reason">${escapeHtml(s.reason)}</span></li>`,
      )
      .join('') +
    '</ul></div>'
  );
}

export function orgPage(params: {
  org: Organization;
  role: OrgRole;
  userId: string;
  members: Member[];
  invitations: OpenInvitation[];
  notice?: string | undefined;
  error?: string | undefined;
  email?: string;
  query?: string;
  roleFilter?: OrgRole;
  /** For owners: how far the company setup is (steps done of 5), to point them to it. */
  setup?: SetupState;
  /** Lines of a bulk invitation that weren't sent, and why (DESIGN §4.53). */
  bulkSkipped?: { email: string; reason: string }[];
  /** Domain used for org-created login-only accounts (default `2earl.com`). */
  loginDomain?: string;
  /** Just-created @2earl.com login account credentials (shown once when not emailed). */
  createdAccount?: {
    email: string;
    password: string;
    mustChange: boolean;
  };
}): string {
  const { org, role } = params;
  const base = `/orgs/${escapeHtml(org.id)}`;
  const active = org.status === 'active';
  const inviting = active && canInvite(role);
  const stepsList = params.setup ? setupSteps(params.setup) : [];
  const setupDone = params.setup ? stepsList.filter((s) => s.done).length : 5;
  const query = (params.query ?? '').trim();
  const roleFilter = params.roleFilter;
  const needle = query.toLocaleLowerCase('tr-TR');
  const shown = params.members.filter((m) => {
    if (roleFilter && m.role !== roleFilter) return false;
    if (!needle) return true;
    return (
      (m.name ?? '').toLocaleLowerCase('tr-TR').includes(needle) ||
      (m.email ?? '').toLocaleLowerCase('tr-TR').includes(needle) ||
      ROLE_LABEL[m.role].toLocaleLowerCase('tr-TR').includes(needle)
    );
  });
  const roleCounts: Record<OrgRole, number> = { owner: 0, admin: 0, auditor: 0, member: 0 };
  for (const m of params.members) roleCounts[m.role]++;
  const privilegedCount = roleCounts.owner + roleCounts.admin;
  const distinctRoles = (['owner', 'admin', 'auditor', 'member'] as const).filter(
    (r) => roleCounts[r] > 0,
  );
  const orgStats =
    '<div class="org-stats">' +
    `<a class="org-stat" href="#members-heading"><span class="org-stat-label">Members</span><strong class="org-stat-value" translate="no">${String(params.members.length)}</strong></a>` +
    `<div class="org-stat"><span class="org-stat-label">Owners and admins</span><strong class="org-stat-value" translate="no">${String(privilegedCount)}</strong></div>` +
    (params.invitations.length > 0
      ? `<a class="org-stat is-accent" href="#pending-heading"><span class="org-stat-label">Waiting to join</span><strong class="org-stat-value" translate="no">${String(params.invitations.length)}</strong></a>`
      : `<div class="org-stat"><span class="org-stat-label">Waiting to join</span><strong class="org-stat-value" translate="no">0</strong></div>`) +
    (active && role === 'owner' && params.setup
      ? `<a class="org-stat" href="${base}/directory"><span class="org-stat-label">Company setup</span><strong class="org-stat-value" translate="no">${String(setupDone)}/5</strong></a>`
      : `<div class="org-stat"><span class="org-stat-label">Your role</span><strong class="org-stat-value org-stat-role">${escapeHtml(ROLE_LABEL[role])}</strong></div>`) +
    '</div>';
  const filterUrl = (nextRole?: OrgRole) => {
    const qs = new URLSearchParams();
    if (query) qs.set('q', query);
    if (nextRole) qs.set('role', nextRole);
    const s = qs.toString();
    return s ? `${base}?${s}#members-heading` : `${base}#members-heading`;
  };
  const roleFilters =
    distinctRoles.length > 1 || roleFilter
      ? '<nav class="role-filters" aria-label="Filter by role">' +
        `<a href="${filterUrl()}"${!roleFilter ? ' aria-current="true"' : ''}>All <span class="count" translate="no">${String(params.members.length)}</span></a>` +
        distinctRoles
          .map(
            (r) =>
              `<a href="${filterUrl(r)}"${roleFilter === r ? ' aria-current="true"' : ''}>${escapeHtml(ROLE_LABEL[r])} <span class="count" translate="no">${String(roleCounts[r])}</span></a>`,
          )
          .join('') +
        '</nav>'
      : '';
  const showSearch = params.members.length > 3 || query !== '' || Boolean(roleFilter);
  const searchForm = showSearch
    ? `<form method="get" action="${base}" class="search-bar" role="search">` +
      (roleFilter ? `<input type="hidden" name="role" value="${roleFilter}">` : '') +
      '<label class="field"><span class="visually-hidden">Find a member by name, email or role</span>' +
      `<input name="q" type="search" maxlength="254" autocomplete="off" spellcheck="false" placeholder="Find by name, email or role" value="${escapeHtml(query)}"></label>` +
      '<button class="button secondary" type="submit">Find</button>' +
      (query || roleFilter ? `<a class="button secondary" href="${base}">Show all</a>` : '') +
      '</form>'
    : '';
  const setupCallout =
    active && role === 'owner' && params.setup && setupDone < 5
      ? '<aside class="setup-callout" aria-labelledby="setup-callout-heading">' +
        '<div class="setup-callout-top">' +
        `<div><h2 id="setup-callout-heading">Set up ${escapeHtml(org.name)} for your company</h2>` +
        `<p>Verify your domain, manage your people’s accounts, connect your single sign-on and directory, and set security rules. ${String(setupDone)} of 5 done.</p></div>` +
        `<a class="button primary" href="${base}/directory">${setupDone === 0 ? 'Start' : 'Continue'}</a>` +
        '</div>' +
        `<div class="setup-progress p-${String(setupDone)}" aria-hidden="true"><span></span></div>` +
        '<ul class="setup-steps-mini">' +
        stepsList
          .map(
            (st) =>
              `<li class="${st.done ? 'is-done' : ''}"><a href="${base}/directory#${st.anchor}"><span class="setup-dot" aria-hidden="true">${st.done ? '✓' : ''}</span><span>${escapeHtml(st.title)}</span></a></li>`,
          )
          .join('') +
        '</ul></aside>'
      : '';
  const domain = params.loginDomain ?? '2earl.com';
  const createdBanner = params.createdAccount
    ? '<div class="secret-once" role="status">' +
      '<p><strong>New login account created.</strong> Copy these details now: the password isn’t shown again.</p>' +
      `<p>Login address: <code id="org-new-email" translate="no">${escapeHtml(params.createdAccount.email)}</code> <button class="button secondary small temp-copy" type="button" data-copy="org-new-email" hidden>Copy</button></p>` +
      `<p>Password: <code id="org-new-pass" class="secret" translate="no">${escapeHtml(params.createdAccount.password)}</code> <button class="button secondary small temp-copy" type="button" data-copy="org-new-pass" hidden>Copy</button></p>` +
      (params.createdAccount.mustChange
        ? '<p class="note">They will be asked to choose a new password on their first sign-in.</p>'
        : '') +
      '</div>'
    : '';
  const createAccountPanel =
    active && role === 'owner'
      ? `<details class="panel create-account-panel"${params.createdAccount ? ' open' : ''}>` +
        `<summary class="panel-summary"><span>Create a login account (@${escapeHtml(domain)})</span></summary>` +
        '<div class="panel-body">' +
        `<p class="section-text">Create a managed account with a login-only <code>@${escapeHtml(domain)}</code> address and an auto-generated password. No custom domain or SSO is needed. If you enter a real email address below, 2earl emails the password there; otherwise the password is shown to you once to share directly.</p>` +
        `<form method="post" action="${base}/accounts/create" class="stack-form">` +
        '<div class="field-row">' +
        '<label class="field"><span>Username</span>' +
        `<span class="input-suffix"><input name="username" type="text" required minlength="3" maxlength="50" pattern="[a-z0-9][a-z0-9._-]{1,48}[a-z0-9]" autocomplete="off" spellcheck="false" placeholder="ali.yilmaz"><span class="suffix" translate="no">@${escapeHtml(domain)}</span></span>` +
        '<span class="hint">Used only to sign in (does not receive email).</span></label>' +
        '<label class="field"><span>Full name <span class="optional">(optional)</span></span>' +
        '<input name="display_name" type="text" maxlength="80" autocomplete="off" placeholder="Ali Yılmaz"></label>' +
        '</div>' +
        '<div class="field-row">' +
        '<label class="field"><span>Organization access</span><select name="role">' +
        '<option value="member">Member</option><option value="auditor">Auditor (read-only)</option><option value="admin">Admin</option></select></label>' +
        '<label class="field"><span>Send password to email <span class="optional">(optional)</span></span>' +
        '<input name="delivery_email" type="email" maxlength="254" autocomplete="off" spellcheck="false" placeholder="person@company.com">' +
        '<span class="hint">Leave blank to copy the generated password here once.</span></label>' +
        '</div>' +
        '<label class="confirm"><input type="checkbox" name="require_change" value="1" checked><span>Ask them to choose a new password on first sign-in</span></label>' +
        '<div class="action-row"><button class="button primary" type="submit">Create login account</button></div>' +
        '</form></div></details>'
      : '';
  return page(
    org.name,
    orgHeader(org, role, 'members') +
      flash(params) +
      createdBanner +
      orgStats +
      setupCallout +
      (inviting
        ? '<section class="section section-first invite-panel" aria-labelledby="invite-heading">' +
          '<h2 id="invite-heading">Invite people</h2>' +
          `<form method="post" action="${base}/invitations" class="invite-form" novalidate>` +
          '<label class="field invite-email"><span>Email address</span>' +
          `<input name="email" type="email" required maxlength="254" autocomplete="off" spellcheck="false" placeholder="name@example.com" value="${escapeHtml(params.email ?? '')}"></label>` +
          '<label class="field invite-role"><span>Role</span><select name="role">' +
          '<option value="member">Member</option><option value="auditor">Auditor (read-only)</option><option value="admin">Admin</option></select></label>' +
          '<button class="button primary" type="submit">Send invitation</button></form>' +
          '<p class="note">The link works for 7 days, for that address only. Owners are made from members once they’ve joined.</p>' +
          bulkSkippedList(params.bulkSkipped ?? []) +
          `<details class="panel bulk-invite"${params.bulkSkipped?.length ? ' open' : ''}>` +
          '<summary class="panel-summary"><span>Invite many at once</span></summary>' +
          '<div class="panel-body">' +
          `<form method="post" action="${base}/invitations/bulk" enctype="multipart/form-data" class="bulk-form" novalidate>` +
          '<div class="bulk-meta-row">' +
          '<p class="section-text">Add up to 100 people at once: one per line with an email address and an optional role (<code>member</code>, <code>admin</code>, or <code>auditor</code>).</p>' +
          `<a class="button secondary small" href="${base}/invitations/template.csv">Download CSV template</a>` +
          '</div>' +
          '<div class="bulk-grid">' +
          '<label class="field"><span>Paste email list</span>' +
          '<textarea name="list" rows="6" spellcheck="false" autocomplete="off" placeholder="ada@example.com&#10;grace@example.com, admin&#10;linus@example.com, auditor"></textarea></label>' +
          '<div class="bulk-upload-box">' +
          '<label class="field"><span>Or upload a CSV / TXT file <span class="optional">(optional)</span></span>' +
          '<input name="csv" type="file" accept=".csv,.txt,text/csv,text/plain"></label>' +
          '<p class="hint">Columns: <code>email,role</code>. UTF-8 text or CSV, up to 100 rows per batch.</p>' +
          '</div>' +
          '</div>' +
          '<div class="bulk-actions"><label class="field invite-role"><span>Default when omitted</span><select name="role">' +
          '<option value="member">Member</option><option value="auditor">Auditor (read-only)</option><option value="admin">Admin</option></select></label>' +
          '<button class="button primary" type="submit">Send invitations</button></div>' +
          '</form></div></details>' +
          createAccountPanel +
          '</section>'
        : '') +
      '<section class="section' +
      (inviting ? '' : ' section-first') +
      '" aria-labelledby="members-heading">' +
      `<h2 id="members-heading">Members <span class="count">${query || roleFilter ? `${String(shown.length)} of ${String(params.members.length)}` : String(params.members.length)}</span></h2>` +
      `<p class="section-text">${escapeHtml(ROLE_HELP[role])} Everyone here sees each member’s name and email address.</p>` +
      roleFilters +
      searchForm +
      (shown.length > 0
        ? `<ul class="people">${shown.map((m) => memberRow(base, m, { userId: params.userId, role }, active)).join('')}</ul>`
        : '<p class="empty">No member matches.</p>') +
      '</section>' +
      (params.invitations.length > 0
        ? '<section class="section" aria-labelledby="pending-heading">' +
          `<h2 id="pending-heading">Waiting to join <span class="count">${String(params.invitations.length)}</span></h2>` +
          `<ul class="people">${params.invitations.map((i, idx) => invitationRow(base, i, inviting, idx)).join('')}</ul>` +
          '</section>'
        : ''),
    { section: 'Organization' },
  );
}

/** Renaming, leaving and deleting. */
export function orgSettingsPage(params: {
  org: Organization;
  role: OrgRole;
  owners: number;
  /** The organization manages the viewer's account: they can't leave (DESIGN §4.18). */
  managed?: boolean;
  /** Owners: the organization's API keys (DESIGN §4.24), and a just-created one. */
  apiKeys?: ApiKeyInfo[];
  newKey?: string;
  issuer?: string;
  /** Owners: service accounts (DESIGN §4.33), a just-created secret, and what they can be for. */
  serviceAccounts?: ServiceAccountView[];
  newSecret?: { id: string; secret: string };
  serviceAccountResources?: { resource: string; label: string; scopes: string[] }[];
  notice?: string | undefined;
  error?: string | undefined;
}): string {
  const { org, role } = params;
  const base = `/orgs/${escapeHtml(org.id)}`;
  const active = org.status === 'active';
  const lastOwner = role === 'owner' && params.owners === 1;
  return page(
    `${org.name}: settings`,
    orgHeader(org, role, 'settings') +
      flash(params) +
      '<section class="section section-first" aria-labelledby="name-heading">' +
      '<h2 id="name-heading">Name</h2>' +
      (active && canManageOrganization(role)
        ? `<form method="post" action="${base}/name" class="inline-form">` +
          '<label class="field"><span>Organization name</span>' +
          `<input name="name" type="text" required maxlength="${String(ORG_NAME_MAX)}" value="${escapeHtml(org.name)}"></label>` +
          '<button class="button secondary" type="submit">Rename</button></form>'
        : `<p class="section-text">${escapeHtml(org.name)}. Only owners can rename it.</p>`) +
      `<p class="note">Created ${formatDate(org.createdAt)}.</p>` +
      '</section>' +
      (active && role === 'owner' && params.apiKeys
        ? apiKeysSection(base, params.apiKeys, params.newKey, params.issuer ?? '')
        : '') +
      (active && role === 'owner' && params.serviceAccounts
        ? serviceAccountsSection(
            base,
            params.serviceAccounts,
            params.newSecret,
            params.serviceAccountResources ?? [],
            params.issuer ?? '',
          )
        : '') +
      '<section class="section" aria-labelledby="leave-heading">' +
      '<h2 id="leave-heading">Leave</h2>' +
      (params.managed
        ? '<p class="section-text">This organization manages your account, so you can’t leave it. Ask its admins.</p>'
        : lastOwner
          ? '<p class="section-text">You’re the only owner. To leave, make someone else an owner first, or delete the organization.</p>'
          : `<form method="post" action="${base}/leave" class="delete-form">` +
            '<label class="confirm"><input type="checkbox" name="confirm" value="on" required>' +
            '<span>I want to leave this organization. Rejoining needs a new invitation.</span></label>' +
            '<div class="consent-actions"><button class="button secondary" type="submit">Leave organization</button></div></form>') +
      '</section>' +
      (active && canManageOrganization(role)
        ? '<section class="section danger-zone" aria-labelledby="delete-heading">' +
          '<h2 id="delete-heading">Delete the organization</h2>' +
          '<p class="section-text">Deletes the organization, its memberships and invitations, for everyone. Members keep their own accounts.</p>' +
          `<div class="data-actions"><a class="button danger-outline" href="${base}/delete">Delete organization…</a></div>` +
          '</section>'
        : ''),
    { section: 'Organization' },
  );
}

/** The organization's API keys (DESIGN §4.24). */
function apiKeysSection(
  base: string,
  keys: ApiKeyInfo[],
  newKey: string | undefined,
  issuer: string,
): string {
  const rows = keys
    .map(
      (k) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(k.name)} <span class="tag tag-muted">${k.access === 'write' ? 'Read and write' : 'Read'}</span></p>` +
        `<p class="app-meta">Created ${formatDate(k.createdAt)} · ${k.lastUsedAt ? `last used ${formatDate(k.lastUsedAt)}` : 'never used'} · <code>${escapeHtml(k.id)}</code></p>` +
        '</div><div class="row-actions">' +
        `<form method="post" action="${base}/api-keys">` +
        hidden({ action: 'revoke', key: k.id }) +
        '<button class="button secondary small" type="submit">Revoke</button></form>' +
        '</div></li>',
    )
    .join('');
  return (
    '<section class="section" aria-labelledby="api-heading">' +
    '<h2 id="api-heading">API keys</h2>' +
    `<p class="section-text">For your own scripts: read members, domains and the audit log, and with a read-and-write key change roles, deactivate and reactivate managed accounts, and remove members. The API never acts on owners. Base URL <code>${escapeHtml(issuer)}/api/v1</code>; see <a href="/docs/api">the API reference</a>.</p>` +
    (newKey
      ? '<div class="secret-once" role="status"><p><strong>Your new key.</strong> Copy it now: it isn’t shown again.</p>' +
        `<p><code class="secret">${escapeHtml(newKey)}</code></p></div>`
      : '') +
    (rows ? `<ul class="admin-list">${rows}</ul>` : '') +
    `<form method="post" action="${base}/api-keys" class="inline-form">` +
    hidden({ action: 'create' }) +
    '<label class="field"><span>Name</span><input name="name" type="text" required maxlength="60" placeholder="HR sync" autocomplete="off"></label>' +
    '<label class="field"><span>Access</span><select name="access"><option value="read">Read</option><option value="write">Read and write</option></select></label>' +
    '<button class="button secondary" type="submit">Create key</button></form>' +
    `<p class="note">Up to ${String(setting('machines.max_api_keys'))} keys. Every change made with a key is in the activity, with the key’s ID.</p>` +
    '</section>'
  );
}

export interface AccessService {
  id: string;
  name: string;
  permissions: { id: string; label: string }[];
  /** Org-scoped permissions the viewer holds and may include in a new custom role. */
  creatablePermissions?: { id: string; label: string }[];
  systemRoles: { id: string; name: string; permissions: string[]; privileged: boolean }[];
  customRoles: CustomRole[];
  /** The role each base role gives here (DESIGN §4.32), shown so nobody is surprised. */
  defaults: { base: string; role: string }[];
}

export interface AccessAssignment {
  id: string;
  service: string;
  principal: string;
  principalKind: 'user' | 'group' | 'service_account';
  roleName: string;
  expiresAt: number | null;
  grantedAt: number;
  reason: string;
  /** When the role counts, in words; '' for always. */
  condition: string;
}

/** Roles in 2earl's apps: system and custom roles, and who holds which (DESIGN §4.32). */
export function orgAccessPage(params: {
  org: Organization;
  role: OrgRole;
  services: AccessService[];
  assignments: AccessAssignment[];
  members: { id: string; label: string }[];
  groups: { id: string; label: string }[];
  /** Groups the organization made itself (DESIGN §4.32), with their members' labels. */
  localGroups?: { id: string; name: string; members: { id: string; label: string }[] }[];
  serviceAccounts: { id: string; label: string }[];
  canAssign: boolean;
  canManageRoles: boolean;
  /** Requests waiting for a decision (phase 13e). */
  requests?: {
    id: string;
    who: string;
    roleName: string;
    hours: number;
    reason: string;
    createdAt: number;
  }[];
  /** Support access: open grants, and the apps staff can be let into. */
  support?: { id: string; service: string; reason: string; expiresAt: number }[];
  supportServices?: { id: string; name: string }[];
  canGrantSupport?: boolean;
  isStaff?: boolean;
  notice?: string | undefined;
  error?: string | undefined;
}): string {
  const { org, role } = params;
  const base = `/orgs/${escapeHtml(org.id)}`;
  const active = org.status === 'active';
  const kindLabel = {
    user: 'Person',
    group: 'Directory group',
    service_account: 'Service account',
  };
  const sections = params.services
    .map((service) => {
      const label = (id: string) => service.permissions.find((p) => p.id === id)?.label ?? id;
      const roleRows = [
        ...service.systemRoles.map(
          (r) =>
            '<li class="admin-row"><div class="app-main">' +
            `<p class="app-name">${escapeHtml(r.name)} <span class="tag tag-muted">${r.privileged ? 'Owners give it' : 'Built in'}</span></p>` +
            `<p class="app-meta">${r.permissions.map((p) => escapeHtml(label(p))).join(' · ')}</p>` +
            '</div></li>',
        ),
        ...service.customRoles.map(
          (r) =>
            '<li class="admin-row"><div class="app-main">' +
            `<p class="app-name">${escapeHtml(r.name)} <span class="tag">Yours</span></p>` +
            (r.description ? `<p class="app-meta">${escapeHtml(r.description)}</p>` : '') +
            `<p class="app-meta">${r.permissions.map((p) => escapeHtml(label(p))).join(' · ')}</p>` +
            '</div>' +
            (active && params.canManageRoles
              ? '<div class="row-actions">' +
                '<details class="confirm-delete inline-confirm"><summary>Delete…</summary>' +
                `<form method="post" action="${base}/access/roles">` +
                hidden({ action: 'delete', id: r.id }) +
                '<button class="button danger small" type="submit">Delete role</button></form></details></div>'
              : '') +
            '</li>',
        ),
      ].join('');
      const defaults = service.defaults.length
        ? '<p class="hint">Everyone starts with what their role in the organization gives; roles given here add to it.</p>' +
          `<dl class="defaults">${service.defaults
            .map(
              (d) =>
                `<div><dt>${escapeHtml(DEFAULT_BASE[d.base] ?? d.base)}</dt><dd>${escapeHtml(d.role)}</dd></div>`,
            )
            .join('')}</dl>`
        : '';
      const held = params.assignments.filter((a) => a.service === service.id);
      const heldRows = held
        .map(
          (a) =>
            '<li class="admin-row"><div class="app-main">' +
            `<p class="app-name">${escapeHtml(a.principal)} <span class="tag tag-muted">${kindLabel[a.principalKind]}</span></p>` +
            `<p class="app-meta">${escapeHtml(a.roleName)} · since ${formatDate(a.grantedAt)}${a.expiresAt ? ` · until ${formatDate(a.expiresAt)}` : ''}${a.reason ? ` · ${escapeHtml(a.reason)}` : ''}</p>` +
            (a.condition ? `<p class="app-meta">Only when: ${escapeHtml(a.condition)}</p>` : '') +
            '</div>' +
            (active && params.canAssign
              ? '<div class="row-actions">' +
                `<form method="post" action="${base}/access/assign">` +
                hidden({ action: 'revoke', id: a.id }) +
                '<button class="button secondary small" type="submit">Take back</button></form></div>'
              : '') +
            '</li>',
        )
        .join('');
      const roleOptions = [
        ...service.systemRoles.map((r) => [r.id, r.name] as const),
        ...service.customRoles.map((r) => [r.id, r.name] as const),
      ]
        .map(([id, name]) => `<option value="${escapeHtml(id)}">${escapeHtml(name)}</option>`)
        .join('');
      const who = [
        ...params.members.map((m) => [`user:${m.id}`, m.label] as const),
        ...params.groups.map((g) => [`group:${g.id}`, `${g.label} (directory group)`] as const),
        ...(params.localGroups ?? []).map((g) => [`group:${g.id}`, `${g.name} (group)`] as const),
        ...params.serviceAccounts.map(
          (a) => [`service_account:${a.id}`, `${a.label} (service account)`] as const,
        ),
      ]
        .map(([id, name]) => `<option value="${escapeHtml(id)}">${escapeHtml(name)}</option>`)
        .join('');
      const assignForm =
        active && params.canAssign
          ? `<form method="post" action="${base}/access/assign" class="stack-form">` +
            hidden({ action: 'assign' }) +
            `<label class="field"><span>Who</span><select name="principal" required>${who}</select></label>` +
            `<label class="field"><span>Role</span><select name="role" required>${roleOptions}</select></label>` +
            '<label class="field"><span>For how many days (empty: until taken back)</span><input name="days" type="number" min="1" max="365" inputmode="numeric"></label>' +
            '<label class="field"><span>Why (optional, kept with the role)</span><input name="reason" type="text" maxlength="300" autocomplete="off"></label>' +
            '<details class="disclosure"><summary>Only when… (optional)</summary>' +
            '<label class="confirm"><input type="checkbox" name="cond_aal2" value="on"><span>They verified a second factor in the last 15 minutes</span></label>' +
            '<label class="confirm"><input type="checkbox" name="cond_managed" value="on"><span>Their account is one the organization manages</span></label>' +
            '<label class="field"><span>From these networks (CIDR, one per line)</span><textarea name="cond_networks" rows="2" spellcheck="false"></textarea></label>' +
            '<fieldset class="field"><legend>On these days and hours</legend>' +
            ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
              .map(
                (d, i) =>
                  `<label class="confirm"><input type="checkbox" name="cond_day" value="${String((i + 1) % 7)}"><span>${d}</span></label>`,
              )
              .join('') +
            '<label class="field"><span>From</span><input name="cond_from" type="time"></label>' +
            '<label class="field"><span>To</span><input name="cond_to" type="time"></label>' +
            `<label class="field"><span>Time zone</span><select name="cond_tz">${ZONES.map((z) => `<option value="${z}">${z}</option>`).join('')}</select></label>` +
            '</fieldset></details>' +
            '<div class="action-row"><button class="button primary" type="submit">Give role</button></div></form>'
          : '';
      const creatable = service.creatablePermissions ?? service.permissions;
      const defineForm =
        active && params.canManageRoles && creatable.length > 0
          ? `<details class="disclosure"><summary>Create a role for ${escapeHtml(service.name)}</summary>` +
            `<form method="post" action="${base}/access/roles" class="stack-form">` +
            hidden({ action: 'create', service: service.id }) +
            '<label class="field"><span>Name</span><input name="name" type="text" required maxlength="60" autocomplete="off"></label>' +
            '<label class="field"><span>Description (optional)</span><input name="description" type="text" maxlength="300" autocomplete="off"></label>' +
            '<fieldset class="field"><legend>Permissions</legend>' +
            '<div class="perm-grid">' +
            creatable
              .map(
                (p) =>
                  `<label class="confirm perm-option"><input type="checkbox" name="permission" value="${escapeHtml(p.id)}"><span class="perm-copy"><span>${escapeHtml(p.label)}</span><code class="perm-id" translate="no">${escapeHtml(p.id)}</code></span></label>`,
              )
              .join('') +
            '</div></fieldset><button class="button primary" type="submit">Create role</button></form></details>'
          : '';
      return (
        `<section class="app-section" aria-labelledby="svc-${escapeHtml(service.id)}">` +
        `<header class="app-section-head"><h2 id="svc-${escapeHtml(service.id)}">${escapeHtml(service.name)}</h2>` +
        `<span class="count">${String(held.length)} ${held.length === 1 ? 'role given' : 'roles given'}</span></header>` +
        defaults +
        (heldRows
          ? `<ul class="admin-list">${heldRows}</ul>`
          : '<p class="empty">Nobody has been given a role here yet: everyone has what their role in the organization gives.</p>') +
        (assignForm
          ? `<details class="panel"><summary class="panel-summary"><span>Give a role in ${escapeHtml(service.name)}</span></summary><div class="panel-body">${assignForm}</div></details>`
          : '') +
        `<details class="disclosure"><summary>${escapeHtml(service.name)}’s roles and what they allow</summary>` +
        `<ul class="admin-list">${roleRows}</ul>` +
        defineForm +
        '</details>' +
        '</section>'
      );
    })
    .join('');
  const memberOptions = params.members
    .map((m) => `<option value="${escapeHtml(m.id)}">${escapeHtml(m.label)}</option>`)
    .join('');
  const groupsSection =
    '<section class="section" aria-labelledby="groups-heading">' +
    '<h2 id="groups-heading">Groups</h2>' +
    '<p class="section-text">Give roles to several people at once. Your directory’s groups appear by themselves; these are groups you make here. Someone who leaves the organization leaves its groups.</p>' +
    ((params.localGroups ?? []).length
      ? `<ul class="admin-list">${(params.localGroups ?? [])
          .map(
            (g) =>
              '<li class="admin-row"><div class="app-main">' +
              `<p class="app-name">${escapeHtml(g.name)} <span class="tag tag-muted">${String(g.members.length)}</span></p>` +
              `<p class="app-meta">${g.members.length ? g.members.map((m) => escapeHtml(m.label)).join(' · ') : 'Nobody yet.'}</p>` +
              (active && params.canAssign
                ? `<form method="post" action="${base}/access/groups" class="inline-form">` +
                  hidden({ action: 'add', id: g.id }) +
                  `<label class="field"><span>Add</span><select name="user">${memberOptions}</select></label>` +
                  '<button class="button secondary small" type="submit">Add</button></form>' +
                  g.members
                    .map(
                      (m) =>
                        `<form method="post" action="${base}/access/groups" class="inline-form">` +
                        hidden({ action: 'remove', id: g.id, user: m.id }) +
                        `<button class="button secondary small" type="submit">Remove ${escapeHtml(m.label)}</button></form>`,
                    )
                    .join('')
                : '') +
              '</div>' +
              (active && params.canAssign
                ? '<div class="row-actions">' +
                  `<form method="post" action="${base}/access/groups">` +
                  hidden({ action: 'delete', id: g.id }) +
                  '<button class="button secondary small" type="submit">Delete</button></form></div>'
                : '') +
              '</li>',
          )
          .join('')}</ul>`
      : '<p class="empty">No groups made here.</p>') +
    (active && params.canAssign
      ? '<details class="panel"><summary class="panel-summary"><span>Make a group</span></summary><div class="panel-body">' +
        `<form method="post" action="${base}/access/groups" class="inline-form">` +
        hidden({ action: 'create' }) +
        '<label class="field"><span>New group</span><input name="name" type="text" required maxlength="60" autocomplete="off"></label>' +
        '<button class="button primary" type="submit">Create group</button></form></div></details>'
      : '') +
    '</section>';
  const requestsSection = (params.requests ?? []).length
    ? '<section class="section" aria-labelledby="requests-heading">' +
      `<h2 id="requests-heading">Asked for <span class="count">${String((params.requests ?? []).length)}</span></h2>` +
      `<ul class="admin-list">${(params.requests ?? [])
        .map(
          (r) =>
            '<li class="admin-row"><div class="app-main">' +
            `<p class="app-name">${escapeHtml(r.who)} <span class="tag">${escapeHtml(r.roleName)}</span></p>` +
            `<p class="app-meta">for ${String(r.hours)} hours · asked ${formatDate(r.createdAt)} · ${escapeHtml(r.reason)}</p>` +
            '</div>' +
            (active && params.canAssign
              ? '<div class="row-actions">' +
                `<form method="post" action="${base}/access/requests">` +
                hidden({ action: 'approve', id: r.id }) +
                '<button class="button primary small" type="submit">Approve</button></form>' +
                `<form method="post" action="${base}/access/requests">` +
                hidden({ action: 'deny', id: r.id }) +
                '<button class="button secondary small" type="submit">Deny</button></form></div>'
              : '') +
            '</li>',
        )
        .join('')}</ul></section>`
    : '';
  const supportSection =
    (params.supportServices ?? []).length === 0
      ? ''
      : '<section class="section" aria-labelledby="support-heading">' +
        '<h2 id="support-heading">Help from 2earl</h2>' +
        '<p class="section-text">2earl support staff do not automatically have access to your organization’s app data. When you need troubleshooting help, an owner can open a time-limited, read-only support ticket below. Every view is logged in Activity, and you can end access at any time.</p>' +
        ((params.support ?? []).length
          ? `<ul class="admin-list">${(params.support ?? [])
              .map((g, idx) => {
                const codeId = `sup-id-${String(idx)}`;
                const tempHref = `/admin/temporary?org=${encodeURIComponent(org.id)}&purpose=support&label=${encodeURIComponent(`Support: ${org.name}`)}#temp-create`;
                return (
                  '<li class="admin-row"><div class="app-main">' +
                  `<p class="app-name">${escapeHtml(g.service)} <span class="tag tag-good">Active · Read-only</span> <code id="${codeId}" translate="no">${escapeHtml(g.id)}</code> <button class="button secondary small temp-copy" type="button" data-copy="${codeId}" hidden>Copy</button></p>` +
                  `<p class="app-meta">Expires ${formatDateTime(g.expiresAt)} · ${escapeHtml(g.reason)}</p>` +
                  '<p class="app-meta">Share this ticket ID with 2earl support. They can inspect read-only data or spin up a temporary support user if needed.</p></div>' +
                  '<div class="row-actions">' +
                  (params.isStaff
                    ? `<a class="button secondary small" href="${tempHref}">Make temporary user</a>`
                    : '') +
                  (active && params.canGrantSupport
                    ? `<form method="post" action="${base}/access/support">` +
                      hidden({ action: 'end', id: g.id }) +
                      '<button class="button secondary small" type="submit">End now</button></form>'
                    : '') +
                  '</div></li>'
                );
              })
              .join('')}</ul>`
          : '<p class="empty">No active support ticket. 2earl support staff cannot view your organization’s app data right now.</p>') +
        (active && params.canGrantSupport
          ? `<details class="panel support-grant"${(params.support ?? []).length === 0 ? ' open' : ''}><summary class="panel-summary"><span>Open a support access ticket</span></summary><div class="panel-body">` +
            `<form method="post" action="${base}/access/support" class="stack-form">` +
            hidden({ action: 'grant' }) +
            '<div class="field-row">' +
            `<label class="field"><span>App</span><select name="service">${(
              params.supportServices ?? []
            )
              .map((sv) => `<option value="${escapeHtml(sv.id)}">${escapeHtml(sv.name)}</option>`)
              .join('')}</select></label>` +
            '<label class="field"><span>Duration</span><select name="hours">' +
            '<option value="4">4 hours</option><option value="12">12 hours</option><option value="24" selected>24 hours</option><option value="48">48 hours</option><option value="72">72 hours</option>' +
            '</select></label>' +
            '</div>' +
            '<label class="field"><span>What should 2earl help with?</span><input name="reason" type="text" required minlength="3" maxlength="300" placeholder="e.g. Check why bulk CSV import failed"></label>' +
            '<div class="action-row"><button class="button primary" type="submit">Open support ticket</button></div></form></div></details>'
          : active
            ? '<p class="note">Only an organization owner can open a support access ticket for 2earl staff.</p>'
            : '') +
        '</section>';
  return page(
    `${org.name}: roles in apps`,
    orgHeader(org, role, 'access') +
      flash(params) +
      requestsSection +
      '<div class="page-intro"><p class="section-text">What your people may do in the 2earl apps your organization uses. Give more to people, groups or service accounts, for good or for some days; you can give only what you hold yourself.</p>' +
      `<a class="button secondary small" href="${base}/access/review">Access review and “why can they?”</a></div>` +
      (sections ||
        '<p class="empty">This organization doesn’t use any of 2earl’s apps yet. 2earl turns an app on for an organization once the agreement is in place; then its roles appear here.</p>') +
      groupsSection +
      supportSection,
    { section: 'Organization' },
  );
}

/** Access review and "why" (phase 13e). */
export function orgReviewPage(params: {
  org: Organization;
  role: OrgRole;
  review: {
    id: string;
    startedAt: number;
    finishedAt: number | null;
    items: {
      assignmentId: string;
      who: string;
      service: string;
      roleName: string;
      decision: 'keep' | 'remove' | null;
    }[];
  } | null;
  canStart: boolean;
  canDecide: boolean;
  members: { id: string; label: string }[];
  services: { id: string; name: string }[];
  why?: {
    who: string;
    service: string;
    sources: {
      kind: string;
      roleName: string;
      via: string | null;
      permissions: string[];
      condition: string | null;
      active: boolean;
      expiresAt: number | null;
    }[];
  };
  notice?: string | undefined;
  error?: string | undefined;
}): string {
  const { org, role, review } = params;
  const base = `/orgs/${escapeHtml(org.id)}`;
  const active = org.status === 'active';
  const open = review !== null && review.finishedAt === null;
  const items = review
    ? `<ul class="admin-list">${review.items
        .map(
          (i) =>
            '<li class="admin-row"><div class="app-main">' +
            `<p class="app-name">${escapeHtml(i.who)} <span class="tag">${escapeHtml(i.roleName)}</span></p>` +
            `<p class="app-meta">${escapeHtml(i.service)} · ${i.decision === 'keep' ? 'Keep' : i.decision === 'remove' ? 'Remove' : 'Not answered'}</p></div>` +
            (open && active && params.canDecide
              ? '<div class="row-actions">' +
                ['keep', 'remove']
                  .map(
                    (d) =>
                      `<form method="post" action="${base}/access/review">` +
                      hidden({ action: d, review: review.id, item: i.assignmentId }) +
                      `<button class="button secondary small" type="submit">${d === 'keep' ? 'Keep' : 'Remove'}</button></form>`,
                  )
                  .join('') +
                '</div>'
              : '') +
            '</li>',
        )
        .join('')}</ul>`
    : '';
  const answered = review ? review.items.filter((i) => i.decision !== null).length : 0;
  return page(
    `${org.name}: access review`,
    orgHeader(org, role, 'access') +
      flash(params) +
      '<section class="section section-first" aria-labelledby="review-heading">' +
      '<h2 id="review-heading">Access review</h2>' +
      '<p class="section-text">Check every role given in 2earl’s apps: keep it or remove it. Finishing takes back what was marked remove and leaves the rest as it is.</p>' +
      (review
        ? `<p class="note">${open ? 'Open since' : 'Finished'} ${formatDate(open ? review.startedAt : (review.finishedAt ?? review.startedAt))} · ${String(answered)} of ${String(review.items.length)} answered · <a href="${base}/access/review.csv">Download</a></p>` +
          items
        : '<p class="empty">No review yet.</p>') +
      (active && params.canStart
        ? open
          ? `<form method="post" action="${base}/access/review">` +
            hidden({ action: 'finish', review: review.id }) +
            '<button class="button primary" type="submit">Finish the review</button></form>'
          : `<form method="post" action="${base}/access/review">` +
            hidden({ action: 'start' }) +
            '<button class="button secondary" type="submit">Start a review</button></form>'
        : '') +
      '</section>' +
      '<section class="section" aria-labelledby="why-heading">' +
      '<h2 id="why-heading">Why can they?</h2>' +
      `<form method="get" action="${base}/access/review" class="inline-form">` +
      `<label class="field"><span>Who</span><select name="user">${params.members
        .map((m) => `<option value="${escapeHtml(m.id)}">${escapeHtml(m.label)}</option>`)
        .join('')}</select></label>` +
      `<label class="field"><span>App</span><select name="service">${params.services
        .map((sv) => `<option value="${escapeHtml(sv.id)}">${escapeHtml(sv.name)}</option>`)
        .join('')}</select></label>` +
      '<button class="button secondary" type="submit">Show</button></form>' +
      (params.why
        ? `<h3>${escapeHtml(params.why.who)} in ${escapeHtml(params.why.service)}</h3>` +
          (params.why.sources.length
            ? `<ul class="admin-list">${params.why.sources
                .map(
                  (src) =>
                    '<li class="admin-row"><div class="app-main">' +
                    `<p class="app-name">${escapeHtml(src.roleName)} <span class="tag tag-muted">${src.kind === 'default' ? `as ${escapeHtml(src.via ?? '')}` : src.kind === 'group' ? `through ${escapeHtml(src.via ?? 'a group')}` : 'given to them'}</span></p>` +
                    `<p class="app-meta">${src.permissions.map((p) => escapeHtml(p)).join(' · ')}</p>` +
                    (src.condition
                      ? `<p class="app-meta">Only when: ${escapeHtml(src.condition)}${src.active ? '' : ' (not now)'}</p>`
                      : '') +
                    (src.expiresAt
                      ? `<p class="app-meta">until ${formatDate(src.expiresAt)}</p>`
                      : '') +
                    '</div></li>',
                )
                .join('')}</ul>`
            : '<p class="empty">Nothing: they may do nothing in this app.</p>')
        : '') +
      '</section>',
    { section: 'Organization' },
  );
}

/** For members without access to the full page: their own roles, and asking for one. */
export function orgAccessMinePage(params: {
  org: Organization;
  role: OrgRole;
  mine: { service: string; permissions: string[] }[];
  askable: { id: string; label: string }[];
  requests: { id: string; roleName: string; hours: number; createdAt: number }[];
  notice?: string | undefined;
  error?: string | undefined;
}): string {
  const { org, role } = params;
  const base = `/orgs/${escapeHtml(org.id)}`;
  const active = org.status === 'active';
  return page(
    `${org.name}: roles in apps`,
    orgHeader(org, role, 'access') +
      flash(params) +
      '<section class="section section-first" aria-labelledby="mine-heading">' +
      '<h2 id="mine-heading">What you may do in 2earl’s apps</h2>' +
      params.mine
        .map(
          (m) =>
            `<h3>${escapeHtml(m.service)}</h3>` +
            (m.permissions.length
              ? `<ul>${m.permissions.map((p) => `<li>${escapeHtml(p)}</li>`).join('')}</ul>`
              : '<p class="empty">Nothing yet.</p>'),
        )
        .join('') +
      '</section>' +
      '<section class="section" aria-labelledby="ask-heading">' +
      '<h2 id="ask-heading">Ask for a role</h2>' +
      '<p class="section-text">For a while, with a reason. The organization’s owners and admins decide.</p>' +
      (params.requests.length
        ? `<ul class="admin-list">${params.requests
            .map(
              (r) =>
                '<li class="admin-row"><div class="app-main">' +
                `<p class="app-name">${escapeHtml(r.roleName)} <span class="tag tag-muted">Waiting</span></p>` +
                `<p class="app-meta">for ${String(r.hours)} hours · asked ${formatDate(r.createdAt)}</p></div>` +
                '<div class="row-actions">' +
                `<form method="post" action="${base}/access/requests">` +
                hidden({ action: 'withdraw', id: r.id }) +
                '<button class="button secondary small" type="submit">Withdraw</button></form></div></li>',
            )
            .join('')}</ul>`
        : '') +
      (active
        ? `<form method="post" action="${base}/access/requests" class="stack-form">` +
          hidden({ action: 'ask' }) +
          `<label class="field"><span>Role</span><select name="role" required>${params.askable
            .map((r) => `<option value="${escapeHtml(r.id)}">${escapeHtml(r.label)}</option>`)
            .join('')}</select></label>` +
          '<label class="field"><span>For how many hours (1 to 720)</span><input name="hours" type="number" min="1" max="720" value="8" required></label>' +
          '<label class="field"><span>Why</span><input name="reason" type="text" required minlength="3" maxlength="300"></label>' +
          '<button class="button primary" type="submit">Send request</button></form>'
        : '') +
      '</section>',
    { section: 'Organization' },
  );
}

export interface ActivityEntry {
  at: number;
  event: string;
  actor: string | null;
  target: string | null;
  detail: Record<string, unknown>;
}

const str = (value: unknown, fallback: string) => (typeof value === 'string' ? value : fallback);
const appName = (value: unknown) => (typeof value === 'string' ? serviceName(value) : 'an app');

const METHOD_WORD: Record<string, string> = {
  google: 'Google',
  email: 'an email code',
  passkey: 'a passkey',
  saml: 'single sign-on',
  oidc: 'single sign-on',
};

const ACTIVITY: Record<string, (e: ActivityEntry) => string> = {
  'login.succeeded': (e) => {
    const how = typeof e.detail.method === 'string' ? METHOD_WORD[e.detail.method] : undefined;
    return how ? `signed in with ${how}` : 'signed in';
  },
  'login.failed': () => 'failed to sign in',
  'login.denied': (e) =>
    `was refused sign-in${typeof e.detail.reason === 'string' ? ` (${e.detail.reason.replace(/_/g, ' ')})` : ''}`,
  logout: () => 'signed out',
  'session.ended': () => 'ended a session',
  'mfa.verified': () => 'confirmed a second factor',
  'mfa.failed': () => 'entered a wrong second-factor code',
  'mfa.locked': () => 'was locked out after wrong second-factor codes',
  'mfa.enrolled': () => 'added a second factor',
  'mfa.removed': () => 'removed a second factor',
  'mfa.recovery_code_used': () => 'used a recovery code',
  'identity.added': () => 'added a way to sign in',
  'identity.removed': () => 'removed a way to sign in',
  'consent.approved': () => 'connected an app',
  'consent.denied': () => 'was refused or declined an app',
  'grant.revoked': () => 'disconnected an app',
  'grant.refused': (e) =>
    e.detail.reason === 'app_not_allowed'
      ? 'lost access to an app that isn’t allowed'
      : 'lost access to an app',
  'account.exported': () => 'downloaded their data',
  'org.audit_exported': (e) =>
    `downloaded ${typeof e.detail.days === 'number' ? `${String(e.detail.days)} days of ` : ''}the audit log`,
  'org.api_key_created': (e) =>
    `created the API key “${str(e.detail.name, 'unnamed')}” (${e.detail.access === 'write' ? 'read and write' : 'read'})`,
  'org.api_key_revoked': () => 'revoked an API key',
  'org.audit_stream_changed': (e) =>
    e.detail.removed ? 'removed the audit stream' : 'changed the audit stream',
  'org.created': (e) =>
    e.detail.via === 'invitation'
      ? 'set up the organization from 2earl’s invitation'
      : 'created the organization',
  'admin.org_viewed': () => 'staff opened the organization to help (members, domains, activity)',
  'admin.support_access_used': (e) =>
    `staff looked at the organization in ${str(e.detail.service, 'an app')} to help`,
  'org.support_access_granted': (e) =>
    `let 2earl staff in to ${str(e.detail.service, 'an app')} for ${typeof e.detail.hours === 'number' ? String(e.detail.hours) : '?'} hours`,
  'org.support_access_ended': () => 'ended 2earl staff’s access',
  'authz.review_started': () => 'started an access review',
  'authz.review_finished': (e) =>
    `finished an access review, taking back ${typeof e.detail.removed === 'number' ? String(e.detail.removed) : 'some'} roles`,
  'authz.access_requested': (e) => `asked for the role ${str(e.detail.role, '')}`,
  'authz.access_request_decided': (e) =>
    `${e.detail.approved === true ? 'approved' : 'denied'} a request for ${str(e.detail.role, 'a role')}`,
  'admin.org_suspended': () => 'suspended the organization',
  'admin.org_app_enrolled': (e) => `turned on ${appName(e.detail.service)} for the organization`,
  'admin.org_app_suspended': (e) =>
    `suspended the organization’s use of ${appName(e.detail.service)}`,
  'admin.org_app_resumed': (e) => `let the organization use ${appName(e.detail.service)} again`,
  'admin.org_app_removed': (e) => `turned off ${appName(e.detail.service)} for the organization`,
  'admin.team_created': (e) => `made this ${appName(e.detail.service)}’s team`,
  'admin.org_reactivated': () => 'reactivated the organization',
  'org.renamed': () => 'renamed the organization',
  'org.invited': (e) => `invited someone as ${str(e.detail.role, 'member')}`,
  'org.invitation_revoked': () => 'withdrew an invitation',
  'org.invitation_declined': () => 'declined an invitation',
  'org.joined': (e) => `joined as ${str(e.detail.role, 'member')}`,
  'org.role_changed': (e) => `made ${e.target ?? 'a former member'} ${str(e.detail.role, '')}`,
  'org.member_removed': (e) => `removed ${e.target ?? 'a former member'}`,
  'org.left': () => 'left the organization',
  'org.ownership_passed': () => 'became an owner, after the only owner deleted their account',
  'org.domain_added': (e) => `added the domain ${str(e.detail.domain, '')}`,
  'org.domain_verified': (e) => `verified the domain ${str(e.detail.domain, '')}`,
  'org.domain_removed': (e) => `removed the domain ${str(e.detail.domain, '')}`,
  'org.scim_token_created': () => 'created a directory sync token',
  'org.scim_token_revoked': () => 'revoked a directory sync token',
  'org.saml_saved': (e) =>
    `${e.detail.enabled ? 'turned on' : 'saved, turned off,'} single sign-on`,
  'org.domain_managed': (e) => `started managing the accounts at ${str(e.detail.domain, '')}`,
  'org.domain_unmanaged': (e) => `stopped managing the accounts at ${str(e.detail.domain, '')}`,
  'org.policy_changed': () => 'changed the security rules for managed accounts',
  'org.oidc_saved': (e) =>
    `saved OpenID Connect single sign-on${e.detail.enabled ? ', on' : ', off'}`,
  'org.require_sso_changed': (e) =>
    `${e.detail.on ? 'required' : 'stopped requiring'} single sign-on for managed accounts`,
  'org.account_created': (e) => `created a login account for ${e.target ?? 'someone'}`,
  'org.account_managed': (e) =>
    e.detail.how === 'created' ? 'got a managed account' : 'made their account a managed account',
  'org.account_kept_personal': () => 'kept their account personal',
  'org.accounts_released': (e) =>
    `${String(typeof e.detail.count === 'number' ? e.detail.count : 'some')} managed accounts became personal again`,
  'org.account_deactivated': (e) => `deactivated ${e.target ?? 'an account'}`,
  'org.account_reactivated': (e) => `reactivated ${e.target ?? 'an account'}`,
  'org.account_signed_out': (e) => `signed ${e.target ?? 'an account'} out everywhere`,
  'org.saml_metadata_refreshed': () =>
    'took new signing certificates from the identity provider’s metadata',
  'org.sso_expiry_warned': (e) =>
    `told the owners that single sign-on’s ${e.detail.protocol === 'oidc' ? 'client secret' : 'certificate'} ${e.detail.days === 0 ? 'has expired' : `expires in ${String(e.detail.days)} ${e.detail.days === 1 ? 'day' : 'days'}`}`,
  'org.account_deleted': () => 'deleted a managed account',
  'org.account_deletion_due': () =>
    'deleted a managed account, 30 days after the directory removed it',
  'scim.account_created': (e) => `created a managed account for ${e.target ?? 'someone'}`,
  'scim.group_created': () => 'added a group',
  'scim.group_updated': () => 'changed a group',
  'scim.group_deleted': () => 'removed a group',
  'scim.role_changed': (e) =>
    `made ${e.target ?? 'someone'} ${e.detail.role === 'admin' ? 'an admin' : e.detail.role === 'auditor' ? 'an auditor' : 'a member'}`,
  'org.apps_restricted': (e) =>
    e.detail.on ? 'allowed only chosen apps for managed accounts' : 'allowed any app again',
  'org.app_allowed': () => 'allowed an app',
  'org.app_disallowed': () => 'removed an allowed app',
  'org.group_role_changed': (e) =>
    e.detail.role === 'admin' || e.detail.role === 'auditor'
      ? `made the members of “${str(e.detail.name, 'a group')}” ${e.detail.role === 'admin' ? 'admins' : 'auditors'}`
      : `stopped giving the members of “${str(e.detail.name, 'a group')}” a role`,
  'scim.account_deactivated': (e) => `deactivated ${e.target ?? 'an account'}`,
  'scim.account_reactivated': (e) => `reactivated ${e.target ?? 'an account'}`,
  'scim.account_deletion_scheduled': (e) =>
    `removed ${e.target ?? 'an account'}: deactivated, deleted in 30 days`,
  'scim.member_added': (e) => `added ${e.target ?? 'someone'}`,
  'scim.member_removed': (e) => `removed ${e.target ?? 'someone'}`,
  'authz.assigned': (e) =>
    `gave ${str(e.detail.principal, 'someone')} the role ${str(e.detail.role, '')}`,
  'authz.unassigned': (e) =>
    `took the role ${str(e.detail.role, '')} back from ${str(e.detail.principal, 'someone')}`,
  'authz.role_created': (e) => `created the role “${str(e.detail.name, '')}”`,
  'authz.group_created': () => 'created a group',
  'authz.group_deleted': () => 'deleted a group',
  'authz.group_member_added': (e) => `added ${e.target ?? 'someone'} to a group`,
  'authz.group_member_removed': (e) => `removed ${e.target ?? 'someone'} from a group`,
  'authz.role_deleted': (e) => `deleted the role “${str(e.detail.name, '')}”`,
  'org.service_account_created': (e) =>
    `created a service account (${str(e.detail.service_account, '')})`,
  'org.service_account_deleted': (e) =>
    `deleted a service account (${str(e.detail.service_account, '')})`,
  'org.service_account_credential_added': (e) =>
    `added a credential to a service account (${str(e.detail.service_account, '')})`,
  'org.service_account_credential_removed': (e) =>
    `removed a credential from a service account (${str(e.detail.service_account, '')})`,
  'org.service_account_updated': (e) =>
    `changed a service account (${str(e.detail.service_account, '')})`,
  'scim.user_created': () => 'provisioned a person',
  'scim.user_updated': () => 'updated a person',
  'scim.user_deleted': () => 'deprovisioned a person',
};

/** What happened in the organization, newest first (DESIGN §4.14): owners and admins only. */
export function orgActivityPage(params: {
  org: Organization;
  role: OrgRole;
  entries: ActivityEntry[];
  now: number;
  /** Owners: the audit stream (DESIGN §4.23). */
  stream?: AuditStream | null;
  /** A just-created signing secret: shown once. */
  secret?: string;
  notice?: string | undefined;
  error?: string | undefined;
}): string {
  const base = `/orgs/${escapeHtml(params.org.id)}`;
  const rows = params.entries
    .map((e) => {
      const what = ACTIVITY[e.event]?.(e) ?? e.event;
      const who = e.event.startsWith('scim.')
        ? 'Directory sync'
        : e.event === 'org.sso_expiry_warned' ||
            e.event === 'org.saml_metadata_refreshed' ||
            e.event.startsWith('admin.')
          ? '2earl'
          : (e.actor ?? 'Someone');
      return (
        '<li class="activity-row">' +
        `<time datetime="${new Date(e.at * 1000).toISOString()}">${escapeHtml(formatDateTime(e.at))}</time>` +
        `<p><strong>${escapeHtml(who)}</strong> <span>${escapeHtml(what)}</span></p>` +
        '</li>'
      );
    })
    .join('');
  const download = (days: number) =>
    `<a href="${base}/activity/export?days=${String(days)}&amp;format=csv">CSV</a> · ` +
    `<a href="${base}/activity/export?days=${String(days)}&amp;format=json">JSON</a>`;
  return page(
    `${params.org.name}: activity`,
    orgHeader(params.org, params.role, 'activity') +
      flash(params) +
      (params.secret
        ? '<div class="secret-once" role="status"><p><strong>Your signing secret.</strong> Put it in your receiving endpoint now: it isn’t shown again.</p>' +
          `<p><code class="secret">${escapeHtml(params.secret)}</code></p></div>`
        : '') +
      '<section class="section section-first" aria-labelledby="activity-heading">' +
      '<h2 id="activity-heading" class="visually-hidden">Activity</h2>' +
      (rows
        ? `<ol class="activity">${rows}</ol>`
        : '<p class="empty">Nothing yet. Invitations, role changes, members joining and leaving, directory changes, and the sign-ins of accounts you manage appear here.</p>') +
      '<p class="note">The latest 200 events of the last 90 days, newest first. The sign-ins and security changes of accounts your organization manages are included.</p>' +
      '</section>' +
      '<section class="section" aria-labelledby="download-heading">' +
      '<h2 id="download-heading">Download the log</h2>' +
      '<p class="section-text">Every event, not only the latest 200, with times, people, apps and network prefixes. The log keeps 90 days; download it or stream it to keep it longer.</p>' +
      '<dl class="details">' +
      `<dt>Last 7 days</dt><dd>${download(7)}</dd>` +
      `<dt>Last 30 days</dt><dd>${download(30)}</dd>` +
      `<dt>Last 90 days</dt><dd>${download(90)}</dd>` +
      '</dl></section>' +
      (params.role === 'owner' ? streamSection(base, params.stream ?? null) : ''),
    { section: 'Organization' },
  );
}

/** Streaming the log to the organization's security monitoring (DESIGN §4.23). */
function streamSection(base: string, stream: AuditStream | null): string {
  const status = !stream
    ? 'Not set up'
    : !stream.enabled
      ? 'Paused'
      : stream.failures > 0
        ? `Failing: the last ${String(stream.failures)} ${stream.failures === 1 ? 'try' : 'tries'} got ${stream.lastStatus ?? 'no answer'}. Retrying, nothing is skipped.`
        : stream.lastDeliveredAt
          ? `Working: last delivered ${formatDateTime(stream.lastDeliveredAt)}`
          : 'Waiting for the first events';
  const statusTag = !stream
    ? '<span class="tag tag-muted">Not set up</span>'
    : !stream.enabled
      ? '<span class="tag tag-muted">Paused</span>'
      : stream.failures > 0
        ? '<span class="tag tag-warn">Failing</span>'
        : '<span class="tag tag-good">Active</span>';
  const categoryLabel: Record<StreamCategory, string> = {
    login: 'Sign-in & MFA',
    org: 'Organization & members',
    authz: 'Roles & access',
    iam: 'IAM policies',
    directory: 'Directory & SSO',
    machine: 'Service accounts & API keys',
  };
  const selectedCats = new Set(stream?.eventFilter ?? []);
  return (
    '<section class="section" aria-labelledby="stream-heading">' +
    `<h2 id="stream-heading">Stream to your security monitoring ${statusTag}</h2>` +
    '<p class="section-text">New events are sent within a minute to a public HTTPS endpoint of yours that accepts JSON (Splunk HEC, Datadog, Microsoft Sentinel, or your own webhook), in signed batches of up to 500. Failed deliveries are retried with exponential backoff until accepted.</p>' +
    '<dl class="details">' +
    `<dt>Status</dt><dd>${escapeHtml(status)}</dd>` +
    '<dt>Signing headers</dt><dd><code>X-2earl-Signature: t=&lt;unix&gt;,v1=&lt;HMAC-SHA256&gt;</code> · <code>X-2earl-Timestamp</code> · <code>X-2earl-Org</code> · <code>X-2earl-Delivery</code></dd>' +
    (stream?.hasAuthHeader
      ? `<dt>Auth header</dt><dd><code>${escapeHtml(stream.authHeaderName ?? '')}</code> <span class="tag tag-good">Configured</span></dd>`
      : '') +
    '</dl>' +
    `<form method="post" action="${base}/activity/stream" class="stack-form">` +
    '<label class="field"><span>Endpoint URL (public HTTPS only)</span>' +
    `<input name="url" type="url" required maxlength="1000" autocomplete="off" spellcheck="false" placeholder="https://siem.example.com/2earl" value="${escapeHtml(stream?.url ?? '')}"></label>` +
    '<fieldset class="choices"><legend>Event categories (leave all unchecked to stream everything)</legend>' +
    '<div class="stream-filters">' +
    STREAM_CATEGORIES.map(
      (cat) =>
        `<label class="confirm"><input type="checkbox" name="categories" value="${cat}"${selectedCats.has(cat) ? ' checked' : ''}><span>${categoryLabel[cat]}</span></label>`,
    ).join('') +
    '</div></fieldset>' +
    '<details class="disclosure"><summary>Custom authentication header (optional, for Splunk / Datadog / API key)</summary>' +
    '<div class="stream-auth-grid">' +
    '<label class="field"><span>Header name</span>' +
    `<input name="auth_header_name" type="text" maxlength="64" autocomplete="off" spellcheck="false" placeholder="Authorization" value="${escapeHtml(stream?.authHeaderName ?? '')}"></label>` +
    '<label class="field"><span>Header value (encrypted at rest)</span>' +
    `<input name="auth_header_value" type="password" maxlength="500" autocomplete="new-password" placeholder="${stream?.hasAuthHeader ? 'Leave blank to keep existing value' : 'Bearer … or Splunk …'}"></label>` +
    '</div>' +
    (stream?.hasAuthHeader
      ? '<label class="confirm"><input type="checkbox" name="clear_auth_header" value="1"><span>Remove saved authentication header</span></label>'
      : '') +
    '</details>' +
    `<label class="confirm"><input type="checkbox" name="enabled" value="on"${!stream || stream.enabled ? ' checked' : ''}><span>Send events</span></label>` +
    '<div class="consent-actions">' +
    `<button class="button primary" type="submit" name="action" value="save">${stream ? 'Save stream' : 'Create the stream'}</button>` +
    (stream
      ? '<button class="button secondary" type="submit" name="action" value="test" formnovalidate>Send a test event</button>' +
        '<button class="button secondary" type="submit" name="action" value="rotate">Rotate signing secret</button>' +
        '<button class="button danger-outline" type="submit" name="action" value="delete" formnovalidate>Remove</button>'
      : '') +
    '</div></form></section>'
  );
}

/** Deleting an account the organization manages (DESIGN §4.18): owners, with a confirmation. */
export function deleteManagedAccountPage(params: {
  org: Organization;
  member: Member;
  error?: string;
}): string {
  const base = `/orgs/${escapeHtml(params.org.id)}`;
  const who = params.member.name ?? params.member.email ?? 'this account';
  return page(
    'Delete account',
    `<p class="crumb"><a href="${base}">${escapeHtml(params.org.name)}</a></p>` +
      `<h1>Delete ${escapeHtml(who)}’s account</h1>` +
      '<p class="lede">The 2earl account and everything in it are deleted now, in every 2earl service, and every connected app loses access. It can’t be restored. Deactivating keeps the account instead.</p>' +
      (params.member.name && params.member.email
        ? `<p class="section-text">${escapeHtml(params.member.email)}</p>`
        : '') +
      flash({ error: params.error }) +
      `<form method="post" action="${base}/accounts/delete" class="delete-form">` +
      hidden({ user: params.member.userId }) +
      '<label class="confirm"><input type="checkbox" name="confirm" value="on" required>' +
      '<span>I want to delete this account and its data for good.</span></label>' +
      '<div class="consent-actions"><button class="button danger" type="submit">Delete account</button>' +
      `<a class="button secondary" href="${base}">Keep it</a></div>` +
      '</form>',
    { section: 'Organization' },
  );
}

export function deleteOrgPage(params: {
  org: Organization;
  members: number;
  error?: string;
}): string {
  const base = `/orgs/${escapeHtml(params.org.id)}`;
  return page(
    'Delete organization',
    `<p class="crumb"><a href="${base}">${escapeHtml(params.org.name)}</a></p>` +
      `<h1>Delete “${escapeHtml(params.org.name)}”</h1>` +
      `<p class="lede">The organization, its ${String(params.members)} ${params.members === 1 ? 'membership' : 'memberships'} and its open invitations are deleted now, and 2earl services are told to delete what they keep for it. It can’t be restored. Everyone keeps their own 2earl account.</p>` +
      flash({ error: params.error }) +
      `<form method="post" action="${base}/delete" class="delete-form">` +
      '<label class="field"><span>Type the organization’s name to confirm</span>' +
      `<input name="name" type="text" required maxlength="${String(ORG_NAME_MAX)}" autocomplete="off" spellcheck="false"></label>` +
      '<div class="consent-actions"><button class="button danger" type="submit">Delete organization</button>' +
      `<a class="button secondary" href="${base}">Keep it</a></div>` +
      '</form>',
    { section: 'Organization' },
  );
}

/** Someone opened an invitation link while signed in. */
export function invitationPage(params: {
  token: string;
  invitation: InvitationView;
  signedInAs: string | null;
  wrongAddress?: boolean;
}): string {
  const inv = params.invitation;
  const action = `/invite/${escapeHtml(params.token)}`;
  return page(
    `Join ${inv.orgName}`,
    `<h1>Join “${escapeHtml(inv.orgName)}”</h1>` +
      `<p class="lede">${escapeHtml(inv.inviter ?? 'Someone')} invited ${escapeHtml(inv.email)} to join this organization as ${inv.role === 'admin' ? 'an admin' : inv.role === 'auditor' ? 'an auditor' : 'a member'}. ${escapeHtml(ROLE_HELP[inv.role])}</p>` +
      (params.wrongAddress
        ? `<p class="warning" role="alert">You’re signed in as ${escapeHtml(params.signedInAs ?? 'another account')}, which doesn’t sign in with ${escapeHtml(inv.email)}. Sign in with the account that uses that address, or add the address to this account first.</p>` +
          '<div class="consent-actions">' +
          '<a class="button secondary" href="/account/methods/email">Add an email address</a>' +
          '<form method="post" action="/logout"><button class="button secondary" type="submit">Sign out</button></form>' +
          '</div>'
        : '<p class="section-text">Members of the organization will see your name and email address, and you’ll see theirs. Your account stays yours: you can leave at any time.</p>' +
          `<form method="post" action="${action}" class="consent-actions">` +
          '<button class="button primary" type="submit" name="decision" value="accept">Join organization</button>' +
          '<button class="button secondary" type="submit" name="decision" value="decline">Decline</button>' +
          '</form>') +
      `<p class="fine">This invitation works until ${formatDate(inv.expiresAt)}.</p>`,
    { section: 'Organization' },
  );
}

/** Domains and directory sync (SCIM, DESIGN §4.16), for owners. */
export function directoryPage(params: {
  org: Organization;
  issuer: string;
  domains: OrgDomain[];
  tokens: ScimTokenInfo[];
  provisioned: { active: number; waiting: number; inactive: number };
  saml: SamlView | null;
  oidc: OidcView | null;
  now: number;
  managed: { managed: number; deactivated: number; requireSso: boolean };
  policy: OrgPolicy;
  groups?: GroupSummary[];
  apps?: AppsView;
  newToken?: string;
  notice?: string | undefined;
  error?: string | undefined;
}): string {
  const base = `/orgs/${escapeHtml(params.org.id)}`;
  const domainRows = params.domains
    .map(
      (d) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(d.domain)} ` +
        (d.verifiedAt !== null
          ? '<span class="tag">Verified</span>'
          : '<span class="tag tag-muted">Not verified</span>') +
        (d.managedAt !== null ? ' <span class="tag">Accounts managed</span>' : '') +
        '</p>' +
        (d.verifiedAt !== null
          ? `<p class="app-meta">Verified ${formatDate(d.verifiedAt)}</p>`
          : '<p class="app-meta">Add this TXT record to the domain’s DNS, then check:</p>' +
            `<p class="app-meta"><code>${escapeHtml(challengeRecordName(d.domain))}</code> TXT <code>${escapeHtml(d.challenge)}</code></p>`) +
        '</div><div class="row-actions">' +
        (d.verifiedAt === null
          ? `<form method="post" action="${base}/domains/verify">${hidden({ domain: d.domain })}<button class="button secondary small" type="submit">Check DNS</button></form>`
          : '') +
        `<form method="post" action="${base}/domains/remove">${hidden({ domain: d.domain })}<button class="button secondary small" type="submit">Remove</button></form>` +
        '</div></li>',
    )
    .join('');
  const tokenRows = params.tokens
    .map(
      (t) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name"><code>${escapeHtml(t.id)}</code></p>` +
        `<p class="app-meta">Created ${formatDate(t.createdAt)} · ${t.lastUsedAt ? `last used ${formatDate(t.lastUsedAt)}` : 'never used'}</p>` +
        '</div><div class="row-actions">' +
        `<form method="post" action="${base}/scim-tokens/revoke">${hidden({ token: t.id })}<button class="button secondary small" type="submit">Revoke</button></form>` +
        '</div></li>',
    )
    .join('');
  const verified = params.domains.some((d) => d.verifiedAt !== null);
  const p = params.provisioned;
  return page(
    'Domains and directory sync',
    orgHeader(params.org, 'owner', 'directory') +
      flash(params) +
      '<p class="lede">Verify your company’s domains, manage the 2earl accounts at them, connect your directory (Okta, Microsoft Entra ID or any SCIM 2.0 client) and your single sign-on.</p>' +
      '<nav class="jump-nav" aria-label="On this page">' +
      '<a href="#domains-heading">Domains</a>' +
      '<a href="#managed-heading">Managed accounts</a>' +
      '<a href="#saml-heading">Single sign-on</a>' +
      '<a href="#scim-heading">Directory sync</a>' +
      '<a href="#policy-heading">Security rules</a>' +
      '<a href="#apps-heading">Allowed apps</a>' +
      '</nav>' +
      setupList({
        verified,
        managed: params.domains.some((d) => d.managedAt !== null),
        sso: params.saml?.enabled === true || params.oidc?.enabled === true,
        directory: params.tokens.length > 0,
        rules: !isDefaultPolicy(params.policy),
      }) +
      '<section class="section" aria-labelledby="domains-heading">' +
      '<h2 id="domains-heading">Domains</h2>' +
      (domainRows ? `<ul class="admin-list">${domainRows}</ul>` : '') +
      `<form method="post" action="${base}/domains" class="inline-form">` +
      '<label class="field"><span>Domain</span><input name="domain" type="text" required maxlength="253" placeholder="example.com" autocomplete="off" spellcheck="false"></label>' +
      '<button class="button secondary" type="submit">Add domain</button></form>' +
      '</section>' +
      // In the order of the setup steps.
      managedSection(
        base,
        params.domains,
        params.managed,
        params.saml?.enabled === true || params.oidc?.enabled === true,
      ) +
      samlSection(
        base,
        params.issuer,
        params.org.id,
        verified,
        params.saml,
        params.oidc,
        params.now,
      ) +
      '<section class="section" aria-labelledby="scim-heading">' +
      '<h2 id="scim-heading">Directory sync (SCIM 2.0)</h2>' +
      '<dl class="details">' +
      `<dt>Base URL</dt><dd><code>${escapeHtml(params.issuer)}/scim/v2</code></dd>` +
      '<dt>Authentication</dt><dd>Bearer token (below)</dd>' +
      `<dt>From your directory</dt><dd>${String(p.active)} active · ${String(p.waiting)} without a 2earl account yet · ${String(p.inactive)} deactivated</dd>` +
      '</dl>' +
      (params.newToken
        ? '<div class="secret-once" role="status"><p><strong>Your new token.</strong> Copy it into your directory now: it isn’t shown again.</p>' +
          `<p><code class="secret">${escapeHtml(params.newToken)}</code></p></div>`
        : '') +
      (tokenRows ? `<ul class="admin-list">${tokenRows}</ul>` : '') +
      (verified
        ? `<form method="post" action="${base}/scim-tokens" class="actions"><button class="button secondary" type="submit">Create a token</button></form>` +
          '<p class="note">Up to two tokens, so you can rotate: create the new one, put it in your directory, then revoke the old one.</p>'
        : '<p class="note">Verify a domain first.</p>') +
      groupsBlock(base, params.groups ?? []) +
      '</section>' +
      policySection(
        base,
        params.policy,
        params.managed.managed,
        params.domains.some((d) => d.managedAt !== null),
      ) +
      (params.apps
        ? appsSection(
            base,
            params.apps,
            params.groups ?? [],
            params.domains.some((d) => d.managedAt !== null),
          )
        : ''),
    { section: 'Organization' },
  );
}

/** Managing the accounts at verified domains, and required SSO (DESIGN §4.18). */
function managedSection(
  base: string,
  domains: OrgDomain[],
  counts: { managed: number; deactivated: number; requireSso: boolean },
  ssoOn: boolean,
): string {
  const verified = domains.filter((d) => d.verifiedAt !== null);
  const rows = verified
    .map(
      (d) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(d.domain)}</p>` +
        `<p class="app-meta">${d.managedAt !== null ? `Managed since ${formatDate(d.managedAt)}` : 'Not managed: accounts there belong to their people'}</p>` +
        '</div><div class="row-actions">' +
        `<form method="post" action="${base}/domains/manage" class="${d.managedAt !== null ? '' : 'manage-form'}">` +
        hidden({ domain: d.domain, on: d.managedAt !== null ? '0' : '1' }) +
        (d.managedAt !== null
          ? '<button class="button secondary small" type="submit">Stop managing</button>'
          : '<label class="confirm small"><input type="checkbox" name="accept" value="on" required>' +
            '<span>We accept 2earl’s <a href="https://2earl.com/dpa">data processing terms</a> for these accounts</span></label>' +
            '<button class="button secondary small" type="submit">Manage accounts</button>') +
        '</form></div></li>',
    )
    .join('');
  return (
    '<section class="section" aria-labelledby="managed-heading">' +
    '<h2 id="managed-heading">Managed accounts</h2>' +
    '<p class="section-text">Manage the 2earl accounts at a verified domain. New accounts there are managed from the start; people who already have one choose at their next sign-in, or keep it their own by removing the address. You can deactivate and delete managed accounts, and require your single sign-on. People can always download their data.</p>' +
    (verified.length > 0
      ? '<dl class="details">' +
        `<dt>Accounts</dt><dd>${String(counts.managed)} managed · ${String(counts.deactivated)} deactivated</dd>` +
        '</dl>' +
        `<ul class="admin-list">${rows}</ul>` +
        '<h3 class="subhead">Require single sign-on</h3>' +
        (ssoOn
          ? `<form method="post" action="${base}/require-sso" class="stack-form">` +
            `<label class="confirm"><input type="checkbox" name="on" value="1"${counts.requireSso ? ' checked' : ''}>` +
            '<span>Managed accounts sign in only through your identity provider. Owners can still sign in other ways, so a broken identity provider can’t lock you out. Sessions started another way end at once.</span></label>' +
            '<div class="consent-actions"><button class="button secondary" type="submit">Save setting</button></div></form>'
          : `<p class="note">${counts.requireSso ? 'Required, but single sign-on is off, so it doesn’t apply. ' : ''}Turn on single sign-on below first.</p>`)
      : '<p class="note">Verify a domain first.</p>') +
    '</section>'
  );
}

export interface SetupState {
  verified: boolean;
  managed: boolean;
  sso: boolean;
  directory: boolean;
  rules: boolean;
}

/** The company setup, in order: each step needs the ones before it (DESIGN §4.16–§4.19). */
function setupSteps(state: SetupState) {
  return [
    {
      done: state.verified,
      anchor: 'domains-heading',
      title: 'Verify a domain',
      text: 'Prove your company controls it, with a DNS record.',
    },
    {
      done: state.managed,
      anchor: 'managed-heading',
      title: 'Manage the accounts at it',
      text: 'Accounts at the domain become your organization’s to deactivate and delete.',
    },
    {
      done: state.sso,
      anchor: 'saml-heading',
      title: 'Connect single sign-on',
      text: 'People sign in through your identity provider (OpenID Connect or SAML 2.0).',
    },
    {
      done: state.directory,
      anchor: 'scim-heading',
      title: 'Connect your directory',
      text: 'Joiners get an account, leavers lose access at once (SCIM 2.0).',
    },
    {
      done: state.rules,
      anchor: 'rules-heading',
      title: 'Set security rules',
      text: 'Second factor, passkeys, session length, ways in, networks.',
    },
  ];
}

function setupList(state: SetupState): string {
  const steps = setupSteps(state);
  const next = steps.findIndex((step) => !step.done);
  return (
    '<nav class="setup" aria-labelledby="setup-heading">' +
    `<h2 id="setup-heading" class="visually-hidden">Setup</h2><ol class="setup-steps">` +
    steps
      .map(
        (step, i) =>
          `<li class="${step.done ? 'is-done' : i === next ? 'is-next' : ''}">` +
          `<a href="#${step.anchor}"><span class="setup-title">${step.title}</span>` +
          `<span class="setup-text">${step.done ? 'Done' : step.text}</span></a></li>`,
      )
      .join('') +
    '</ol></nav>'
  );
}

export interface AppsView {
  restrict: boolean;
  allowed: { clientId: string; name: string; groupId: string; groupName: string | null }[];
  /** Apps managed people connected recently and that aren't allowed for everyone yet. */
  inUse: { clientId: string; name: string }[];
}

/** Which apps managed accounts may use (DESIGN §4.22). */
function appsSection(
  base: string,
  apps: AppsView,
  groups: GroupSummary[],
  managing: boolean,
): string {
  const who = (groupId: string, groupName: string | null) =>
    groupId === '' ? 'Everyone' : `Members of “${escapeHtml(groupName ?? 'a removed group')}”`;
  const groupSelect = (inRow: boolean) =>
    `<select name="group" aria-label="Who may use it"${inRow ? ' class="role-select"' : ''}>` +
    '<option value="">Everyone</option>' +
    groups
      .map((g) => `<option value="${escapeHtml(g.id)}">Members of “${escapeHtml(g.name)}”</option>`)
      .join('') +
    '</select>';
  const allowedRows = apps.allowed
    .map(
      (a) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(a.name)}</p>` +
        `<p class="app-meta">${who(a.groupId, a.groupName)} · <code>${escapeHtml(a.clientId)}</code></p>` +
        '</div><div class="row-actions">' +
        `<form method="post" action="${base}/apps">` +
        hidden({ action: 'remove', client_id: a.clientId, group: a.groupId }) +
        '<button class="button secondary small" type="submit">Remove</button></form>' +
        '</div></li>',
    )
    .join('');
  const inUseRows = apps.inUse
    .map(
      (a) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name">${escapeHtml(a.name)}</p>` +
        `<p class="app-meta"><code>${escapeHtml(a.clientId)}</code></p>` +
        '</div><div class="row-actions">' +
        `<form method="post" action="${base}/apps" class="manage-form">` +
        hidden({ action: 'allow', client_id: a.clientId }) +
        groupSelect(true) +
        '<button class="button secondary small" type="submit">Allow</button></form>' +
        '</div></li>',
    )
    .join('');
  return (
    '<section class="section" aria-labelledby="apps-heading">' +
    '<h2 id="apps-heading">Apps</h2>' +
    '<p class="section-text">Choose which apps the accounts you manage may connect, owners’ too. Apps that aren’t allowed lose access within 15 minutes.</p>' +
    (!managing
      ? '<p class="note">Available once you manage the accounts at a domain (step 2 above).</p>'
      : `<form method="post" action="${base}/apps" class="stack-form">` +
        hidden({ action: 'restrict' }) +
        `<label class="confirm"><input type="checkbox" name="on" value="1"${apps.restrict ? ' checked' : ''}>` +
        '<span><strong>Only allow the apps below</strong><br><span class="hint">Off: managed accounts may connect any app.</span></span></label>' +
        '<div class="consent-actions"><button class="button secondary" type="submit">Save app rule</button></div></form>' +
        '<h3 class="subhead">Allowed</h3>' +
        (allowedRows
          ? `<ul class="admin-list">${allowedRows}</ul>`
          : '<p class="note">No apps allowed yet.</p>') +
        (inUseRows
          ? '<h3 class="subhead">In use by your people</h3>' +
            `<ul class="admin-list">${inUseRows}</ul>`
          : '') +
        '<h3 class="subhead">Allow another app</h3>' +
        `<form method="post" action="${base}/apps" class="stack-form">` +
        hidden({ action: 'allow' }) +
        '<label class="field"><span>Client ID</span>' +
        '<input name="client_id" type="text" required maxlength="500" autocomplete="off" spellcheck="false" placeholder="The app’s client ID, or its https client metadata URL"></label>' +
        `<label class="field"><span>Who may use it</span>${groupSelect(false)}</label>` +
        '<div class="consent-actions"><button class="button secondary" type="submit">Allow</button></div></form>') +
    '</section>'
  );
}

/** Groups from the directory, and the role each gives (DESIGN §4.21, §4.28). */
function groupsBlock(base: string, groups: GroupSummary[]): string {
  const deciding = groups.some((g) => g.role !== null);
  const badge = (role: GroupSummary['role']) =>
    role
      ? ` <span class="role-badge role-${role}">${role === 'admin' ? 'Admin' : 'Auditor'}</span>`
      : '';
  return (
    '<h3 class="subhead">Groups and roles</h3>' +
    (groups.length === 0
      ? '<p class="note">Groups your directory sends appear here. Give a group the admin or auditor role, and your directory decides who has it.</p>'
      : '<p class="section-text">' +
        (deciding
          ? 'Your directory decides roles: members of a group marked admin are admins, of one marked auditor are auditors (admin wins), and everyone else it provisioned is a member. Owners never change.'
          : 'Mark a group admin or auditor, and your directory decides who has that role. Owners never change.') +
        '</p>' +
        '<ul class="admin-list">' +
        groups
          .map(
            (g) =>
              '<li class="admin-row"><div class="app-main">' +
              `<p class="app-name">${escapeHtml(g.name)}${badge(g.role)}</p>` +
              `<p class="app-meta">${String(g.members)} ${g.members === 1 ? 'person' : 'people'}</p>` +
              '</div><div class="row-actions">' +
              `<form method="post" action="${base}/groups/role" class="inline-form">` +
              hidden({ group: g.id }) +
              `<select name="role" aria-label="Role for ${escapeHtml(g.name)}">` +
              (
                [
                  ['', 'No role'],
                  ['auditor', 'Auditors'],
                  ['admin', 'Admins'],
                ] as const
              )
                .map(
                  ([value, label]) =>
                    `<option value="${value}"${(g.role ?? '') === value ? ' selected' : ''}>${label}</option>`,
                )
                .join('') +
              '</select>' +
              '<button class="button secondary small" type="submit">Save</button></form>' +
              '</div></li>',
          )
          .join('') +
        '</ul>')
  );
}

/** Security rules for managed accounts (DESIGN §4.19) — works for both @2earl.com login accounts and managed domains. */
function policySection(
  base: string,
  policy: OrgPolicy,
  managedCount: number,
  hasManagedDomain: boolean,
): string {
  const check = (name: string, on: boolean, label: string, hint: string) =>
    `<label class="confirm"><input type="checkbox" name="${name}" value="1"${on ? ' checked' : ''}>` +
    `<span><strong>${label}</strong><br><span class="hint">${hint}</span></span></label>`;
  const methodLabel: Record<PolicyMethod, string> = {
    google: 'Google',
    email: 'A code by email',
    passkey: 'A passkey',
    password: 'Email and password (including @2earl.com login accounts)',
  };
  const hours = (h: number) => (h < 24 ? `${String(h)} hours` : `${String(h / 24)} days`);
  const coverageNote =
    managedCount > 0
      ? `<p class="note">Currently applies to <strong>${String(managedCount)}</strong> managed ${managedCount === 1 ? 'account' : 'accounts'} (both @2earl.com login accounts and managed-domain accounts).</p>`
      : hasManagedDomain
        ? '<p class="note">Applies automatically to managed-domain accounts and any @2earl.com login accounts you create.</p>'
        : '<p class="note">You can configure these rules right away — no domain or SSO is required. They apply automatically to every @2earl.com login account you create and any managed domain you add later.</p>';
  return (
    '<section class="section" aria-labelledby="policy-heading">' +
    '<h2 id="policy-heading">Security rules</h2>' +
    '<p class="section-text">Set sign-in, second-factor, session, and network rules for the accounts your organization manages. Owners keep every sign-in method and network so you can’t lock yourself out; second-factor rules and session length apply to owners too.</p>' +
    coverageNote +
    `<form method="post" action="${base}/policy" class="stack-form">` +
    '<fieldset class="choices"><legend>Second factor</legend>' +
    check(
      'require_factor',
      policy.requireFactor,
      'Require a second factor',
      'People without one add a passkey or an authenticator app before going on.',
    ) +
    check(
      'passkeys_only',
      policy.passkeysOnly,
      'Require a passkey',
      'Phishing-resistant. Authenticator-app codes stop counting once someone has a passkey; recovery codes still work.',
    ) +
    '</fieldset>' +
    '<fieldset class="choices"><legend>Ways to sign in</legend>' +
    '<p class="hint">Single sign-on is always allowed while it’s on. Keep “Email and password” checked if you use @2earl.com login accounts.</p>' +
    POLICY_METHODS.map(
      (m) =>
        `<label class="confirm"><input type="checkbox" name="methods" value="${m}"${policy.methods.includes(m) ? ' checked' : ''}><span>${methodLabel[m]}</span></label>`,
    ).join('') +
    '</fieldset>' +
    '<label class="field"><span>Sessions last</span>' +
    '<select name="session_hours">' +
    `<option value=""${policy.sessionHours === null ? ' selected' : ''}>7 days (2earl’s default)</option>` +
    SESSION_HOURS.map(
      (h) =>
        `<option value="${String(h)}"${policy.sessionHours === h ? ' selected' : ''}>${hours(h)}</option>`,
    ).join('') +
    '</select><span class="hint">Counted from sign-in. Sessions end after 12 hours unused in any case.</span></label>' +
    '<label class="field"><span>Allowed networks</span>' +
    `<textarea name="ip_ranges" rows="3" spellcheck="false" placeholder="203.0.113.0/24&#10;2001:db8::/32">${escapeHtml(policy.ipRanges.join('\n'))}</textarea>` +
    `<span class="hint">One range per line (IPv4 or IPv6, CIDR), up to ${String(MAX_RANGES)}. Empty: anywhere. Apps that people connected keep working elsewhere.</span></label>` +
    '<div class="consent-actions"><button class="button primary" type="submit">Save rules</button></div>' +
    '</form>' +
    '</section>'
  );
}

export interface SamlView {
  idpEntityId: string;
  ssoUrl: string;
  certificate: string;
  certificateNext: string | null;
  certificateExpiresAt: number | null;
  certificateNextExpiresAt: number | null;
  metadataUrl: string | null;
  metadataCheckedAt: number | null;
  metadataError: string | null;
  enabled: boolean;
}

export interface OidcView {
  issuer: string;
  clientId: string;
  secretExpiresAt: number | null;
  enabled: boolean;
}

/** When the metadata was last read, and why it failed if it did. */
function metadataStatus(saml: SamlView | null, now: number): string {
  if (!saml?.metadataUrl || saml.metadataCheckedAt === null) return '';
  const when =
    now - saml.metadataCheckedAt < 86_400 * 2
      ? 'recently'
      : `on ${escapeHtml(formatDate(saml.metadataCheckedAt))}`;
  return saml.metadataError
    ? ` <span class="field-error">Last read ${when}: ${escapeHtml(saml.metadataError)}</span>`
    : ` <span class="tag tag-muted">Last read ${when}</span>`;
}

/** "Expires 19 December 2027", flagged when it's within 30 days or past. */
function expiryText(at: number | null, now: number): string {
  if (at === null) return '';
  const date = formatDate(at);
  if (at <= now) return `<span class="tag tag-alert">Expired ${escapeHtml(date)}</span>`;
  if (at - now <= 30 * 86_400)
    return `<span class="tag tag-alert">Expires ${escapeHtml(date)}</span>`;
  return `<span class="tag tag-muted">Expires ${escapeHtml(date)}</span>`;
}

function samlSection(
  base: string,
  issuer: string,
  orgId: string,
  verified: boolean,
  saml: SamlView | null,
  oidc: OidcView | null,
  now: number,
): string {
  const sp = `${issuer}/saml/${encodeURIComponent(orgId)}`;
  const redirectUri = `${issuer}/sso/${encodeURIComponent(orgId)}/oidc`;
  const status = oidc?.enabled
    ? 'On, with OpenID Connect'
    : saml?.enabled
      ? 'On, with SAML 2.0'
      : 'Off';
  const oidcForm =
    `<details class="protocol"${oidc?.enabled || !saml?.enabled ? ' open' : ''}>` +
    '<summary>OpenID Connect: Microsoft Entra ID, Google Workspace, Okta and others</summary>' +
    '<dl class="details">' +
    `<dt>Redirect URI</dt><dd><code>${escapeHtml(redirectUri)}</code></dd>` +
    '<dt>Scopes</dt><dd><code>openid email profile</code></dd>' +
    '<dt>Client authentication</dt><dd>Client secret (basic)</dd>' +
    '</dl>' +
    `<form method="post" action="${base}/oidc" class="stack-form">` +
    '<label class="field"><span>Issuer URL</span>' +
    `<input name="issuer" type="url" required maxlength="500" autocomplete="off" spellcheck="false" placeholder="https://login.microsoftonline.com/<tenant ID>/v2.0" value="${escapeHtml(oidc?.issuer ?? '')}">` +
    '<span class="hint">Entra ID: https://login.microsoftonline.com/&lt;tenant ID&gt;/v2.0 · Google Workspace: https://accounts.google.com · Okta: https://&lt;your domain&gt;.okta.com</span></label>' +
    '<label class="field"><span>Client ID</span>' +
    `<input name="client_id" type="text" required maxlength="300" autocomplete="off" spellcheck="false" value="${escapeHtml(oidc?.clientId ?? '')}"></label>` +
    '<label class="field"><span>Client secret</span>' +
    `<input name="client_secret" type="password" maxlength="500" autocomplete="off"${oidc ? ' placeholder="Saved: leave empty to keep it"' : ' required'}></label>` +
    '<label class="field"><span>Client secret expires (optional)</span>' +
    `<input name="secret_expires" type="date" value="${dateValue(oidc?.secretExpiresAt ?? null)}">` +
    `<span class="hint">Entra ID’s secrets expire. Owners get an email 30, 7 and 1 days before. ${expiryText(oidc?.secretExpiresAt ?? null, now)}</span></label>` +
    `<label class="confirm"><input type="checkbox" name="enabled" value="on"${oidc?.enabled ? ' checked' : ''}><span>Let people sign in this way${saml?.enabled ? ' (turns SAML off)' : ''}</span></label>` +
    '<div class="consent-actions"><button class="button secondary" type="submit">Check and save</button></div>' +
    '</form></details>';
  const samlForm =
    `<details class="protocol"${saml?.enabled ? ' open' : ''}>` +
    '<summary>SAML 2.0</summary>' +
    '<dl class="details">' +
    `<dt>Entity ID</dt><dd><code>${escapeHtml(sp)}</code></dd>` +
    `<dt>Reply (ACS) URL</dt><dd><code>${escapeHtml(sp)}/acs</code> (HTTP-POST)</dd>` +
    '<dt>Name ID</dt><dd>The work email address</dd>' +
    (saml
      ? `<dt>Metadata</dt><dd><a href="${escapeHtml(sp)}/metadata">${escapeHtml(sp)}/metadata</a></dd>`
      : '') +
    '</dl>' +
    `<form method="post" action="${base}/saml" class="stack-form">` +
    '<label class="field"><span>Metadata URL (recommended)</span>' +
    `<input name="metadata_url" type="url" maxlength="1000" autocomplete="off" spellcheck="false" placeholder="https://" value="${escapeHtml(saml?.metadataUrl ?? '')}">` +
    `<span class="hint">Entra ID: “App Federation Metadata Url”. Okta: “Metadata URL” on the Sign On tab. 2earl reads the fields below from it, and again every day, so new signing certificates arrive by themselves. Leave it empty to enter them by hand.${metadataStatus(saml, now)}</span></label>` +
    '<label class="field"><span>Identity provider entity ID (issuer)</span>' +
    `<input name="idp_entity_id" type="text" maxlength="500" autocomplete="off" spellcheck="false" value="${escapeHtml(saml?.idpEntityId ?? '')}"></label>` +
    '<label class="field"><span>Sign-in URL (HTTP-Redirect)</span>' +
    `<input name="sso_url" type="url" maxlength="1000" autocomplete="off" spellcheck="false" value="${escapeHtml(saml?.ssoUrl ?? '')}"></label>` +
    `<label class="field"><span>Signing certificate (PEM or base64) ${expiryText(saml?.certificateExpiresAt ?? null, now)}</span>` +
    `<textarea name="certificate" rows="6" spellcheck="false">${escapeHtml(saml?.certificate ?? '')}</textarea></label>` +
    `<label class="field"><span>Next signing certificate (optional) ${expiryText(saml?.certificateNextExpiresAt ?? null, now)}</span>` +
    `<textarea name="certificate_next" rows="4" spellcheck="false">${escapeHtml(saml?.certificateNext ?? '')}</textarea>` +
    '<span class="hint">When your provider announces a new certificate, paste it here: both are accepted, so sign-in keeps working when it switches. Owners get an email 30, 7 and 1 days before the certificates expire.</span></label>' +
    `<label class="confirm"><input type="checkbox" name="enabled" value="on"${saml?.enabled ? ' checked' : ''}><span>Let people sign in this way${oidc?.enabled ? ' (turns OpenID Connect off)' : ''}</span></label>` +
    '<div class="consent-actions"><button class="button secondary" type="submit">Save single sign-on</button></div>' +
    '</form></details>';
  return (
    '<section class="section" aria-labelledby="saml-heading">' +
    '<h2 id="saml-heading">Single sign-on</h2>' +
    '<p class="section-text">People with an address at your verified domains sign in through your identity provider, with OpenID Connect or SAML 2.0: one at a time. A second factor they set up on 2earl is still asked for. Turning single sign-on off also lifts required single sign-on.</p>' +
    `<dl class="details"><dt>Status</dt><dd>${status}</dd>` +
    `<dt>Sign-in link for your app dashboard</dt><dd><code>${escapeHtml(issuer)}/sso/${escapeHtml(encodeURIComponent(orgId))}/start</code>` +
    '<br><span class="hint">Entra ID: the application’s “Sign on URL”. Okta: “Initiate login URI”, or a bookmark app. It starts sign-in through your provider, so the 2earl tile in My Apps or the Okta dashboard works.</span></dd></dl>' +
    (verified ? oidcForm + samlForm : '<p class="note">Verify a domain first.</p>') +
    '</section>'
  );
}
