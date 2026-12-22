import type { CheckExplanation } from './authz/engine';
import type { IamAttachment, IamPolicy } from './authz/iam';
import { flash, hidden, orgHeader } from './org-pages';
import type { Organization, OrgRole } from './orgs';
import { escapeHtml, formatDate, page } from './pages';

/**
 * Organization IAM Policies, Permission Boundaries, JIT Attachments, and Policy Simulator
 * (`/orgs/:org/iam`).
 */

export interface IamPrincipalOption {
  value: string; // "<type>:<id>"
  label: string;
}

export function orgIamPage(params: {
  org: Organization;
  role: OrgRole;
  policies: IamPolicy[];
  attachments: IamAttachment[];
  principals: IamPrincipalOption[];
  actions: string[];
  simulation?:
    | {
        action: string;
        principal: string;
        resource: string;
        result: CheckExplanation;
      }
    | undefined;
  notice?: string | undefined;
  error?: string | undefined;
}): string {
  const { org } = params;
  const active = org.status === 'active';
  const base = `/orgs/${escapeHtml(org.id)}`;
  const actionUrl = `${base}/iam`;
  const labelOf = new Map(params.principals.map((p) => [p.value, p.label]));

  const policyRows =
    params.policies.length === 0
      ? '<p class="empty">No IAM policies yet.</p>'
      : `<ul class="admin-list">${params.policies
          .map(
            (p) =>
              '<li class="admin-row"><div class="app-main">' +
              `<p class="app-name">${escapeHtml(p.name)} ` +
              `<span class="tag ${p.effect === 'deny' ? 'tag-warn' : 'tag-good'}">${p.effect === 'deny' ? 'Deny' : 'Allow'}</span>` +
              (p.condition?.aal2Within
                ? ' <span class="tag tag-muted">Requires second factor</span>'
                : '') +
              '</p>' +
              `<p class="app-meta">Actions: ${p.actions.map((a) => `<code>${escapeHtml(a)}</code>`).join(' ')}</p>` +
              `<p class="app-meta">Resources: ${p.resources.map((r) => `<code>${escapeHtml(r)}</code>`).join(' ')}</p>` +
              '</div>' +
              (active
                ? '<div class="row-actions">' +
                  `<form method="post" action="${actionUrl}">` +
                  hidden({ action: 'delete_policy', policy_id: p.id }) +
                  '<button class="button secondary small" type="submit">Delete</button></form>' +
                  '</div>'
                : '') +
              '</li>',
          )
          .join('')}</ul>`;

  const attachmentRows =
    params.attachments.length === 0
      ? '<p class="empty">No policy attachments yet.</p>'
      : `<ul class="admin-list">${params.attachments
          .map((a) => {
            const principalKey = `${a.principalType}:${a.principalId}`;
            const principalLabel = labelOf.get(principalKey) ?? principalKey;
            return (
              '<li class="admin-row"><div class="app-main">' +
              `<p class="app-name">${escapeHtml(a.policyName)} → ${escapeHtml(principalLabel)}` +
              (a.isBoundary ? ' <span class="tag tag-warn">Boundary</span>' : '') +
              (a.expiresAt
                ? ` <span class="tag tag-muted">Expires ${formatDate(a.expiresAt)}</span>`
                : '') +
              '</p>' +
              `<p class="app-meta"><code>${escapeHtml(a.principalType)}:${escapeHtml(a.principalId)}</code></p>` +
              '</div>' +
              (active
                ? '<div class="row-actions">' +
                  `<form method="post" action="${actionUrl}">` +
                  hidden({ action: 'detach_policy', attachment_id: a.id }) +
                  '<button class="button secondary small" type="submit">Detach</button></form>' +
                  '</div>'
                : '') +
              '</li>'
            );
          })
          .join('')}</ul>`;

  const principalOptions = params.principals
    .map((p) => `<option value="${escapeHtml(p.value)}">${escapeHtml(p.label)}</option>`)
    .join('');
  const sim = params.simulation;
  const simPrincipalOptions = params.principals
    .filter((p) => p.value.startsWith('user:') || p.value.startsWith('service_account:'))
    .map(
      (p) =>
        `<option value="${escapeHtml(p.value)}"${sim?.principal === p.value ? ' selected' : ''}>${escapeHtml(p.label)}</option>`,
    )
    .join('');
  const policyOptions = params.policies
    .map(
      (p) =>
        `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${p.effect === 'deny' ? 'Deny' : 'Allow'})</option>`,
    )
    .join('');
  const actionOptions = params.actions
    .map((a) => `<option value="${escapeHtml(a)}"></option>`)
    .join('');

  const simResult = sim
    ? `<div class="${sim.result.allowed ? 'notice' : 'warning'}" role="status">` +
      `<p><strong>${sim.result.allowed ? 'Allowed' : 'Denied'}</strong> (<code>${escapeHtml(sim.result.reason)}</code>) — ${escapeHtml(labelOf.get(sim.principal) ?? sim.principal)} — <code>${escapeHtml(sim.action)}</code> on <code>${escapeHtml(sim.resource)}</code>.</p>` +
      (sim.result.roles.length > 0
        ? `<p>Roles: ${sim.result.roles.map((r) => `<code>${escapeHtml(r)}</code>`).join(', ')}</p>`
        : '') +
      (sim.result.matchedPolicies.length > 0
        ? `<p>Matched policies: ${sim.result.matchedPolicies
            .map(
              (m) => `<code>${escapeHtml(m.name)}</code> (${m.isBoundary ? 'boundary' : m.effect})`,
            )
            .join(', ')}</p>`
        : '') +
      '</div>'
    : '';

  return page(
    `IAM policies · ${org.name}`,
    orgHeader(org, params.role, 'iam') +
      flash(params) +
      '<section class="section section-first" aria-labelledby="iam-policies-h">' +
      '<h2 id="iam-policies-h">IAM policies</h2>' +
      '<p class="section-text">Explicit Allow and Deny statements with wildcard actions, resource patterns, permission boundaries, and time-bound attachments. Explicit Deny always wins.</p>' +
      policyRows +
      (active
        ? `<details class="disclosure"><summary>Create IAM policy</summary><form method="post" action="${actionUrl}" class="stack-form">` +
          hidden({ action: 'create_policy' }) +
          '<label class="field"><span>Policy name</span><input name="name" type="text" required maxlength="80" placeholder="Deny KYC deletion"></label>' +
          '<label class="field"><span>Effect</span><select name="effect"><option value="allow">Allow</option><option value="deny">Deny</option></select></label>' +
          '<label class="field"><span>Actions (one per line, supports *)</span><textarea name="actions" rows="2" required spellcheck="false" placeholder="kyc:sessions.*"></textarea></label>' +
          '<label class="field"><span>Resources (one per line, * for all)</span><textarea name="resources" rows="2" required spellcheck="false">*</textarea></label>' +
          '<label class="confirm"><input type="checkbox" name="require_aal2" value="1"><span>Require recent second factor (AAL2)</span></label>' +
          '<button class="button primary" type="submit">Save policy</button></form></details>'
        : '') +
      '</section>' +
      '<section class="section" aria-labelledby="iam-attach-h">' +
      '<h2 id="iam-attach-h">Attachments and permission boundaries</h2>' +
      attachmentRows +
      (active && params.policies.length > 0 && params.principals.length > 0
        ? `<details class="disclosure"><summary>Attach policy</summary><form method="post" action="${actionUrl}" class="stack-form">` +
          hidden({ action: 'attach_policy' }) +
          `<label class="field"><span>Policy</span><select name="policy_id" required>${policyOptions}</select></label>` +
          `<label class="field"><span>Principal (user, group, or service account)</span><select name="principal" required>${principalOptions}</select></label>` +
          '<label class="confirm"><input type="checkbox" name="is_boundary" value="1"><span>Attach as permission boundary (caps maximum access)</span></label>' +
          '<label class="field"><span>Expires in minutes (optional, for temporary access)</span><input name="ttl_minutes" type="number" min="1" max="43200" placeholder="60"></label>' +
          '<button class="button secondary" type="submit">Attach policy</button></form></details>'
        : '') +
      '</section>' +
      '<section class="section" aria-labelledby="iam-sim-h">' +
      '<h2 id="iam-sim-h">Policy simulator</h2>' +
      '<p class="section-text">Test whether a user or service account is allowed to perform an action right now.</p>' +
      simResult +
      `<form method="post" action="${actionUrl}" class="stack-form">` +
      hidden({ action: 'simulate' }) +
      `<label class="field"><span>Principal</span><select name="principal" required>${simPrincipalOptions}</select></label>` +
      `<label class="field"><span>Action</span><input name="sim_action" type="text" list="iam-actions" required spellcheck="false" placeholder="kyc:sessions.read" value="${escapeHtml(sim?.action ?? '')}"></label>` +
      `<datalist id="iam-actions">${actionOptions}</datalist>` +
      '<div class="field-row">' +
      '<label class="field"><span>Resource type (optional)</span><input name="resource_type" type="text" spellcheck="false" placeholder="case"></label>' +
      '<label class="field"><span>Resource ID (optional)</span><input name="resource_id" type="text" spellcheck="false" placeholder="c_123"></label>' +
      '</div>' +
      '<button class="button secondary" type="submit">Simulate access</button></form>' +
      '</section>',
  );
}
