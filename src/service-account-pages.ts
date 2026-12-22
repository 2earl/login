import type { Credential } from './machine-credentials';
import { FEDERATION_PRESETS } from './machine-credentials';
import { flash, hidden, orgHeader } from './org-pages';
import type { Organization, OrgRole } from './orgs';
import { escapeHtml, formatDate, page } from './pages';
import { type ServiceAccountView } from './service-accounts';
import type { StsPolicy } from './sts-policies';
import { setting } from './config';

/**
 * Service accounts on the organization's pages (DESIGN §4.33): the list on Settings and one page
 * per account, where credentials are added and removed (rotation without a new client ID),
 * permissions and networks are changed, and the ways to get a token are shown with the account's
 * own client ID filled in. No script: the credential fields of every kind are shown, grouped, and a
 * stylesheet hides the ones that don't apply where the browser supports `:has()`.
 */

const KIND_LABEL: Record<Credential['kind'], string> = {
  secret: 'Secret',
  public_key: 'Public key',
  jwks_uri: 'JWK set URL',
  federated: 'Federated',
};

/** The fields that make one credential; `prefix` keeps two forms on a page apart. */
export function credentialFields(issuer: string): string {
  const presets = FEDERATION_PRESETS.map(
    (p) =>
      `<option value="${escapeHtml(p.issuer)}">${escapeHtml(p.name)}: ${escapeHtml(p.issuer)}</option>`,
  ).join('');
  return (
    '<fieldset class="field cred-kind"><legend>Authentication method</legend>' +
    '<div class="cred-cards">' +
    '<label class="cred-card"><input type="radio" name="credential_kind" value="public_key" checked><span><strong>Public key</strong> <span class="tag tag-good">Recommended</span><br><span class="hint">Your server signs a short JWT with its private key; 2earl stores only the public key (PEM, cert, or JWK).</span></span></label>' +
    '<label class="cred-card"><input type="radio" name="credential_kind" value="jwks_uri"><span><strong>JWK set URL</strong><br><span class="hint">2earl fetches your public keys from your HTTPS URL so you can rotate keys automatically.</span></span></label>' +
    '<label class="cred-card"><input type="radio" name="credential_kind" value="federated"><span><strong>Federated identity (OIDC)</strong><br><span class="hint">Secretless token exchange for GitHub Actions, GitLab CI, Google Cloud, or Kubernetes.</span></span></label>' +
    '<label class="cred-card"><input type="radio" name="credential_kind" value="secret"><span><strong>Client secret</strong><br><span class="hint">Shown once. Simplest to start with, though a key or federated identity is safer.</span></span></label>' +
    '</div></fieldset>' +
    '<div class="cred-group cred-public_key"><label class="field"><span>Public key</span>' +
    '<textarea name="public_key" rows="4" spellcheck="false" placeholder="-----BEGIN PUBLIC KEY-----&#10;MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE…&#10;-----END PUBLIC KEY-----"></textarea></label></div>' +
    '<div class="cred-group cred-jwks_uri"><label class="field"><span>JWK set URL (https)</span>' +
    '<input name="jwks_uri" type="url" placeholder="https://api.example.com/.well-known/jwks.json" autocomplete="off"></label></div>' +
    '<div class="cred-group cred-federated">' +
    `<label class="field"><span>Issuer</span><input name="issuer" type="url" list="issuer-presets" placeholder="https://token.actions.githubusercontent.com" autocomplete="off"></label><datalist id="issuer-presets">${presets}</datalist>` +
    '<label class="field"><span>Subject: exactly the token’s <code>sub</code></span><input name="subject" type="text" placeholder="repo:acme/payments:ref:refs/heads/main" autocomplete="off" spellcheck="false"></label>' +
    `<label class="field"><span>Audience: what your workload asks its token for (blank: <code>${escapeHtml(issuer)}</code>)</span><input name="audience" type="text" autocomplete="off" spellcheck="false"></label></div>` +
    '<div class="field-row"><label class="field"><span>Label (optional)</span><input name="label" type="text" maxlength="60" placeholder="Production 2026" autocomplete="off"></label>' +
    '<label class="field"><span>Expires (optional)</span><input name="expires" type="date"></label></div>'
  );
}

function credentialRow(base: string, accountId: string, c: Credential, last: boolean): string {
  const what =
    c.kind === 'secret'
      ? `ends in <code>…${escapeHtml(c.secretHint ?? '')}</code>`
      : c.kind === 'public_key'
        ? `kid <code>${escapeHtml(c.kid ?? '')}</code>${c.thumbprint ? ` · thumbprint <code>${escapeHtml(c.thumbprint.slice(0, 12))}…</code>` : ''}`
        : c.kind === 'jwks_uri'
          ? `<code>${escapeHtml(c.jwksUri ?? '')}</code>`
          : `issuer <code>${escapeHtml(c.issuer ?? '')}</code> · subject <code>${escapeHtml(c.subject ?? '')}</code> · audience <code>${escapeHtml(c.audience ?? '')}</code>`;
  const now = Math.floor(Date.now() / 1000);
  const expired = c.expiresAt !== null && c.expiresAt <= now;
  return (
    '<li class="admin-row"><div class="app-main">' +
    `<p class="app-name">${escapeHtml(c.label)} <span class="tag tag-muted">${KIND_LABEL[c.kind]}</span>${expired ? ' <span class="tag tag-warn">Expired</span>' : ''}</p>` +
    `<p class="app-meta">${what}</p>` +
    `<p class="app-meta">Added ${formatDate(c.createdAt)}${c.expiresAt ? ` · ${expired ? 'expired' : 'expires'} ${formatDate(c.expiresAt)}` : ''} · ${c.lastUsedAt ? `last used ${formatDate(c.lastUsedAt)}` : 'never used'}</p>` +
    '</div><div class="row-actions">' +
    (last
      ? '<span class="note">The last credential</span>'
      : `<form method="post" action="${base}/service-accounts/${escapeHtml(accountId)}">` +
        hidden({ action: 'remove_credential', credential: c.id }) +
        '<button class="button secondary small" type="submit">Remove</button></form>') +
    '</div></li>'
  );
}

/** How to get a token, with this account's client ID: one example per kind it holds. */
function howTo(account: ServiceAccountView, issuer: string): string {
  const kinds = new Set(account.credentials.map((c) => c.kind));
  const token = `${issuer}/oauth/token`;
  const id = escapeHtml(account.id);
  const res = escapeHtml(account.resource);
  const parts: string[] = [];
  if (kinds.has('public_key') || kinds.has('jwks_uri'))
    parts.push(
      '<h3>With a key (private_key_jwt, RFC 7523)</h3>' +
        `<p class="section-text">Sign a JWT with your private key (ES256, EdDSA or RS256): <code>iss</code> and <code>sub</code> <code>${id}</code>, <code>aud</code> <code>${escapeHtml(token)}</code>, a fresh <code>jti</code>, <code>exp</code> at most five minutes ahead. Each JWT works once.</p>` +
        `<pre><code>curl ${escapeHtml(token)} \\\n  -d grant_type=client_credentials \\\n  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \\\n  -d client_assertion=$JWT \\\n  -d resource=${res}</code></pre>`,
    );
  if (kinds.has('federated'))
    parts.push(
      '<h3>With your platform’s token (token exchange, RFC 8693)</h3>' +
        '<p class="section-text">Your workload asks its platform for an OIDC token with the audience above and exchanges it. In GitHub Actions, give the job <code>permissions: id-token: write</code>.</p>' +
        `<pre><code>curl ${escapeHtml(token)} \\\n  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \\\n  -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \\\n  -d subject_token=$PLATFORM_TOKEN \\\n  -d client_id=${id} \\\n  -d resource=${res}</code></pre>`,
    );
  if (kinds.has('secret'))
    parts.push(
      '<h3>With a secret</h3>' +
        `<pre><code>curl ${escapeHtml(token)} \\\n  -u ${id}:$SECRET \\\n  -d grant_type=client_credentials \\\n  -d resource=${res}</code></pre>`,
    );
  return (
    '<section class="section" aria-labelledby="howto-heading"><h2 id="howto-heading">Getting a token</h2>' +
    '<p class="section-text">The answer is a 15-minute access token for the service, <code>Authorization: Bearer …</code>. Ask again when it ends; there is no refresh token. Add a <code>DPoP</code> proof (RFC 9449) to bind the token to a key.</p>' +
    parts.join('') +
    '</section>'
  );
}

/** The list on Settings: each account with its credentials at a glance, and a form for a new one. */
export function serviceAccountsSection(
  base: string,
  accounts: ServiceAccountView[],
  newSecret: { id: string; secret: string } | undefined,
  resources: { resource: string; label: string; scopes: string[] }[],
  issuer: string,
): string {
  const rows = accounts
    .map((a) => {
      const kinds = [...new Set(a.credentials.map((c) => KIND_LABEL[c.kind]))].join(', ');
      return (
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name"><a href="${base}/service-accounts/${escapeHtml(a.id)}">${escapeHtml(a.name)}</a>` +
        (a.status === 'disabled' ? ' <span class="tag tag-warn">Disabled</span>' : '') +
        ` <span class="tag tag-muted">${escapeHtml(kinds || 'No credential')}</span></p>` +
        `<p class="app-meta">Client ID <code>${escapeHtml(a.id)}</code> · for <code>${escapeHtml(a.resource)}</code></p>` +
        `<p class="app-meta">${a.scopes.map((s) => `<code>${escapeHtml(s)}</code>`).join(' ')}</p>` +
        `<p class="app-meta">Created ${formatDate(a.createdAt)} · ${a.lastUsedAt ? `last used ${formatDate(a.lastUsedAt)}` : 'never used'}</p>` +
        '</div><div class="row-actions">' +
        `<a class="button secondary small" href="${base}/service-accounts/${escapeHtml(a.id)}">Manage</a>` +
        '</div></li>'
      );
    })
    .join('');
  const choices = resources
    .map(
      (r) =>
        `<fieldset class="field"><legend>${escapeHtml(r.label)}</legend>` +
        '<div class="sa-scope-grid">' +
        r.scopes
          .map(
            (scope) =>
              `<label class="confirm"><input type="checkbox" name="scope" value="${escapeHtml(`${r.resource} ${scope}`)}"><span><code>${escapeHtml(scope)}</code></span></label>`,
          )
          .join('') +
        '</div></fieldset>',
    )
    .join('');
  return (
    '<section class="section" aria-labelledby="sa-heading">' +
    '<h2 id="sa-heading">Service accounts</h2>' +
    `<p class="section-text">Machine identities for your backends and pipelines calling 2earl APIs. Tokens are issued at <code>${escapeHtml(issuer)}/oauth/token</code> (15-minute lifetime) using a key, OIDC federation, or a client secret. Add a new credential before removing an old one to rotate with zero downtime.</p>` +
    (newSecret
      ? '<div class="secret-once" role="status"><p><strong>The new secret.</strong> Copy it now: it isn’t shown again.</p>' +
        `<p>Client ID <span id="sa-new-id" translate="no"><code>${escapeHtml(newSecret.id)}</code></span> <button class="button secondary small temp-copy" type="button" data-copy="sa-new-id" hidden>Copy</button></p>` +
        `<p><span id="sa-new-sec" translate="no"><code class="secret">${escapeHtml(newSecret.secret)}</code></span> <button class="button secondary small temp-copy" type="button" data-copy="sa-new-sec" hidden>Copy</button></p></div>`
      : '') +
    (rows ? `<ul class="admin-list">${rows}</ul>` : '') +
    (resources.length > 0
      ? '<details class="panel"><summary class="panel-summary"><span>Create a service account</span></summary><div class="panel-body">' +
        `<form method="post" action="${base}/service-accounts" class="stack-form cred-form">` +
        hidden({ action: 'create' }) +
        '<div class="sa-step"><p class="sa-step-title">1. Name and permissions</p>' +
        '<label class="field"><span>Name</span><input name="name" type="text" required maxlength="60" placeholder="Onboarding backend" autocomplete="off"></label>' +
        choices +
        '</div>' +
        '<div class="sa-step"><p class="sa-step-title">2. Authentication method</p>' +
        credentialFields(issuer) +
        '</div>' +
        '<div class="sa-step"><p class="sa-step-title">3. Network restrictions (optional)</p>' +
        '<label class="field"><span>Only from these networks (CIDR, one per line)</span><textarea name="networks" rows="2" spellcheck="false" placeholder="203.0.113.0/24"></textarea></label>' +
        '</div>' +
        '<div class="action-row"><button class="button primary" type="submit">Create service account</button></div></form>' +
        `<p class="note">Up to ${String(setting('machines.max_service_accounts'))} accounts, each for one service, each with up to ${String(setting('machines.max_credentials'))} credentials.</p>` +
        '</div></details>'
      : '<p class="note">No apps with API access are enabled for this organization yet. Once an app is enabled for your organization, you can create service accounts for it here.</p>') +
    '</section>'
  );
}

/** One account: credentials, permissions, networks, and how to use it. */
export function serviceAccountPage(params: {
  org: Organization;
  role: OrgRole;
  account: ServiceAccountView;
  scopes: string[];
  serviceName: string;
  issuer: string;
  policies?: StsPolicy[] | undefined;
  allResources?: { resource: string; label: string; scopes: string[] }[] | undefined;
  newSecret?: string | undefined;
  notice?: string | undefined;
  error?: string | undefined;
}): string {
  const { org, account: a } = params;
  const base = `/orgs/${escapeHtml(org.id)}`;
  const action = `${base}/service-accounts/${escapeHtml(a.id)}`;
  const creds = a.credentials
    .map((c) => credentialRow(base, a.id, c, a.credentials.length === 1))
    .join('');
  const scopeBoxes = params.scopes
    .map(
      (s) =>
        `<label class="confirm"><input type="checkbox" name="scope" value="${escapeHtml(s)}"${a.scopes.includes(s) ? ' checked' : ''}><span><code>${escapeHtml(s)}</code></span></label>`,
    )
    .join('');
  const policyRows = (params.policies ?? [])
    .map(
      (p) =>
        '<li class="admin-row"><div class="app-main">' +
        `<p class="app-name"><code>${escapeHtml(p.targetResource)}</code>` +
        ` <span class="tag tag-muted">${String(p.maxTtlSeconds)}s max</span>` +
        (p.requireAal2 ? ' <span class="tag tag-warn">Requires second factor</span>' : '') +
        '</p>' +
        `<p class="app-meta">${p.allowedScopes.map((s) => `<code>${escapeHtml(s)}</code>`).join(' ')}</p>` +
        '</div><div class="row-actions">' +
        `<form method="post" action="${action}">` +
        hidden({ action: 'remove_sts_policy', policy_id: p.id }) +
        '<button class="button secondary small" type="submit">Remove</button></form>' +
        '</div></li>',
    )
    .join('');
  const policyChoices = (params.allResources ?? [])
    .map(
      (r) =>
        `<fieldset class="field"><legend>${escapeHtml(r.label)}</legend>` +
        r.scopes
          .map(
            (scope) =>
              `<label class="confirm"><input type="checkbox" name="scope" value="${escapeHtml(`${r.resource} ${scope}`)}"><span><code>${escapeHtml(scope)}</code></span></label>`,
          )
          .join('') +
        '</fieldset>',
    )
    .join('');
  return page(
    `${a.name}: service account`,
    orgHeader(org, params.role, 'settings') +
      flash(params) +
      '<section class="section section-first" aria-labelledby="sa-name">' +
      `<p class="note"><a href="${base}/settings#sa-heading">← Service accounts</a></p>` +
      `<h2 id="sa-name">${escapeHtml(a.name)}${a.status === 'disabled' ? ' <span class="tag tag-warn">Disabled</span>' : ''}</h2>` +
      `<p class="section-text">Client ID <code>${escapeHtml(a.id)}</code> · ${escapeHtml(params.serviceName)} <code>${escapeHtml(a.resource)}</code> · created ${formatDate(a.createdAt)} · ${a.lastUsedAt ? `last token ${formatDate(a.lastUsedAt)}` : 'no token yet'}</p>` +
      (params.newSecret
        ? '<div class="secret-once" role="status"><p><strong>The new secret.</strong> Copy it now: it isn’t shown again.</p>' +
          `<p><code class="secret">${escapeHtml(params.newSecret)}</code></p></div>`
        : '') +
      '</section>' +
      '<section class="section" aria-labelledby="cred-heading"><h2 id="cred-heading">Credentials</h2>' +
      '<p class="section-text">Any one of them gets a token. To rotate: add the new one, switch your server to it, then remove the old one.</p>' +
      `<ul class="admin-list">${creds}</ul>` +
      `<details class="disclosure"><summary>Add a credential</summary><form method="post" action="${action}" class="stack-form cred-form">` +
      hidden({ action: 'add_credential' }) +
      credentialFields(params.issuer) +
      '<button class="button secondary" type="submit">Add credential</button></form></details>' +
      '</section>' +
      '<section class="section" aria-labelledby="perm-heading"><h2 id="perm-heading">What it may do</h2>' +
      `<form method="post" action="${action}" class="stack-form">` +
      hidden({ action: 'update' }) +
      '<label class="field"><span>Name</span>' +
      `<input name="name" type="text" required maxlength="60" value="${escapeHtml(a.name)}"></label>` +
      `<fieldset class="field"><legend>${escapeHtml(params.serviceName)}</legend>${scopeBoxes}</fieldset>` +
      '<label class="field"><span>Only from these networks (CIDR, one per line; blank: anywhere)</span>' +
      `<textarea name="networks" rows="2" spellcheck="false">${escapeHtml(a.networks.join('\n'))}</textarea></label>` +
      '<button class="button primary" type="submit">Save changes</button></form>' +
      '<p class="note">Fewer permissions end its current tokens at once.</p></section>' +
      '<section class="section" aria-labelledby="sts-heading"><h2 id="sts-heading">Delegation policies (STS)</h2>' +
      '<p class="section-text">Allow this service account to exchange a user or service token for a short-lived token targeting another 2earl service (on-behalf-of delegation, RFC 8693).</p>' +
      (policyRows
        ? `<ul class="admin-list">${policyRows}</ul>`
        : '<p class="note">No delegation policies yet. This account can only exchange tokens for its own service.</p>') +
      (policyChoices
        ? `<details class="disclosure"><summary>Add delegation policy</summary><form method="post" action="${action}" class="stack-form">` +
          hidden({ action: 'add_sts_policy' }) +
          policyChoices +
          '<label class="field"><span>Max token lifetime (seconds, 60–900)</span>' +
          '<input name="max_ttl_seconds" type="number" min="60" max="900" value="300" required></label>' +
          '<label class="confirm"><input type="checkbox" name="require_aal2" value="1"><span>Require second-factor sign-in (AAL2)</span></label>' +
          '<button class="button secondary" type="submit">Save policy</button></form></details>'
        : '') +
      '</section>' +
      howTo(a, params.issuer) +
      '<section class="section danger-zone" aria-labelledby="sa-danger"><h2 id="sa-danger">Disable or delete</h2>' +
      '<div class="action-row">' +
      `<form method="post" action="${action}">` +
      hidden({ action: a.status === 'active' ? 'disable' : 'enable' }) +
      `<button class="button secondary" type="submit">${a.status === 'active' ? 'Disable: end its tokens now' : 'Enable again'}</button></form>` +
      '<details class="confirm-delete"><summary>Delete service account…</summary>' +
      `<form method="post" action="${base}/service-accounts" class="stack-form">` +
      hidden({ action: 'delete', id: a.id }) +
      `<p class="section-text">Deletes ${escapeHtml(a.name)}, removes its credentials, and ends its active tokens at once. This can’t be undone.</p>` +
      '<button class="button danger" type="submit">Delete the service account</button></form></details>' +
      '</div></section>',
  );
}
