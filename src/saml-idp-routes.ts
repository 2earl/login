import type { Hono } from 'hono';
import type { Deps } from './app';
import { audit } from './audit';
import { clientIp, type AppContext, type AppEnv } from './http';
import { isStepUpFresh } from './mfa';
import { escapeHtml } from './pages';
import {
  buildSignedSamlResponse,
  findSamlIdpApp,
  parseAuthnRequest,
  samlIdpMetadataXml,
} from './saml-idp';

/**
 * SAML 2.0 Identity Provider (IdP) endpoints:
 * - `GET /saml/idp/metadata` — IdP metadata XML with signing certificate
 * - `GET /saml/idp/sso` — HTTP-Redirect binding (`SAMLRequest` + `RelayState`) or IdP-initiated (`?sp=`)
 * - `POST /saml/idp/sso` — HTTP-POST binding (`SAMLRequest` + `RelayState`)
 */

function samlPostFormHtml(acsUrl: string, samlResponse: string, relayState: string | null): string {
  return (
    '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">' +
    '<title>Signing in…</title></head>' +
    '<body onload="document.forms[0].submit()">' +
    `<form method="post" action="${escapeHtml(acsUrl)}">` +
    `<input type="hidden" name="SAMLResponse" value="${escapeHtml(samlResponse)}">` +
    (relayState !== null
      ? `<input type="hidden" name="RelayState" value="${escapeHtml(relayState)}">`
      : '') +
    '<noscript><button type="submit">Continue</button></noscript>' +
    '</form></body></html>'
  );
}

async function handleSso(
  c: AppContext,
  deps: Deps,
  params: {
    samlRequest: string | null;
    relayState: string | null;
    spParam: string | null;
    isRedirect: boolean;
  },
): Promise<Response> {
  const now = deps.now();
  let entityId = params.spParam ?? '';
  let inResponseTo: string | null = null;
  let acsOverride: string | null = null;
  let forceAuthn = false;
  let isPassive = false;

  if (params.samlRequest) {
    const parsed = await parseAuthnRequest(params.samlRequest, params.isRedirect);
    if (!parsed) return c.text('Invalid SAMLRequest', 400);
    entityId = parsed.issuer;
    inResponseTo = parsed.id;
    acsOverride = parsed.acsUrl;
    forceAuthn = parsed.forceAuthn;
    isPassive = parsed.isPassive;
  }

  if (!entityId) return c.text('Missing SAMLRequest or sp parameter', 400);

  const sp = await findSamlIdpApp(c.env.DB, { entityId });
  if (!sp || !sp.enabled) {
    return c.text('Unknown or disabled SAML service provider', 400);
  }
  if (acsOverride && acsOverride !== sp.acsUrl) {
    return c.text('AssertionConsumerServiceURL does not match registered ACS URL', 400);
  }

  const session = c.get('session');
  const url = new URL(c.req.url);
  if (!session || (forceAuthn && now - session.createdAt > 120)) {
    if (isPassive) return c.text('Passive SAML authentication requires an active session', 400);
    const returnTo =
      c.req.method === 'GET'
        ? url.pathname + url.search
        : `/saml/idp/sso?sp=${encodeURIComponent(sp.entityId)}`;
    return c.redirect(
      `/login?${forceAuthn ? 'reauth=1&' : ''}return_to=${encodeURIComponent(returnTo)}`,
      303,
    );
  }

  let orgs: { id: string; name: string; role: string }[] = [];
  if (sp.orgId) {
    const member = await c.env.DB.prepare(
      `SELECT o.id, o.name, m.role FROM org_members m
       JOIN organizations o ON o.id = m.org_id AND o.status = 'active'
       WHERE m.org_id = ? AND m.user_id = ?`,
    )
      .bind(sp.orgId, session.user.id)
      .first<{ id: string; name: string; role: string }>();
    if (!member) return c.text('You are not an active member of this organization', 403);
    orgs = [member];
  }

  const user = await c.env.DB.prepare(
    "SELECT display_name, primary_email FROM users WHERE id = ? AND status = 'active'",
  )
    .bind(session.user.id)
    .first<{ display_name: string | null; primary_email: string | null }>();
  if (!user) return c.text('Account is not active', 403);

  const nameId =
    sp.nameIdFormat === 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'
      ? session.user.id
      : (user.primary_email ?? session.user.id);

  const { samlResponseBase64, assertionId } = await buildSignedSamlResponse(c.env, now, {
    inResponseTo,
    spEntityId: sp.entityId,
    acsUrl: sp.acsUrl,
    nameId,
    nameIdFormat: sp.nameIdFormat,
    userId: session.user.id,
    email: user.primary_email,
    displayName: user.display_name,
    aal2: isStepUpFresh(session, now),
    orgs,
  });

  await audit(c.env.DB, now, 'saml_idp.sso_issued', {
    actorUserId: session.user.id,
    ipPrefix: clientIp(c),
    detail: { sp_id: sp.id, entity_id: sp.entityId, assertion_id: assertionId },
  });

  return c.html(samlPostFormHtml(sp.acsUrl, samlResponseBase64, params.relayState), 200, {
    'Cache-Control': 'no-store',
  });
}

export function registerSamlIdpRoutes(app: Hono<AppEnv>, deps: Deps): void {
  app.get('/saml/idp/metadata', async (c) => {
    const xml = await samlIdpMetadataXml(c.env);
    return c.body(xml, 200, {
      'Content-Type': 'application/samlmetadata+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    });
  });

  app.get('/saml/idp/sso', async (c) => {
    const q = new URL(c.req.url).searchParams;
    return handleSso(c, deps, {
      samlRequest: q.get('SAMLRequest'),
      relayState: q.get('RelayState'),
      spParam: q.get('sp'),
      isRedirect: true,
    });
  });

  app.post('/saml/idp/sso', async (c) => {
    const form = await c.req.raw.formData().catch(() => null);
    const samlRequest = form?.get('SAMLRequest');
    const relayState = form?.get('RelayState');
    const spParam = form?.get('sp');
    return handleSso(c, deps, {
      samlRequest: typeof samlRequest === 'string' ? samlRequest : null,
      relayState: typeof relayState === 'string' ? relayState : null,
      spParam: typeof spParam === 'string' ? spParam : null,
      isRedirect: false,
    });
  });
}
