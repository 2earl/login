import { DOMParser } from '@xmldom/xmldom';
import { base64url } from 'jose';
import { randomToken } from './crypto';
import { ACR_AAL1, signingKey } from './oidc';
import { ACR_AAL2 } from './oauth';
import { setting } from './config';

/**
 * SAML 2.0 Identity Provider (IdP):
 * - Deterministic self-signed X.509 v3 certificate over login's ES256 signing key.
 * - SAML 2.0 IdP Metadata (`/saml/idp/metadata`).
 * - SP-initiated (`AuthnRequest`) & IdP-initiated SSO with XML-DSig (`ecdsa-sha256` + `exc-c14n`)
 *   signed Assertions.
 * - Registered SAML Service Providers (`saml_idp_apps` table).
 */

export interface SamlIdpApp {
  id: string;
  orgId: string | null;
  name: string;
  entityId: string;
  acsUrl: string;
  nameIdFormat: string;
  enabled: boolean;
  createdBy: string | null;
  createdAt: number;
}

interface SamlIdpAppRow {
  id: string;
  org_id: string | null;
  name: string;
  entity_id: string;
  acs_url: string;
  name_id_format: string;
  enabled: number;
  created_by: string | null;
  created_at: number;
}

function toSamlIdpApp(row: SamlIdpAppRow): SamlIdpApp {
  return {
    id: row.id,
    orgId: row.org_id,
    name: row.name,
    entityId: row.entity_id,
    acsUrl: row.acs_url,
    nameIdFormat: row.name_id_format,
    enabled: row.enabled === 1,
    createdBy: row.created_by,
    createdAt: row.created_at,
  };
}

export function isValidHttpsUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' || (u.protocol === 'http:' && u.hostname === 'localhost');
  } catch {
    return false;
  }
}

export async function listSamlIdpApps(db: D1Database, orgId?: string): Promise<SamlIdpApp[]> {
  const { results } = orgId
    ? await db
        .prepare('SELECT * FROM saml_idp_apps WHERE org_id = ? ORDER BY created_at DESC')
        .bind(orgId)
        .all<SamlIdpAppRow>()
    : await db.prepare('SELECT * FROM saml_idp_apps ORDER BY created_at DESC').all<SamlIdpAppRow>();
  return results.map(toSamlIdpApp);
}

export async function findSamlIdpApp(
  db: D1Database,
  query: { id?: string; entityId?: string },
): Promise<SamlIdpApp | null> {
  const row = query.id
    ? await db
        .prepare('SELECT * FROM saml_idp_apps WHERE id = ?')
        .bind(query.id)
        .first<SamlIdpAppRow>()
    : query.entityId
      ? await db
          .prepare('SELECT * FROM saml_idp_apps WHERE entity_id = ?')
          .bind(query.entityId)
          .first<SamlIdpAppRow>()
      : null;
  return row ? toSamlIdpApp(row) : null;
}

export async function createSamlIdpApp(
  db: D1Database,
  now: number,
  input: {
    orgId?: string | null;
    name: string;
    entityId: string;
    acsUrl: string;
    nameIdFormat?: string;
    createdBy?: string | null;
  },
): Promise<
  | { ok: true; app: SamlIdpApp }
  | {
      ok: false;
      reason: 'invalid_name' | 'invalid_entity_id' | 'invalid_acs_url' | 'duplicate' | 'too_many';
    }
> {
  const name = input.name.trim().slice(0, 80);
  if (!name) return { ok: false, reason: 'invalid_name' };
  const entityId = input.entityId.trim();
  if (!entityId || entityId.length > 256 || /\s/.test(entityId)) {
    return { ok: false, reason: 'invalid_entity_id' };
  }
  const acsUrl = input.acsUrl.trim();
  if (!isValidHttpsUrl(acsUrl)) return { ok: false, reason: 'invalid_acs_url' };

  const countRow = await db
    .prepare('SELECT COUNT(*) AS n FROM saml_idp_apps')
    .first<{ n: number }>();
  if ((countRow?.n ?? 0) >= setting('machines.max_saml_apps'))
    return { ok: false, reason: 'too_many' };

  const id = `sp_${randomToken(12)}`;
  const nameIdFormat =
    input.nameIdFormat?.trim() || 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
  try {
    await db
      .prepare(
        `INSERT INTO saml_idp_apps (id, org_id, name, entity_id, acs_url, name_id_format, enabled, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
      )
      .bind(
        id,
        input.orgId ?? null,
        name,
        entityId,
        acsUrl,
        nameIdFormat,
        input.createdBy ?? null,
        now,
      )
      .run();
  } catch {
    return { ok: false, reason: 'duplicate' };
  }
  const app = await findSamlIdpApp(db, { id });
  if (!app) return { ok: false, reason: 'duplicate' };
  return { ok: true, app };
}

export async function setSamlIdpAppEnabled(
  db: D1Database,
  id: string,
  enabled: boolean,
): Promise<boolean> {
  const res = await db
    .prepare('UPDATE saml_idp_apps SET enabled = ? WHERE id = ?')
    .bind(enabled ? 1 : 0, id)
    .run();
  return res.meta.changes > 0;
}

export async function deleteSamlIdpApp(db: D1Database, id: string): Promise<boolean> {
  const res = await db.prepare('DELETE FROM saml_idp_apps WHERE id = ?').bind(id).run();
  return res.meta.changes > 0;
}

// ---- Minimal ASN.1 DER + X.509 v3 self-signed cert over OIDC_SIGNING_KEY ------------------------

function derLen(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len]);
  if (len < 0x100) return new Uint8Array([0x81, len]);
  return new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function derTag(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const lenBytes = derLen(total);
  const out = new Uint8Array(1 + lenBytes.length + total);
  out[0] = tag;
  out.set(lenBytes, 1);
  let offset = 1 + lenBytes.length;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function derInteger(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0 && ((bytes[start + 1] ?? 0) & 0x80) === 0) {
    start++;
  }
  const slice = bytes.slice(start);
  const needsPad = ((slice[0] ?? 0) & 0x80) !== 0;
  const body = needsPad ? new Uint8Array([0, ...slice]) : slice;
  return derTag(0x02, body);
}

function derOid(oid: number[]): Uint8Array {
  const out: number[] = [(oid[0] ?? 0) * 40 + (oid[1] ?? 0)];
  for (let i = 2; i < oid.length; i++) {
    let val = oid[i] ?? 0;
    if (val < 128) {
      out.push(val);
    } else {
      const stack: number[] = [];
      while (val > 0) {
        stack.push((val & 0x7f) | (stack.length > 0 ? 0x80 : 0));
        val >>= 7;
      }
      out.push(...stack.reverse());
    }
  }
  return derTag(0x06, new Uint8Array(out));
}

function derBitString(bytes: Uint8Array): Uint8Array {
  return derTag(0x03, new Uint8Array([0]), bytes);
}

function derUtcTime(ascii: string): Uint8Array {
  return derTag(0x17, new TextEncoder().encode(ascii));
}

function derUtf8(text: string): Uint8Array {
  return derTag(0x0c, new TextEncoder().encode(text));
}

const certCache = new Map<string, Promise<string>>();

/** Base64 DER X.509 v3 certificate for login's ECDSA P-256 signing key. */
export function samlIdpCertificateBase64(env: Env): Promise<string> {
  const cacheKey = `${env.ISSUER}|${env.OIDC_SIGNING_KEY}`;
  let cached = certCache.get(cacheKey);
  if (!cached) {
    cached = (async () => {
      const { kid, privateKey, publicJwk } = await signingKey(env);
      const x = base64url.decode(publicJwk.x ?? '');
      const y = base64url.decode(publicJwk.y ?? '');
      const pubPoint = new Uint8Array(1 + x.length + y.length);
      pubPoint[0] = 0x04;
      pubPoint.set(x, 1);
      pubPoint.set(y, 1 + x.length);

      const host = new URL(env.ISSUER).hostname;
      const serialDigest = new Uint8Array(
        await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${env.ISSUER}:${kid}`)),
      );
      const serial = serialDigest.slice(0, 8);
      serial[0] = ((serial[0] ?? 0) & 0x7f) | 0x01;

      const ecdsaSha256Alg = derTag(0x30, derOid([1, 2, 840, 10045, 4, 3, 2]));
      const ecPubKeyAlg = derTag(
        0x30,
        derOid([1, 2, 840, 10045, 2, 1]),
        derOid([1, 2, 840, 10045, 3, 1, 7]),
      );
      const rdnName = derTag(0x30, derTag(0x31, derTag(0x30, derOid([2, 5, 4, 3]), derUtf8(host))));
      const validity = derTag(0x30, derUtcTime('250101000000Z'), derUtcTime('350101000000Z'));
      const spki = derTag(0x30, ecPubKeyAlg, derBitString(pubPoint));
      const version = derTag(0xa0, derInteger(new Uint8Array([2])));

      const tbs = derTag(
        0x30,
        version,
        derInteger(serial),
        ecdsaSha256Alg,
        rdnName,
        validity,
        rdnName,
        spki,
      );
      const rawSig = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, tbs),
      );
      const r = rawSig.slice(0, 32);
      const s = rawSig.slice(32, 64);
      const sigDer = derTag(0x30, derInteger(r), derInteger(s));
      const certDer = derTag(0x30, tbs, ecdsaSha256Alg, derBitString(sigDer));

      let bin = '';
      for (const b of certDer) bin += String.fromCharCode(b);
      return btoa(bin);
    })();
    certCache.set(cacheKey, cached);
  }
  return cached;
}

// ---- XML helpers & SAML 2.0 Metadata / AuthnRequest / Response ---------------------------------

function escapeXml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function isoUtc(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function samlIdpEntityId(env: Env): string {
  return `${env.ISSUER}/saml/idp/metadata`;
}

export async function samlIdpMetadataXml(env: Env): Promise<string> {
  const cert = await samlIdpCertificateBase64(env);
  const entityId = escapeXml(samlIdpEntityId(env));
  const ssoUrl = escapeXml(`${env.ISSUER}/saml/idp/sso`);
  return (
    '<?xml version="1.0" encoding="UTF-8"?>' +
    `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${entityId}">` +
    '<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">' +
    '<md:KeyDescriptor use="signing">' +
    '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' +
    `<ds:X509Data><ds:X509Certificate>${cert}</ds:X509Certificate></ds:X509Data>` +
    '</ds:KeyInfo>' +
    '</md:KeyDescriptor>' +
    '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>' +
    '<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>' +
    `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${ssoUrl}"/>` +
    `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${ssoUrl}"/>` +
    '</md:IDPSSODescriptor>' +
    '</md:EntityDescriptor>'
  );
}

export interface ParsedAuthnRequest {
  id: string;
  issuer: string;
  acsUrl: string | null;
  forceAuthn: boolean;
  isPassive: boolean;
}

export async function parseAuthnRequest(
  samlRequestB64: string,
  isRedirect: boolean,
): Promise<ParsedAuthnRequest | null> {
  let rawBytes: Uint8Array;
  try {
    const bin = atob(samlRequestB64);
    rawBytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) rawBytes[i] = bin.charCodeAt(i);
  } catch {
    return null;
  }

  let xmlBytes = rawBytes;
  if (isRedirect) {
    try {
      const ds = new DecompressionStream('deflate-raw');
      const writer = ds.writable.getWriter();
      const writePromise = writer
        .write(rawBytes as Uint8Array<ArrayBuffer>)
        .then(() => writer.close());
      const buf = await new Response(ds.readable).arrayBuffer();
      await writePromise;
      xmlBytes = new Uint8Array(buf);
    } catch {
      return null;
    }
  }

  const xml = new TextDecoder().decode(xmlBytes);
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  const root = doc.documentElement;
  if (!root || root.localName !== 'AuthnRequest') return null;

  const id = root.getAttribute('ID')?.trim() ?? '';
  if (!id) return null;
  const acsUrl = root.getAttribute('AssertionConsumerServiceURL')?.trim() || null;
  const forceAuthn =
    root.getAttribute('ForceAuthn') === 'true' || root.getAttribute('ForceAuthn') === '1';
  const isPassive =
    root.getAttribute('IsPassive') === 'true' || root.getAttribute('IsPassive') === '1';

  let issuer = '';
  for (let i = 0; i < root.childNodes.length; i++) {
    const node = root.childNodes.item(i);
    const el = node as unknown as {
      nodeType?: number;
      localName?: string;
      textContent?: string | null;
    } | null;
    if (el && el.nodeType === 1 && el.localName === 'Issuer') {
      issuer = (el.textContent ?? '').trim();
      break;
    }
  }
  if (!issuer) return null;

  return { id, issuer, acsUrl, forceAuthn, isPassive };
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export async function buildSignedSamlResponse(
  env: Env,
  now: number,
  params: {
    inResponseTo?: string | null;
    spEntityId: string;
    acsUrl: string;
    nameId: string;
    nameIdFormat: string;
    userId: string;
    email: string | null;
    displayName: string | null;
    aal2: boolean;
    orgs?: { id: string; name: string; role: string }[];
  },
): Promise<{ samlResponseBase64: string; assertionId: string; responseId: string }> {
  const responseId = `_${randomToken(16)}`;
  const assertionId = `_${randomToken(16)}`;
  const issueInstant = isoUtc(now);
  const notBefore = isoUtc(now - 30);
  const notOnOrAfter = isoUtc(now + 300);
  const issuer = escapeXml(samlIdpEntityId(env));
  const acsUrl = escapeXml(params.acsUrl);
  const spEntityId = escapeXml(params.spEntityId);
  const inResponseAttr = params.inResponseTo
    ? ` InResponseTo="${escapeXml(params.inResponseTo)}"`
    : '';
  const authnContext = params.aal2 ? ACR_AAL2 : ACR_AAL1;

  const attrs: Array<[string, string[]]> = [
    ['sub', [params.userId]],
    ...(params.email ? [['email', [params.email]] as [string, string[]]] : []),
    ...(params.displayName ? [['name', [params.displayName]] as [string, string[]]] : []),
    ...(params.orgs && params.orgs.length > 0
      ? [['orgs', params.orgs.map((o) => `${o.id}:${o.role}`)] as [string, string[]]]
      : []),
  ];
  const attributeXml = attrs
    .map(
      ([name, values]) =>
        `<saml:Attribute Name="${escapeXml(name)}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">` +
        values.map((v) => `<saml:AttributeValue>${escapeXml(v)}</saml:AttributeValue>`).join('') +
        '</saml:Attribute>',
    )
    .join('');

  const assertionPrefix =
    `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${assertionId}" IssueInstant="${issueInstant}" Version="2.0">` +
    `<saml:Issuer>${issuer}</saml:Issuer>`;
  const assertionBody =
    '<saml:Subject>' +
    `<saml:NameID Format="${escapeXml(params.nameIdFormat)}">${escapeXml(params.nameId)}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData${inResponseAttr} NotOnOrAfter="${notOnOrAfter}" Recipient="${acsUrl}"></saml:SubjectConfirmationData></saml:SubjectConfirmation>` +
    '</saml:Subject>' +
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}"><saml:AudienceRestriction><saml:Audience>${spEntityId}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${issueInstant}" SessionIndex="${assertionId}" SessionNotOnOrAfter="${notOnOrAfter}"><saml:AuthnContext><saml:AuthnContextClassRef>${escapeXml(authnContext)}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
    `<saml:AttributeStatement>${attributeXml}</saml:AttributeStatement>` +
    '</saml:Assertion>';

  // Canonical assertion (without Signature) for enveloped-signature SHA-256 digest.
  const canonicalAssertion = assertionPrefix + assertionBody;
  const digestBytes = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalAssertion)),
  );
  const digestB64 = bytesToBase64(digestBytes);

  const signedInfo =
    '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' +
    '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>' +
    '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"></ds:SignatureMethod>' +
    `<ds:Reference URI="#${assertionId}">` +
    '<ds:Transforms>' +
    '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>' +
    '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>' +
    '</ds:Transforms>' +
    '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>' +
    `<ds:DigestValue>${digestB64}</ds:DigestValue>` +
    '</ds:Reference>' +
    '</ds:SignedInfo>';

  const { privateKey } = await signingKey(env);
  const sigBytes = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      new TextEncoder().encode(signedInfo),
    ),
  );
  const sigB64 = bytesToBase64(sigBytes);
  const certB64 = await samlIdpCertificateBase64(env);

  const signatureXml =
    '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' +
    signedInfo +
    `<ds:SignatureValue>${sigB64}</ds:SignatureValue>` +
    `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certB64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
    '</ds:Signature>';

  const signedAssertion = assertionPrefix + signatureXml + assertionBody;

  const responseXml =
    '<?xml version="1.0" encoding="UTF-8"?>' +
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${responseId}" Version="2.0" IssueInstant="${issueInstant}" Destination="${acsUrl}"${inResponseAttr}>` +
    `<saml:Issuer>${issuer}</saml:Issuer>` +
    '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>' +
    signedAssertion +
    '</samlp:Response>';

  return {
    samlResponseBase64: bytesToBase64(new TextEncoder().encode(responseXml)),
    assertionId,
    responseId,
  };
}
