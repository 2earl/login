-- Full IdP server features:
-- 1. RFC 7009 token revocation list for STS JWTs (jti-based revocation until natural expiry).
-- 2. OIDC Back-Channel Logout 1.0 client configuration.
-- 3. SAML 2.0 Identity Provider (IdP) registered Service Providers.

CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires
  ON revoked_tokens (expires_at);

CREATE TABLE IF NOT EXISTS oidc_client_logout (
  client_id TEXT PRIMARY KEY,
  backchannel_logout_uri TEXT NOT NULL,
  backchannel_logout_session_required INTEGER NOT NULL DEFAULT 1
    CHECK (backchannel_logout_session_required IN (0, 1)),
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS saml_idp_apps (
  id TEXT PRIMARY KEY,
  org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  entity_id TEXT NOT NULL UNIQUE,
  acs_url TEXT NOT NULL,
  name_id_format TEXT NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_by TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_saml_idp_apps_org
  ON saml_idp_apps (org_id);
