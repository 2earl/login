-- Machine identity (DESIGN §4.33, phase 14): a service account holds any number of credentials,
-- each with its own expiry and last use, so keys rotate without a new client ID:
--   secret      a random secret (only its SHA-256 is kept)
--   public_key  one public signing key, for private_key_jwt (RFC 7523)
--   jwks_uri    the customer's own JWK set URL, read when a JWT arrives
--   federated   tokens of another OIDC issuer (GitHub Actions, GitLab, Google, a Kubernetes
--               cluster), exchanged at the token endpoint (RFC 8693): no secret is stored at all
-- An account may also be limited to networks (CIDR ranges) for getting tokens.

-- 1. Keep what the old columns held.
CREATE TABLE sa_old_credentials AS
  SELECT id AS account_id, secret_hash, jwks, created_by, created_at FROM service_accounts;

-- 2. The accounts without the one-credential columns (they forced exactly one credential).
CREATE TABLE service_accounts_new (
  id           TEXT    PRIMARY KEY, -- 'sa_…', what the backend sends as client_id
  org_id       TEXT    NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  name         TEXT    NOT NULL,
  status       TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  client_id    TEXT    NOT NULL UNIQUE,
  resource     TEXT    NOT NULL,
  scopes       TEXT    NOT NULL,
  -- JSON array of CIDR ranges tokens may be asked from; NULL: anywhere.
  networks     TEXT,
  created_by   TEXT    REFERENCES users (id) ON DELETE SET NULL,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
) STRICT;
INSERT INTO service_accounts_new
  (id, org_id, name, status, client_id, resource, scopes, networks, created_by, created_at, last_used_at)
SELECT id, org_id, name, status, client_id, resource, scopes, NULL, created_by, created_at, last_used_at
FROM service_accounts;
-- DROP TABLE fires no DELETE trigger: no clean-up is queued for accounts that stay.
DROP TABLE service_accounts;
ALTER TABLE service_accounts_new RENAME TO service_accounts;
CREATE INDEX service_accounts_org ON service_accounts (org_id);
CREATE TRIGGER service_account_deleted AFTER DELETE ON service_accounts
BEGIN
  DELETE FROM authz_assignments
  WHERE principal_kind = 'service_account' AND principal_id = OLD.id;
  INSERT INTO service_account_cleanup (id, client_id, created_at)
  VALUES (OLD.id, OLD.client_id, CAST(strftime('%s', 'now') AS INTEGER))
  ON CONFLICT (id) DO NOTHING;
END;

-- 3. The credentials.
CREATE TABLE service_account_credentials (
  id           TEXT    PRIMARY KEY, -- 'sac_…'
  account_id   TEXT    NOT NULL REFERENCES service_accounts (id) ON DELETE CASCADE,
  kind         TEXT    NOT NULL CHECK (kind IN ('secret', 'public_key', 'jwks_uri', 'federated')),
  label        TEXT    NOT NULL,
  secret_hash  TEXT,
  -- The secret's last four characters, to tell secrets apart.
  secret_hint  TEXT,
  public_jwk   TEXT,
  kid          TEXT,
  -- RFC 7638 thumbprint of the public key.
  thumbprint   TEXT,
  jwks_uri     TEXT,
  issuer       TEXT,
  subject      TEXT,
  audience     TEXT,
  expires_at   INTEGER,
  created_by   TEXT    REFERENCES users (id) ON DELETE SET NULL,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER,
  CHECK ((kind = 'secret') = (secret_hash IS NOT NULL)),
  CHECK ((kind = 'public_key') = (public_jwk IS NOT NULL)),
  CHECK ((kind = 'jwks_uri') = (jwks_uri IS NOT NULL)),
  CHECK ((kind = 'federated') = (issuer IS NOT NULL AND subject IS NOT NULL AND audience IS NOT NULL))
) STRICT;
CREATE INDEX service_account_credentials_account ON service_account_credentials (account_id);
CREATE INDEX service_account_credentials_issuer ON service_account_credentials (issuer)
  WHERE kind = 'federated';

-- 4. What the accounts had: a secret, or the keys of their JWK set.
INSERT INTO service_account_credentials (id, account_id, kind, label, secret_hash, created_by, created_at)
SELECT 'sac_' || lower(hex(randomblob(12))), account_id, 'secret', 'Secret', secret_hash, created_by, created_at
FROM sa_old_credentials WHERE secret_hash IS NOT NULL;
INSERT INTO service_account_credentials (id, account_id, kind, label, public_jwk, kid, created_by, created_at)
SELECT 'sac_' || lower(hex(randomblob(12))), o.account_id, 'public_key',
       COALESCE('Key ' || json_extract(k.value, '$.kid'), 'Key'), k.value,
       json_extract(k.value, '$.kid'), o.created_by, o.created_at
FROM sa_old_credentials o, json_each(o.jwks, '$.keys') k WHERE o.jwks IS NOT NULL;
DROP TABLE sa_old_credentials;
