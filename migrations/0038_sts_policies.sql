-- Explicit STS On-Behalf-Of delegation policies per service account:
-- enables cross-resource delegation, per-target scope caps, custom max TTL, and AAL2 enforcement.

CREATE TABLE sts_policies (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_account_id TEXT NOT NULL REFERENCES service_accounts(id) ON DELETE CASCADE,
  target_resource TEXT NOT NULL,
  allowed_scopes TEXT NOT NULL,
  max_ttl_seconds INTEGER NOT NULL DEFAULT 900 CHECK (max_ttl_seconds BETWEEN 60 AND 900),
  require_aal2 INTEGER NOT NULL DEFAULT 0 CHECK (require_aal2 IN (0, 1)),
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (actor_account_id, target_resource)
);

CREATE INDEX sts_policies_org ON sts_policies(org_id);
CREATE INDEX sts_policies_actor ON sts_policies(actor_account_id);
