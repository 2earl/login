-- Dynamic service registry: allows registering new 2earl services (OAuth resources, scopes,
-- RBAC/IAM manifests, customer/team flags, deletion webhooks) without redeploying login.

CREATE TABLE registered_services (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  resource TEXT NOT NULL,
  endpoints_json TEXT,
  scopes_json TEXT NOT NULL DEFAULT '{}',
  first_party_clients_json TEXT,
  dpop INTEGER NOT NULL DEFAULT 0,
  organization_events INTEGER NOT NULL DEFAULT 0,
  deletion_binding TEXT NOT NULL DEFAULT '',
  deletion_webhook_url TEXT,
  authz_json TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  created_by TEXT
);

CREATE INDEX idx_registered_services_enabled ON registered_services (enabled);
