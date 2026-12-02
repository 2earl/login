-- Full IAM service: explicit Allow/Deny policies, resource-scoped wildcard matching,
-- permission boundaries, unified user/group/service_account attachments, and JIT expiration.

CREATE TABLE IF NOT EXISTS iam_policies (
  id TEXT PRIMARY KEY,
  org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT,
  effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
  actions TEXT NOT NULL,
  resources TEXT NOT NULL,
  condition TEXT,
  created_by TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_iam_policies_org
  ON iam_policies (org_id);

CREATE TABLE IF NOT EXISTS iam_policy_attachments (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES iam_policies(id) ON DELETE CASCADE,
  org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'group', 'service_account')),
  principal_id TEXT NOT NULL,
  is_boundary INTEGER NOT NULL DEFAULT 0 CHECK (is_boundary IN (0, 1)),
  expires_at INTEGER,
  created_by TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE(policy_id, principal_type, principal_id, is_boundary)
);

CREATE INDEX IF NOT EXISTS idx_iam_attachments_principal
  ON iam_policy_attachments (org_id, principal_type, principal_id);
