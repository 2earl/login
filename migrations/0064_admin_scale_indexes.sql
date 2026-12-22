-- Scale indexes for million-user /admin/users keyset pagination, status filtering, and /admin/log search & paging.
CREATE INDEX IF NOT EXISTS idx_users_created_id ON users (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_users_status_created ON users (status, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_users_managed_created ON users (managed_by, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_users_primary_email_nocase ON users (primary_email COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_audit_events_at_id ON audit_events (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_event_at_id ON audit_events (event, at DESC, id DESC);
