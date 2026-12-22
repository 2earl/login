-- Flexible & secure SIEM audit stream options: optional custom auth header & event category filtering.
ALTER TABLE org_audit_streams ADD COLUMN auth_header_name TEXT;
ALTER TABLE org_audit_streams ADD COLUMN auth_header_enc TEXT;
ALTER TABLE org_audit_streams ADD COLUMN event_filter TEXT NOT NULL DEFAULT '';
