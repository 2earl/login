-- One deletion pipeline for every entity (DESIGN §4.45).

-- The ledger: every deletion, while it runs and after. A user's row names the account only until
-- the deletion is done; then `subject_id` becomes the same random correlation ID that the
-- account's security log entries were re-keyed to, so nothing links it to the person.
CREATE TABLE deletions (
  id            TEXT    PRIMARY KEY,
  kind          TEXT    NOT NULL CHECK (kind IN ('user', 'organization', 'service', 'client')),
  subject_id    TEXT    NOT NULL,
  -- An organization's, service's or app's name, for the list. Never a person's.
  subject_label TEXT,
  reason        TEXT    NOT NULL CHECK (reason IN ('self', 'staff', 'organization', 'directory',
                  'temporary_expired', 'api', 'owner_left', 'owner')),
  requested_by  TEXT,
  state         TEXT    NOT NULL CHECK (state IN ('scheduled', 'running', 'done', 'failed',
                  'cancelled')),
  step          TEXT,
  attempts      INTEGER NOT NULL DEFAULT 0,
  -- The error's name only, never its message.
  last_error    TEXT,
  requested_at  INTEGER NOT NULL,
  -- Organizations: when the data goes for good (the grace period). Others: NULL.
  purge_after   INTEGER,
  finished_at   INTEGER
) STRICT;
CREATE INDEX deletions_open ON deletions (state, kind, requested_at);
CREATE INDEX deletions_subject ON deletions (kind, subject_id);

-- An organization scheduled for deletion is suspended until it is purged (or restored to the
-- status it had).
ALTER TABLE organizations ADD COLUMN delete_requested_at INTEGER;
ALTER TABLE organizations ADD COLUMN purge_after INTEGER;
ALTER TABLE organizations ADD COLUMN status_before_delete TEXT
  CHECK (status_before_delete IS NULL OR status_before_delete IN ('active', 'suspended'));

-- Notices to services: retried with backoff, never blocking the queue; given up after two weeks.
ALTER TABLE deletion_notices ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE deletion_notices ADD COLUMN state TEXT NOT NULL DEFAULT 'pending'
  CHECK (state IN ('pending', 'dead'));
CREATE INDEX deletion_notices_due ON deletion_notices (state, next_attempt_at);
ALTER TABLE org_deletion_notices ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE org_deletion_notices ADD COLUMN state TEXT NOT NULL DEFAULT 'pending'
  CHECK (state IN ('pending', 'dead'));
CREATE INDEX org_deletion_notices_due ON org_deletion_notices (state, next_attempt_at);

-- Webhooks are signed: the secret, AES-GCM with MFA_ENCRYPTION_KEY bound to the service, like
-- organizations' audit streams.
ALTER TABLE registered_services ADD COLUMN webhook_secret_enc TEXT;

-- IAM policy attachments name their principal without a foreign key: they go with it, like
-- role assignments (0029).
CREATE TRIGGER iam_attachment_user_deleted AFTER DELETE ON users
BEGIN
  DELETE FROM iam_policy_attachments WHERE principal_type = 'user' AND principal_id = OLD.id;
END;
CREATE TRIGGER iam_attachment_group_deleted AFTER DELETE ON scim_groups
BEGIN
  DELETE FROM iam_policy_attachments WHERE principal_type = 'group' AND principal_id = OLD.id;
END;
CREATE TRIGGER iam_attachment_org_group_deleted AFTER DELETE ON org_groups
BEGIN
  DELETE FROM iam_policy_attachments WHERE principal_type = 'group' AND principal_id = OLD.id;
END;
CREATE TRIGGER iam_attachment_service_account_deleted AFTER DELETE ON service_accounts
BEGIN
  DELETE FROM iam_policy_attachments
  WHERE principal_type = 'service_account' AND principal_id = OLD.id;
END;

-- What earlier deletions left behind.
DELETE FROM iam_policy_attachments
WHERE (principal_type = 'user' AND principal_id NOT IN (SELECT id FROM users))
   OR (principal_type = 'service_account'
       AND principal_id NOT IN (SELECT id FROM service_accounts))
   OR (principal_type = 'group'
       AND principal_id NOT IN (SELECT id FROM scim_groups)
       AND principal_id NOT IN (SELECT id FROM org_groups));
UPDATE org_api_keys SET created_by = NULL
  WHERE created_by IS NOT NULL AND created_by NOT IN (SELECT id FROM users);
UPDATE saml_idp_apps SET created_by = NULL
  WHERE created_by IS NOT NULL AND created_by NOT IN (SELECT id FROM users);
UPDATE iam_policies SET created_by = NULL
  WHERE created_by IS NOT NULL AND created_by NOT IN (SELECT id FROM users);
UPDATE iam_policy_attachments SET created_by = NULL
  WHERE created_by IS NOT NULL AND created_by NOT IN (SELECT id FROM users);
UPDATE registered_services SET created_by = NULL
  WHERE created_by IS NOT NULL AND created_by NOT IN (SELECT id FROM users);
UPDATE org_service_removals SET removed_by = NULL
  WHERE removed_by IS NOT NULL AND removed_by NOT IN (SELECT id FROM users);
UPDATE authz_assignments SET granted_by = NULL
  WHERE granted_by IS NOT NULL AND granted_by NOT IN (SELECT id FROM users);
UPDATE test_accounts SET created_by = NULL
  WHERE created_by IS NOT NULL AND created_by NOT IN (SELECT id FROM users);
