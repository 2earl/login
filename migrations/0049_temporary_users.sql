-- Temporary users (DESIGN §4.47) replace app reviewers' test accounts (§4.42). Staff make one
-- with a generated address at the instance's domain (no mailbox behind it) and a generated
-- password; it signs in on the ordinary password form and is deleted when it expires.
CREATE TABLE temporary_users (
  user_id        TEXT    PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  -- The generated address. Nobody receives mail there: login never sends to it.
  email          TEXT    NOT NULL UNIQUE CHECK (email = lower(email)),
  label          TEXT    NOT NULL,
  purpose        TEXT    NOT NULL DEFAULT 'review'
                 CHECK (purpose IN ('review', 'demo', 'pilot', 'support', 'other')),
  created_by     TEXT,
  created_at     INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  -- Signs in with the password alone (app directories' reviewers can't use a second factor).
  mfa_exempt     INTEGER NOT NULL DEFAULT 1 CHECK (mfa_exempt IN (0, 1)),
  -- Isn't asked for a captcha on the password form (automated reviews).
  captcha_exempt INTEGER NOT NULL DEFAULT 0 CHECK (captcha_exempt IN (0, 1)),
  last_login_at  INTEGER
) STRICT;
CREATE INDEX temporary_users_expires ON temporary_users (expires_at);

-- Test accounts that exist become temporary users: their address is the username at 2earl.com,
-- their password stays (its PBKDF2 hash, verified as `pbkdf2-test` and replaced by scrypt at the
-- next sign-in), and they expire in 30 days.
INSERT INTO temporary_users
  (user_id, email, label, purpose, created_by, created_at, expires_at, mfa_exempt,
   captcha_exempt, last_login_at)
SELECT user_id, username || '@2earl.com', label, 'review', created_by, created_at,
       CAST(strftime('%s', 'now') AS INTEGER) + 30 * 86400, 1, 1, last_login_at
FROM test_accounts;
UPDATE users SET primary_email = (SELECT email FROM temporary_users t WHERE t.user_id = users.id)
WHERE id IN (SELECT user_id FROM temporary_users);
INSERT INTO password_credentials (user_id, hash, set_at, last_used_at, failed_count, locked_until)
SELECT user_id,
       'pbkdf2-test$' || iterations || '$' || salt || '$' || password_hash,
       password_set_at, last_login_at, failed_count, locked_until
FROM test_accounts
WHERE true
ON CONFLICT (user_id) DO NOTHING;
DROP TABLE test_accounts;
