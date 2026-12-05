-- Test accounts for app-directory reviewers (DESIGN §4.42): OpenAI, Anthropic and Google review
-- an app by signing in to a demo account, and OpenAI refuses accounts that need a second factor,
-- an email code or a magic link. Staff create these accounts on /admin/invitations; each signs in
-- with a username and a password, only at /login/test, and can't have a second factor, staff role
-- or organization. Only a PBKDF2 hash of the password is kept, salted and peppered.
CREATE TABLE test_accounts (
  user_id         TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  username        TEXT    NOT NULL UNIQUE CHECK (username = lower(username)),
  label           TEXT    NOT NULL,
  password_hash   TEXT    NOT NULL,
  salt            TEXT    NOT NULL,
  iterations      INTEGER NOT NULL,
  created_by      TEXT,
  created_at      INTEGER NOT NULL,
  password_set_at INTEGER NOT NULL,
  last_login_at   INTEGER,
  failed_count    INTEGER NOT NULL DEFAULT 0,
  locked_until    INTEGER
) STRICT;

-- Sessions can start with a test account's password: widen the check as 0015 and 0019 did.
ALTER TABLE sessions ADD COLUMN sign_in_method TEXT
  CHECK (sign_in_method IN ('google', 'email', 'passkey', 'saml', 'oidc', 'password'));
UPDATE sessions SET sign_in_method = method;
ALTER TABLE sessions DROP COLUMN method;
ALTER TABLE sessions RENAME COLUMN sign_in_method TO method;
