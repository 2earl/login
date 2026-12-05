-- Email and password sign-in, sign-up with a verified address, and password reset (DESIGN §4.46).

-- An account's password: a credential of the account, not a kind of account. Only a hash is kept
-- (scrypt, salted and keyed with PASSWORD_PEPPER; `algo$params$salt$hash`, so it can be upgraded).
CREATE TABLE password_credentials (
  user_id      TEXT    PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  hash         TEXT    NOT NULL,
  set_at       INTEGER NOT NULL,
  last_used_at INTEGER,
  failed_count INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER,
  -- Staff asked for a new one: the next sign-in sets it before going on.
  must_change  INTEGER NOT NULL DEFAULT 0 CHECK (must_change IN (0, 1))
) STRICT;

-- The terms a person accepted when they signed up, and when.
CREATE TABLE terms_acceptances (
  user_id     TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  version     TEXT    NOT NULL,
  accepted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, version)
) STRICT;

-- Email codes confirm a sign-up and a password reset too. The password waits, hashed, with the
-- code (never a row of users before the address is proven).
CREATE TABLE email_codes_new (
  id_hash      TEXT PRIMARY KEY,
  email        TEXT    NOT NULL,
  code_hash    TEXT    NOT NULL,
  link_hash    TEXT    NOT NULL UNIQUE,
  purpose      TEXT    NOT NULL CHECK (purpose IN ('sign_in', 'delete_account', 'link_email',
                 'sign_up', 'reset_password')),
  user_id      TEXT,
  return_to    TEXT,
  attempts     INTEGER NOT NULL DEFAULT 0,
  ip_prefix    TEXT,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  used_at      INTEGER,
  pending_hash TEXT,
  pending_name TEXT
) STRICT;
INSERT INTO email_codes_new
  (id_hash, email, code_hash, link_hash, purpose, user_id, return_to, attempts, ip_prefix,
   created_at, expires_at, used_at)
SELECT id_hash, email, code_hash, link_hash, purpose, user_id, return_to, attempts, ip_prefix,
       created_at, expires_at, used_at
FROM email_codes;
DROP TABLE email_codes;
ALTER TABLE email_codes_new RENAME TO email_codes;
CREATE INDEX email_codes_email ON email_codes (email, created_at);
CREATE INDEX email_codes_ip ON email_codes (ip_prefix, created_at);
CREATE INDEX email_codes_created ON email_codes (created_at);
