-- The platform API (DESIGN §4.49): what staff do on /admin, for scripts. The owner makes a key
-- with a staff role (admin or support); it can do what that role can on the pages, never more,
-- never on the owner or on staff. Only the key's SHA-256 is kept.
CREATE TABLE platform_api_keys (
  id           TEXT    PRIMARY KEY,
  name         TEXT    NOT NULL,
  role         TEXT    NOT NULL CHECK (role IN ('admin', 'support')),
  key_hash     TEXT    NOT NULL UNIQUE,
  created_by   TEXT,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER,
  last_used_at INTEGER
) STRICT;

-- Writes repeated with the same Idempotency-Key answer as the first time, for a day.
CREATE TABLE api_idempotency (
  key_id      TEXT    NOT NULL,
  idem_key    TEXT    NOT NULL,
  status      INTEGER NOT NULL,
  body        TEXT    NOT NULL,
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (key_id, idem_key)
) STRICT;
CREATE INDEX api_idempotency_created ON api_idempotency (created_at);
