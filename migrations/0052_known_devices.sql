-- Known devices (DESIGN §4.50). A browser gets a random, long-lived device cookie; login keeps
-- only its HMAC per account. A sign-in from a browser the account hasn't used before is emailed
-- to the person; a browser can be remembered for the second factor for a while.
CREATE TABLE known_devices (
  user_id           TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  device_hash       TEXT    NOT NULL,
  -- A coarse name ("Firefox on Windows"), never the user agent.
  label             TEXT,
  ip_prefix         TEXT,
  first_seen_at     INTEGER NOT NULL,
  last_seen_at      INTEGER NOT NULL,
  -- Until when this browser skips the second factor at sign-in. NULL: it doesn't.
  mfa_trusted_until INTEGER,
  PRIMARY KEY (user_id, device_hash)
) STRICT;
CREATE INDEX known_devices_seen ON known_devices (last_seen_at);

-- Which browser a session is on, so a remembered one counts.
ALTER TABLE sessions ADD COLUMN device_hash TEXT;
