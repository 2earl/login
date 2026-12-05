-- Mail delivery health (DESIGN §4.55): how many emails the provider took and refused, per day.
-- Counts and the provider's error code only: no addresses, no subjects.
CREATE TABLE mail_stats (
  day            INTEGER NOT NULL PRIMARY KEY,
  sent           INTEGER NOT NULL DEFAULT 0,
  failed         INTEGER NOT NULL DEFAULT 0,
  last_error     TEXT,
  last_failed_at INTEGER
) STRICT;
