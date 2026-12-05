-- Account events to services (DESIGN §4.51): what happened to accounts, memberships and
-- organizations, for the services that asked. IDs only, never names or addresses: a service that
-- needs more asks the people directory, if it may.
ALTER TABLE registered_services ADD COLUMN events_json TEXT;

CREATE TABLE account_events (
  id              TEXT    PRIMARY KEY,
  service         TEXT    NOT NULL REFERENCES registered_services (id) ON DELETE CASCADE,
  event           TEXT    NOT NULL,
  payload         TEXT    NOT NULL,
  created_at      INTEGER NOT NULL,
  next_attempt_at INTEGER NOT NULL,
  attempts        INTEGER NOT NULL DEFAULT 0,
  last_attempt_at INTEGER,
  last_error      TEXT,
  state           TEXT    NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'dead'))
) STRICT;
CREATE INDEX account_events_due ON account_events (state, next_attempt_at, created_at);
CREATE INDEX account_events_service ON account_events (service, state);
