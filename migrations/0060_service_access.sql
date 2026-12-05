-- Who may use a service (DESIGN §4.58). Three kinds:
--   anyone with a 2earl account (the default): people who sign up are added to its people;
--   anyone, but its staff side only for its team (staff_team_only): Emanet Merkez, the KYC back
--     office, HR's support side;
--   only its team (team_only, migration 0058): 2earl Books.
ALTER TABLE registered_services ADD COLUMN staff_team_only INTEGER NOT NULL DEFAULT 0;

UPDATE registered_services
SET staff_team_only = 1,
    version = version + 1,
    updated_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE id IN ('emanet', 'kyc', 'hr');

-- HR's support side had no role for its own team; now that 2earl staff roles give nothing there,
-- the team's owners and admins hold it.
UPDATE registered_services
SET authz_json = json_set(authz_json, '$.teamDefaults', json('{"owner":"hr:support","admin":"hr:support"}')),
    version = version + 1
WHERE id = 'hr' AND authz_json IS NOT NULL AND json_extract(authz_json, '$.teamDefaults') IS NULL;

-- A service's people: every account that has signed in to it or connected an app to it, added
-- by login the first time (nobody adds them by hand). For a service only its team may use, the
-- people are its team; this still records who of them used it and when.
CREATE TABLE service_people (
  service_id TEXT    NOT NULL,
  user_id    TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  first_at   INTEGER NOT NULL,
  last_at    INTEGER NOT NULL,
  PRIMARY KEY (service_id, user_id)
) STRICT;

CREATE INDEX idx_service_people_last ON service_people (service_id, last_at DESC);
