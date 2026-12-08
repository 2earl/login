-- Meyl's administration (https://meyl.2earl.com) signs in with a scope of its own, meyl:staff, that
-- carries only staff permissions. Meyl is staff_team_only (0061), so login now refuses that sign-in
-- to anyone off Meyl's team at /authorize and at the token endpoint: the administration never
-- receives a token, or any data, for someone who may not use it. meyl.app keeps meyl:account, open
-- to everyone, for its own client only.
UPDATE registered_services
SET scopes_json = '{"meyl:account":"Sign in to Meyl","meyl:staff":"Sign in to Meyl administration"}',
    first_party_clients_json = '{"meyl:account":["https://meyl.app/oauth/client.json"],"meyl:staff":["https://meyl.2earl.com/oauth/client.json"]}',
    authz_json = '{"permissions":{"meyl:moderation.manage":"Handle cases, reports, appeals and people in Meyl","meyl:settings.manage":"Change Meyl settings, read its audit log and delete a person’s data"},"roles":{"meyl:moderator":{"name":"Moderator","assignable":"platform","permissions":["meyl:moderation.manage"]},"meyl:admin":{"name":"Admin","assignable":"platform","permissions":["meyl:moderation.manage","meyl:settings.manage"]}},"staffDefaults":{"owner":"meyl:admin"},"teamDefaults":{"owner":"meyl:admin","admin":"meyl:admin","member":"meyl:moderator"},"scopeGrants":{"meyl:account":"*","meyl:staff":["meyl:moderation.manage","meyl:settings.manage"]}}',
    version = version + 1,
    updated_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE id = 'meyl';
