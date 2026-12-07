-- Meyl (2earl/dating docs/DESIGN.md): a values-first place to meet, at https://meyl.app, with its
-- administration at https://meyl.2earl.com. People sign in with their login account; Meyl itself
-- never shows 2earl's name.
--   meyl:account   the sign-in of Meyl's two sites, for their own clients only;
--   meyl:moderation.manage  cases, reports, appeals and people in the administration;
--   meyl:settings.manage  also settings, the audit log and deleting a person's data.
-- Anyone may use Meyl; its staff side is for its team only (the 2earl owner is an admin without
-- being on it). Deleting an account reaches Meyl through MEYL_EVENTS (wrangler.jsonc).
INSERT INTO registered_services
  (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events,
   deletion_binding, deletion_webhook_url, authz_json, enabled, created_at, updated_at, created_by,
   icon_url, team_only, staff_team_only)
VALUES ('meyl', 'Meyl', 'https://meyl.app',
  NULL,
  '{"meyl:account":"Sign in to Meyl"}',
  '{"meyl:account":["https://meyl.app/oauth/client.json","https://meyl.2earl.com/oauth/client.json"]}',
  0, 0, 'MEYL_EVENTS', NULL,
  '{"permissions":{"meyl:moderation.manage":"Handle cases, reports, appeals and people in Meyl","meyl:settings.manage":"Change Meyl settings, read its audit log and delete a person’s data"},"roles":{"meyl:moderator":{"name":"Moderator","assignable":"platform","permissions":["meyl:moderation.manage"]},"meyl:admin":{"name":"Admin","assignable":"platform","permissions":["meyl:moderation.manage","meyl:settings.manage"]}},"staffDefaults":{"owner":"meyl:admin"},"teamDefaults":{"owner":"meyl:admin","admin":"meyl:admin","member":"meyl:moderator"},"scopeGrants":{"meyl:account":"*"}}',
  1, CAST(strftime('%s', 'now') AS INTEGER), CAST(strftime('%s', 'now') AS INTEGER), NULL,
  'https://meyl.app/assets/icon.svg', 0, 1)
ON CONFLICT (id) DO NOTHING;

-- Both sites' clients are 2earl's own: shown as verified on the consent page.
INSERT INTO trusted_clients (client_id, note, created_at)
VALUES ('https://meyl.app/oauth/client.json', 'Meyl', CAST(strftime('%s', 'now') AS INTEGER)),
       ('https://meyl.2earl.com/oauth/client.json', 'Meyl administration', CAST(strftime('%s', 'now') AS INTEGER))
ON CONFLICT (client_id) DO NOTHING;
