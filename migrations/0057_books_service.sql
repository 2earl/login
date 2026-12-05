-- 2earl Books (2earl/resources docs/DESIGN.md §11): a private library of classical Islamic books
-- behind the MCP gateway. Like Prompt Share, it is two things in the catalog (0042):
--
-- 1. On the gateway's entry: its two permissions and its own address, https://mcp.2earl.com/books.
--    Only what is added changes, so anything staff changed on /admin/services since stays, and
--    running this twice adds nothing twice. The version goes up, so every isolate reloads the
--    catalog (src/service-registry.ts `ensureCatalog`).
UPDATE registered_services
SET scopes_json = json_patch(
      scopes_json,
      '{"mcp:books.read":"Search and read the books in 2earl Books","mcp:books.write":"Save, change and delete your notes in 2earl Books"}'
    ),
    endpoints_json = json_insert(
      COALESCE(endpoints_json, '[]'),
      '$[#]',
      json('{"name":"2earl Books","resource":"https://mcp.2earl.com/books","scopes":["mcp:books.read","mcp:books.write"]}')
    ),
    version = version + 1,
    updated_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE id = 'mcp'
  AND instr(COALESCE(endpoints_json, ''), 'https://mcp.2earl.com/books') = 0;

-- 2. The service itself, so that deleting an account reaches it and "Download your data" includes
--    it (binding BOOKS_EVENTS in wrangler.jsonc: the Worker `books`, entrypoint AccountEvents).
--    Its site has no sign-in. A catalog entry needs a permission of its own, so it has one that
--    only the site's own client could ask for, and the site has no client: nobody can get it.
INSERT INTO registered_services
  (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events,
   deletion_binding, deletion_webhook_url, authz_json, enabled, created_at, updated_at, created_by)
VALUES ('books', '2earl Books', 'https://books.2earl.com',
  NULL,
  '{"books:account":"Sign in to 2earl Books"}',
  '{"books:account":["https://books.2earl.com/oauth/client.json"]}',
  0, 0, 'BOOKS_EVENTS', NULL,
  NULL,
  1, CAST(strftime('%s', 'now') AS INTEGER), CAST(strftime('%s', 'now') AS INTEGER), NULL)
ON CONFLICT (id) DO NOTHING;
