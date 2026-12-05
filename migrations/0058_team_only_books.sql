-- Services only their team may use (DESIGN §4.58), and the first one: 2earl Books.
ALTER TABLE registered_services ADD COLUMN team_only INTEGER NOT NULL DEFAULT 0;

-- 2earl Books gets a site people sign in to (books.2earl.com) and an API there. Its catalog entry
-- (0057) had one placeholder permission; this is its real set:
--   books:account         the site's own sign-in, for the site's client only;
--   books:library.read    an app or script may search and read the books through the API;
--   books:library.write   an app or script may add and remove books through the API.
-- What a person may do comes from the roles below (reader, librarian), which they hold through
-- the Books team; the 2earl owner is a librarian without being on it. The service is team-only:
-- nobody else can sign in or connect an app, on its site or on the MCP gateway.
UPDATE registered_services
SET scopes_json = '{"books:account":"Sign in to 2earl Books","books:library.read":"Search and read the books in 2earl Books","books:library.write":"Add and remove books in 2earl Books"}',
    first_party_clients_json = '{"books:account":["https://books.2earl.com/oauth/client.json"]}',
    authz_json = '{"permissions":{"books:library.read":"Search and read the books","books:library.manage":"Add, reprocess and remove books"},"roles":{"books:reader":{"name":"Reader","assignable":"platform","permissions":["books:library.read"]},"books:librarian":{"name":"Librarian","assignable":"platform","permissions":["books:library.read","books:library.manage"]}},"staffDefaults":{"owner":"books:librarian"},"teamDefaults":{"owner":"books:librarian","admin":"books:librarian","member":"books:reader","auditor":"books:reader"},"scopeGrants":{"books:account":"*","books:library.read":["books:library.read"],"books:library.write":["books:library.read","books:library.manage"]}}',
    team_only = 1,
    version = version + 1,
    updated_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE id = 'books';

-- The site's own client is 2earl's: shown as verified on the consent page.
INSERT INTO trusted_clients (client_id, note, created_at)
VALUES ('https://books.2earl.com/oauth/client.json', '2earl Books',
        CAST(strftime('%s', 'now') AS INTEGER))
ON CONFLICT (client_id) DO NOTHING;
