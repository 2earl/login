-- 2earl Books has an icon of its own (an open book on a rahle), served by its site. Named here
-- so the consent page and the lists of apps show it without looking for it on the site (§4.56).
UPDATE registered_services
SET icon_url = 'https://books.2earl.com/icon.svg',
    version = version + 1,
    updated_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE id = 'books';

-- The site had no icon until now; what was kept from looking is dropped, so the icon shows at once.
DELETE FROM app_icons
WHERE source IN ('site:https://books.2earl.com', 'image:https://books.2earl.com/icon.svg');
