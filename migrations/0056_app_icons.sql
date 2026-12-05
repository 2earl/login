-- App and service icons on the consent page and in the lists of apps (DESIGN §4.56).
-- A service's own icon, set on /admin/services; without one, its site's icon is used.
ALTER TABLE registered_services ADD COLUMN icon_url TEXT;

-- Icons fetched from apps' sites, kept so a page doesn't wait on another site: the image itself
-- (at most 256 KB, checked to be PNG, JPEG, GIF, WebP, ICO or SVG), or a failure, retried later.
CREATE TABLE app_icons (
  source       TEXT    PRIMARY KEY,
  content_type TEXT,
  body         BLOB,
  fetched_at   INTEGER NOT NULL
) STRICT;
