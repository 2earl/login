-- Phase 14 (DESIGN §4.35): organizations are the customers of 2earl's apps, and each app has a
-- team of its own.

-- 'customer': a company or institution that uses 2earl's apps (the default; every existing one).
-- 'internal': an app's own team (one per app, `internal_service`): its members are that app's
-- staff, given the app's platform roles inside it instead of on /admin/team.
ALTER TABLE organizations ADD COLUMN kind TEXT NOT NULL DEFAULT 'customer'
  CHECK (kind IN ('customer', 'internal'));
ALTER TABLE organizations ADD COLUMN internal_service TEXT;
CREATE UNIQUE INDEX organizations_internal_service ON organizations (internal_service)
  WHERE internal_service IS NOT NULL;

CREATE TRIGGER organizations_kind_insert BEFORE INSERT ON organizations
WHEN (NEW.kind = 'internal') <> (NEW.internal_service IS NOT NULL)
BEGIN
  SELECT RAISE(ABORT, 'an internal organization names its app, and only it does');
END;
CREATE TRIGGER organizations_kind_update BEFORE UPDATE OF kind, internal_service ON organizations
BEGIN
  SELECT RAISE(ABORT, 'an organization''s kind is set when it is made');
END;

-- Which apps a customer organization uses. 2earl staff enrol it (contracts, plans and data
-- processing terms are agreed outside); an organization holds an app's permissions only while
-- it is enrolled and active there.
CREATE TABLE org_services (
  org_id      TEXT    NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  service     TEXT    NOT NULL,
  status      TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  enrolled_by TEXT    REFERENCES users (id) ON DELETE SET NULL,
  enrolled_at INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (org_id, service)
) STRICT;
CREATE INDEX org_services_service ON org_services (service, status);

CREATE TRIGGER org_services_customers_only BEFORE INSERT ON org_services
WHEN (SELECT kind FROM organizations WHERE id = NEW.org_id) = 'internal'
BEGIN
  SELECT RAISE(ABORT, 'an app team is not a customer');
END;

-- Until now every organization could use Emanet Kurumsal; they keep it.
INSERT INTO org_services (org_id, service, status, enrolled_by, enrolled_at, updated_at)
SELECT id, 'emanet', 'active', NULL, created_at, created_at FROM organizations;
