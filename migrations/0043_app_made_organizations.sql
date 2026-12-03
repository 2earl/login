-- DESIGN §4.40: organizations that apps make, and what apps may turn on by themselves.

-- A service 2earl staff took away from an organization. Without this, removing a self-service
-- app (KYC, HR) did not last: the organization's owner turned it on again by signing in to the
-- app. While a row is here, only staff (on /admin, or the app's staff who hold its
-- `enrolPermission`) turn that service on for that organization again; that removes the row.
CREATE TABLE org_service_removals (
  org_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  removed_by TEXT,
  removed_at INTEGER NOT NULL,
  PRIMARY KEY (org_id, service)
) STRICT;

-- Which organization an app's invitation made (`OrganizationProvisioning.create` with `ref`):
-- asking again with the same invitation answers with the same organization, instead of making
-- a second one when the app failed after login had made the first.
CREATE TABLE org_provisions (
  service TEXT NOT NULL,
  ref TEXT NOT NULL,
  org_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (service, ref)
) STRICT;

CREATE INDEX org_provisions_org ON org_provisions (org_id);

-- Staff removals before this table existed, from the security log: every removal that was not
-- followed by turning the same service on again for the same organization.
INSERT INTO org_service_removals (org_id, service, removed_by, removed_at)
SELECT json_extract(e.detail, '$.org'), json_extract(e.detail, '$.service'), e.actor_user_id, MAX(e.at)
FROM audit_events e
JOIN organizations o ON o.id = json_extract(e.detail, '$.org')
WHERE e.event = 'admin.org_app_removed'
  AND json_extract(e.detail, '$.service') IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM org_services s
    WHERE s.org_id = json_extract(e.detail, '$.org')
      AND s.service = json_extract(e.detail, '$.service')
  )
GROUP BY 1, 2;
