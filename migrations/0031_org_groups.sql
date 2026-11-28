-- Phase 13b (DESIGN §4.32): groups an organization makes itself, beside the ones its directory
-- sends (scim_groups). Only for giving roles in 2earl's apps: they don't set organization roles
-- or app access, which follow the directory alone.
CREATE TABLE org_groups (
  id          TEXT    PRIMARY KEY, -- 'grp_…'
  org_id      TEXT    NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  name        TEXT    NOT NULL,
  created_by  TEXT    REFERENCES users (id) ON DELETE SET NULL,
  created_at  INTEGER NOT NULL,
  UNIQUE (org_id, name COLLATE NOCASE)
) STRICT;

CREATE TABLE org_group_members (
  group_id TEXT NOT NULL REFERENCES org_groups (id) ON DELETE CASCADE,
  user_id  TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  added_at INTEGER NOT NULL,
  PRIMARY KEY (group_id, user_id)
) STRICT;
CREATE INDEX org_group_members_user ON org_group_members (user_id);

-- A group's roles go with it.
CREATE TRIGGER authz_org_group_deleted AFTER DELETE ON org_groups
BEGIN
  DELETE FROM authz_assignments WHERE principal_kind = 'group' AND principal_id = OLD.id;
END;

-- Leaving the organization takes a person out of its groups.
CREATE TRIGGER org_group_member_left AFTER DELETE ON org_members
BEGIN
  DELETE FROM org_group_members
  WHERE user_id = OLD.user_id
    AND group_id IN (SELECT id FROM org_groups WHERE org_id = OLD.org_id);
END;
