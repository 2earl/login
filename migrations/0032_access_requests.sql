-- Phase 13e (DESIGN §4.32): asking for a role for a while, and letting 2earl staff help.

-- A member asks for a role for some hours; an owner or admin who could give it decides.
CREATE TABLE access_requests (
  id           TEXT    PRIMARY KEY, -- 'arq_…'
  org_id       TEXT    NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  requester    TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  role         TEXT    NOT NULL,
  service      TEXT    NOT NULL,
  hours        INTEGER NOT NULL CHECK (hours BETWEEN 1 AND 720),
  reason       TEXT    NOT NULL,
  status       TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'approved', 'denied', 'withdrawn')),
  decided_by   TEXT    REFERENCES users (id) ON DELETE SET NULL,
  decided_at   INTEGER,
  assignment   TEXT,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX access_requests_org ON access_requests (org_id, status);

-- An owner lets 2earl staff into the organization in one app, for up to 72 hours.
CREATE TABLE support_access (
  id         TEXT    PRIMARY KEY, -- 'sup_…'
  org_id     TEXT    NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  service    TEXT    NOT NULL,
  granted_by TEXT    REFERENCES users (id) ON DELETE SET NULL,
  reason     TEXT    NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ended_at   INTEGER
) STRICT;
CREATE INDEX support_access_org ON support_access (org_id, service);

-- Leaving the organization withdraws what the person asked for.
CREATE TRIGGER access_request_member_left AFTER DELETE ON org_members
BEGIN
  UPDATE access_requests SET status = 'withdrawn'
  WHERE org_id = OLD.org_id AND requester = OLD.user_id AND status = 'open';
END;
