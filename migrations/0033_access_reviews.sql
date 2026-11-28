-- Phase 13e (DESIGN §4.32): access reviews. An owner starts one; owners and admins confirm or
-- remove each role given in the organization; finishing removes what was marked.
CREATE TABLE access_reviews (
  id          TEXT    PRIMARY KEY, -- 'arv_…'
  org_id      TEXT    NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  started_by  TEXT    REFERENCES users (id) ON DELETE SET NULL,
  started_at  INTEGER NOT NULL,
  finished_by TEXT    REFERENCES users (id) ON DELETE SET NULL,
  finished_at INTEGER
) STRICT;
CREATE INDEX access_reviews_org ON access_reviews (org_id, started_at);

CREATE TABLE access_review_items (
  review_id     TEXT    NOT NULL REFERENCES access_reviews (id) ON DELETE CASCADE,
  assignment_id TEXT    NOT NULL,
  -- A copy, so the review stays readable after the role is gone.
  principal     TEXT    NOT NULL,
  role          TEXT    NOT NULL,
  service       TEXT    NOT NULL,
  decision      TEXT    CHECK (decision IN ('keep', 'remove')),
  decided_by    TEXT    REFERENCES users (id) ON DELETE SET NULL,
  decided_at    INTEGER,
  PRIMARY KEY (review_id, assignment_id)
) STRICT;
