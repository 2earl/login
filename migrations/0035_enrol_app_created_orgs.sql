-- Organizations KYC created (its customers' own sign-up, or its staff's invitation) before login
-- enrolled them on creation (DESIGN §4.35): they are KYC customers. Idempotent.
INSERT INTO org_services (org_id, service, status, enrolled_by, enrolled_at, updated_at)
SELECT o.id, 'kyc', 'active', NULL, o.created_at, o.created_at
FROM organizations o
WHERE o.kind = 'customer'
  AND EXISTS (
    SELECT 1 FROM audit_events e
    WHERE e.event = 'org.created'
      AND json_extract(e.detail, '$.org') = o.id
      AND json_extract(e.detail, '$.via') IN ('kyc', 'kyc:self_service')
  )
ON CONFLICT DO NOTHING;
