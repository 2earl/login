-- What a service may ask login's people directory (DESIGN §4.48): the generic `Directory`
-- entrypoint answers a service only what its catalog entry allows, so a new app needs no code in
-- login. JSON: {"findByEmail": true, "profiles": true, "search": false, "searchOrganizations": false}.
ALTER TABLE registered_services ADD COLUMN directory_json TEXT;

-- What KYC and Prompt Share already use through their own entrypoints.
UPDATE registered_services
SET directory_json = '{"findByEmail":true,"profiles":true,"search":true,"searchOrganizations":true}'
WHERE id = 'kyc';
UPDATE registered_services SET directory_json = '{"findByEmail":true}' WHERE id = 'promptshare';
