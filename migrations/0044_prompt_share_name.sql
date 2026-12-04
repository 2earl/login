-- The product's name is "Prompt Share", both words capitalised (owner, 2026-12-04). The service
-- catalog (0042) holds it as data: the service's name, the name of its address on the MCP gateway
-- and the consent wording of four permissions. replace() changes only those words, so anything
-- staff changed on /admin/services since stays. The version goes up, so every isolate reloads the
-- catalog (src/service-registry.ts `ensureCatalog`).
UPDATE registered_services
SET name = replace(name, 'Prompt share', 'Prompt Share'),
    endpoints_json = replace(endpoints_json, 'Prompt share', 'Prompt Share'),
    scopes_json = replace(scopes_json, 'Prompt share', 'Prompt Share'),
    version = version + 1,
    updated_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE instr(name, 'Prompt share') > 0
   OR instr(endpoints_json, 'Prompt share') > 0
   OR instr(scopes_json, 'Prompt share') > 0;
