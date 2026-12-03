-- Phase 16 (DESIGN §4.38): the service catalog lives here, not in login's code, and every
-- service is turned on per organization.
--
-- Until now five services (mcp, promptshare, emanet, kyc, hr) were written in src/services.ts and
-- only later ones were rows of `registered_services`. From here on every service is a row: staff
-- change them on /admin/services, and no deploy of login is needed to add or change one.

-- Counts changes, so every isolate notices one (src/service-registry.ts `ensureCatalog`).
ALTER TABLE registered_services ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

-- The five services exactly as src/services.ts defined them on 2026-12-02 (commit 332bfd8), with
-- production's resource URLs (wrangler.jsonc vars MCP_RESOURCE … HR_RESOURCE, removed with this).
-- created_at orders them as the code did. A row that already exists is left as it is.
INSERT INTO registered_services
  (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events,
   deletion_binding, deletion_webhook_url, authz_json, enabled, created_at, updated_at, created_by)
VALUES ('mcp', '2earl MCP gateway', 'https://mcp.2earl.com/mcp',
  '[{"name":"Prompt share","resource":"https://mcp.2earl.com/promptshare","scopes":["mcp:promptshare.read","mcp:promptshare.write","mcp:promptshare.state"]}]',
  '{"mcp:tools.read":"See which tools are available to you","mcp:promptshare.read":"Read your prompts and public prompts in Prompt share","mcp:promptshare.write":"Create, change and delete your prompts in Prompt share","mcp:promptshare.state":"Save to and read your shared sessions in Prompt share, including ones other people can see"}',
  NULL,
  0, 0, 'MCP_GATEWAY_EVENTS', NULL,
  NULL,
  1, 1796169600, 1796169600, NULL)
ON CONFLICT (id) DO NOTHING;

INSERT INTO registered_services
  (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events,
   deletion_binding, deletion_webhook_url, authz_json, enabled, created_at, updated_at, created_by)
VALUES ('promptshare', 'Prompt share', 'https://promptshare.cc',
  NULL,
  '{"promptshare:account":"Sign in to Prompt share"}',
  '{"promptshare:account":["https://promptshare.cc/oauth/client.json"]}',
  0, 0, 'PROMPTSHARE_EVENTS', NULL,
  NULL,
  1, 1796169601, 1796169601, NULL)
ON CONFLICT (id) DO NOTHING;

INSERT INTO registered_services
  (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events,
   deletion_binding, deletion_webhook_url, authz_json, enabled, created_at, updated_at, created_by)
VALUES ('emanet', 'Emanet', 'https://kurumsal.emanet.dev',
  '[{"name":"Emanet Saha","resource":"https://saha.emanet.dev","scopes":["emanet:field"]},{"name":"Emanet Merkez","resource":"https://merkez.emanet.dev","scopes":["emanet:control"]}]',
  '{"emanet:partner":"Sign in to Emanet Kurumsal for your organization","emanet:field":"Sign in to Emanet Saha as a field agent","emanet:control":"Sign in to Emanet Merkez as 2earl staff","emanet:cases.read":"Read your organization’s cases and their timelines in Emanet","emanet:cases.write":"Send, change, confirm and withdraw your organization’s cases in Emanet","emanet:events.read":"Read your organization’s case events in Emanet","emanet:invoices.read":"Read your organization’s Emanet invoices"}',
  '{"emanet:partner":["https://kurumsal.emanet.dev/oauth/client.json"],"emanet:field":["https://saha.emanet.dev/oauth/client.json"],"emanet:control":["https://merkez.emanet.dev/oauth/client.json"]}',
  0, 1, 'EMANET_EVENTS', NULL,
  '{"permissions":{"emanet:cases.read":"See the organization’s cases","emanet:cases.write":"Add, change, confirm and withdraw cases, and upload files of cases","emanet:integrations.manage":"Manage API keys and webhooks, which act for the organization","emanet:control.review":"Open Emanet Merkez and settle identity reviews","emanet:control.partners":"Onboard partners and change their terms, prices and fields","emanet:control.agents":"Activate, suspend and vet field agents, and change their bank account for payouts","emanet:control.deliveries":"Confirm or dismiss deliveries to the impound lot","emanet:control.money":"Issue invoices, record receipts, send payouts and close months","emanet:control.settings":"Change Emanet’s settings, providers and launch readiness","emanet:control.privacy":"Answer privacy requests, erase data, place legal holds and open the sealed archive"},"roles":{"emanet:partner_admin":{"name":"Partner admin","assignable":"org","permissions":["emanet:cases.read","emanet:cases.write","emanet:integrations.manage"]},"emanet:case_manager":{"name":"Case manager","assignable":"org","permissions":["emanet:cases.read","emanet:cases.write"]},"emanet:viewer":{"name":"Viewer","assignable":"org","permissions":["emanet:cases.read"]},"emanet:staff_admin":{"name":"Merkez admin","assignable":"platform","privileged":true,"permissions":["emanet:control.review","emanet:control.partners","emanet:control.agents","emanet:control.deliveries","emanet:control.money","emanet:control.settings","emanet:control.privacy"]},"emanet:staff_finance":{"name":"Merkez finance","assignable":"platform","privileged":true,"permissions":["emanet:control.review","emanet:control.money","emanet:control.deliveries"]},"emanet:staff_reviewer":{"name":"Merkez reviewer","assignable":"platform","permissions":["emanet:control.review"]}},"orgDefaults":{"owner":"emanet:partner_admin","admin":"emanet:partner_admin","member":"emanet:case_manager","auditor":"emanet:viewer"},"staffDefaults":{"owner":"emanet:staff_admin","admin":"emanet:staff_admin","support":"emanet:staff_reviewer"},"supportRole":"emanet:viewer","customers":true,"enrolPermission":"emanet:control.partners","teamDefaults":{"owner":"emanet:staff_admin","admin":"emanet:staff_reviewer","auditor":"emanet:staff_reviewer"},"scopeGrants":{"emanet:partner":["emanet:cases.read","emanet:cases.write","emanet:integrations.manage"],"emanet:control":["emanet:control.review","emanet:control.partners","emanet:control.agents","emanet:control.deliveries","emanet:control.money","emanet:control.settings","emanet:control.privacy"],"emanet:field":[],"emanet:cases.read":["emanet:cases.read"],"emanet:cases.write":["emanet:cases.read","emanet:cases.write"],"emanet:events.read":["emanet:cases.read"],"emanet:invoices.read":["emanet:cases.read"]}}',
  1, 1796169602, 1796169602, NULL)
ON CONFLICT (id) DO NOTHING;

INSERT INTO registered_services
  (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events,
   deletion_binding, deletion_webhook_url, authz_json, enabled, created_at, updated_at, created_by)
VALUES ('kyc', '2earl KYC', 'https://kyc.2earl.com',
  NULL,
  '{"kyc:console":"Sign in to the 2earl KYC console","kyc:sessions.write":"Start identity verifications in 2earl KYC for your organization","kyc:sessions.read":"See the status of your organization’s identity verifications","kyc:identity.read":"See the identity details of people your organization verified","kyc:evidence.read":"See the photos taken during your organization’s verifications","kyc:data.delete":"Delete verification data your organization holds in 2earl KYC","kyc:config.write":"Change your organization’s KYC workflows and webhooks","kyc:usage.read":"See your organization’s KYC usage, plan and statements"}',
  '{"kyc:console":["https://kyc.2earl.com/console/client.json"]}',
  0, 1, 'KYC_EVENTS', NULL,
  '{"permissions":{"kyc:sessions.read":"See the organization’s identity verifications and their status","kyc:sessions.create":"Start identity verifications for the organization","kyc:identity.read":"See the identity details of people the organization verified","kyc:evidence.read":"See the photos taken during the organization’s verifications","kyc:reviews.decide":"Approve or reject verifications that wait for the organization’s review","kyc:config.write":"Change the organization’s KYC workflows and webhooks","kyc:usage.read":"See the organization’s KYC usage, plan and statements","kyc:data.delete":"Delete verification data the organization holds in 2earl KYC","kyc:operator.read":"Open 2earl KYC’s back office","kyc:operator.settings":"Change 2earl KYC’s operator settings and document catalogue","kyc:people.search":"Look up 2earl accounts by address in 2earl KYC","kyc:tenants.read":"See KYC customers, their members and delivery logs","kyc:tenants.manage":"Create, activate and suspend KYC customers and connect their apps","kyc:subscriptions.write":"Change a KYC customer’s plan","kyc:plans.read":"See KYC plans and prices","kyc:plans.manage":"Create and retire KYC plans and prices","kyc:statements.manage":"Prepare, finalise and export KYC statements","kyc:sensitive.approve":"Approve a KYC customer for sensitive documents","kyc:audit.read":"Read KYC’s audit log and erasure requests","kyc:tasks.review":"Claim and decide back-office review tasks","kyc:tasks.sensitive":"Decide back-office tasks for sensitive documents","kyc:tasks.lead":"Assign and release back-office tasks, see queue metrics, give second approval"},"roles":{"kyc:owner":{"name":"KYC owner","assignable":"org","privileged":true,"permissions":["kyc:sessions.read","kyc:sessions.create","kyc:reviews.decide","kyc:config.write","kyc:usage.read","kyc:data.delete"]},"kyc:admin":{"name":"KYC admin","assignable":"org","permissions":["kyc:sessions.read","kyc:sessions.create","kyc:reviews.decide","kyc:config.write","kyc:usage.read","kyc:data.delete"]},"kyc:developer":{"name":"KYC developer","assignable":"org","permissions":["kyc:sessions.read","kyc:config.write","kyc:usage.read"]},"kyc:reviewer":{"name":"KYC reviewer","assignable":"org","permissions":["kyc:sessions.read","kyc:reviews.decide"]},"kyc:auditor":{"name":"KYC auditor","assignable":"org","permissions":["kyc:sessions.read","kyc:usage.read"]},"kyc:integration":{"name":"KYC integration","assignable":"org","privileged":true,"permissions":["kyc:sessions.read","kyc:sessions.create","kyc:identity.read","kyc:evidence.read","kyc:data.delete","kyc:usage.read"]},"kyc:operator":{"name":"KYC operator","assignable":"platform","privileged":true,"permissions":["kyc:operator.read","kyc:operator.settings","kyc:people.search","kyc:tenants.read","kyc:tenants.manage","kyc:subscriptions.write","kyc:plans.read","kyc:plans.manage","kyc:statements.manage","kyc:sensitive.approve","kyc:audit.read","kyc:tasks.review","kyc:tasks.sensitive","kyc:tasks.lead"]},"kyc:platform_admin":{"name":"KYC platform admin","assignable":"platform","privileged":true,"permissions":["kyc:operator.read","kyc:operator.settings","kyc:people.search","kyc:tenants.read","kyc:tenants.manage","kyc:subscriptions.write","kyc:plans.read"]},"kyc:finance":{"name":"KYC finance","assignable":"platform","privileged":true,"permissions":["kyc:operator.read","kyc:tenants.read","kyc:subscriptions.write","kyc:plans.read","kyc:plans.manage","kyc:statements.manage"]},"kyc:compliance":{"name":"KYC compliance","assignable":"platform","privileged":true,"permissions":["kyc:operator.read","kyc:tenants.read","kyc:sensitive.approve","kyc:audit.read"]},"kyc:backoffice_reviewer":{"name":"KYC back-office reviewer","assignable":"platform","permissions":["kyc:operator.read","kyc:tasks.review"]},"kyc:sensitive_reviewer":{"name":"KYC sensitive-documents reviewer","assignable":"platform","privileged":true,"permissions":["kyc:operator.read","kyc:tasks.review","kyc:tasks.sensitive"]},"kyc:backoffice_lead":{"name":"KYC back-office lead","assignable":"platform","privileged":true,"permissions":["kyc:operator.read","kyc:tasks.review","kyc:tasks.lead"]},"kyc:support":{"name":"KYC support","assignable":"platform","permissions":["kyc:operator.read","kyc:tenants.read"]}},"orgDefaults":{"owner":"kyc:owner","admin":"kyc:admin","auditor":"kyc:auditor"},"staffDefaults":{"owner":"kyc:operator","admin":"kyc:platform_admin","support":"kyc:support"},"supportRole":"kyc:auditor","customers":true,"enrolPermission":"kyc:tenants.manage","enrolOnInvite":true,"teamDefaults":{"owner":"kyc:platform_admin","admin":"kyc:support","auditor":"kyc:support"},"scopeGrants":{"kyc:console":"*","kyc:sessions.write":["kyc:sessions.create"],"kyc:sessions.read":["kyc:sessions.read"],"kyc:identity.read":["kyc:identity.read"],"kyc:evidence.read":["kyc:evidence.read"],"kyc:data.delete":["kyc:data.delete"],"kyc:config.write":["kyc:config.write"],"kyc:usage.read":["kyc:usage.read"]},"selfService":true}',
  1, 1796169603, 1796169603, NULL)
ON CONFLICT (id) DO NOTHING;

INSERT INTO registered_services
  (id, name, resource, endpoints_json, scopes_json, first_party_clients_json, dpop, organization_events,
   deletion_binding, deletion_webhook_url, authz_json, enabled, created_at, updated_at, created_by)
VALUES ('hr', '2earl HR', 'https://hr.2earl.com',
  NULL,
  '{"hr:console":"Sign in to 2earl HR","hr:jobs.read":"Read job openings","hr:jobs.write":"Create, update, and publish job openings","hr:candidates.read":"Read candidate applications and interview feedback","hr:candidates.write":"Manage candidate pipeline stages and submit feedback","hr:people.read":"Read employee and contractor directory","hr:people.write":"Manage employee profiles, onboarding, and leave","hr:org.admin":"Manage organization HR settings, SSO/SCIM, and compliance"}',
  '{"hr:console":["https://hr.2earl.com/auth/client.json"]}',
  0, 1, 'HR_EVENTS', NULL,
  '{"permissions":{"hr:jobs.read":"View job openings","hr:jobs.write":"Create, edit, publish, and close job openings","hr:candidates.read":"View candidate applications and structured feedback","hr:candidates.write":"Move candidate pipeline stages and record feedback","hr:people.read":"View people directory and onboarding status","hr:people.write":"Create and update people profiles, SCIM groups, and onboarding","hr:leave.read":"View leave policies, balances, and requests","hr:leave.write":"Submit and cancel leave requests","hr:leave.approve":"Approve or reject leave requests and manage policies","hr:audit.read":"Read immutable organization audit logs","hr:org.admin":"Manage organization HR settings, SSO/SCIM, and data retention","hr:tenants.manage":"Enrol and manage HR tenant organizations (platform)","hr:support.read":"Inspect tenant status for platform support"},"roles":{"hr:org_owner":{"name":"HR Organization Owner","assignable":"org","privileged":true,"permissions":["hr:jobs.read","hr:jobs.write","hr:candidates.read","hr:candidates.write","hr:people.read","hr:people.write","hr:leave.read","hr:leave.write","hr:leave.approve","hr:audit.read","hr:org.admin"]},"hr:people_admin":{"name":"People and Compliance Admin","assignable":"org","privileged":true,"permissions":["hr:jobs.read","hr:people.read","hr:people.write","hr:leave.read","hr:leave.write","hr:leave.approve","hr:audit.read","hr:org.admin"]},"hr:recruiter":{"name":"Recruiter","assignable":"org","permissions":["hr:jobs.read","hr:jobs.write","hr:candidates.read","hr:candidates.write","hr:people.read"]},"hr:hiring_manager":{"name":"Hiring Manager","assignable":"org","permissions":["hr:jobs.read","hr:candidates.read","hr:candidates.write","hr:people.read","hr:leave.read","hr:leave.approve"]},"hr:viewer":{"name":"HR Viewer","assignable":"org","permissions":["hr:jobs.read","hr:people.read","hr:leave.read","hr:leave.write"]},"hr:support":{"name":"2earl HR Support","assignable":"platform","privileged":true,"permissions":["hr:tenants.manage","hr:support.read","hr:audit.read"]}},"orgDefaults":{"owner":"hr:org_owner","admin":"hr:people_admin","auditor":"hr:viewer","member":"hr:viewer"},"staffDefaults":{"owner":"hr:support","admin":"hr:support","support":"hr:support"},"supportRole":"hr:viewer","customers":true,"enrolPermission":"hr:tenants.manage","enrolOnInvite":true,"scopeGrants":{"hr:console":"*","hr:jobs.read":["hr:jobs.read"],"hr:jobs.write":["hr:jobs.read","hr:jobs.write"],"hr:candidates.read":["hr:candidates.read"],"hr:candidates.write":["hr:candidates.read","hr:candidates.write"],"hr:people.read":["hr:people.read","hr:leave.read"],"hr:people.write":["hr:people.read","hr:people.write","hr:leave.read","hr:leave.write","hr:leave.approve"],"hr:org.admin":["hr:org.admin","hr:audit.read","hr:leave.approve"]},"selfService":true}',
  1, 1796169604, 1796169604, NULL)
ON CONFLICT (id) DO NOTHING;


-- An organization now sees a service (service accounts, token exchange, roles) only once 2earl
-- staff turned it on for that organization (`org_services`), whatever the service: until now that
-- held only for the apps with customers (Emanet, KYC, HR), and every organization was offered
-- the MCP gateway. Nothing an organization already set up is taken away: where a customer
-- organization holds a service account for one of the services that were open to everyone, or a
-- token-exchange policy towards one, that service is turned on for it. The apps with customers
-- were already switched per organization: what staff turned off there stays off.
INSERT INTO org_services (org_id, service, status, enrolled_by, enrolled_at, updated_at)
SELECT DISTINCT used.org_id, rs.id, 'active', NULL,
       CAST(strftime('%s', 'now') AS INTEGER), CAST(strftime('%s', 'now') AS INTEGER)
FROM (
  SELECT org_id, resource FROM service_accounts
  UNION
  SELECT org_id, target_resource FROM sts_policies
) AS used
JOIN organizations o ON o.id = used.org_id AND o.kind = 'customer'
JOIN registered_services rs
  ON rs.resource = used.resource
  OR EXISTS (
    SELECT 1 FROM json_each(COALESCE(rs.endpoints_json, '[]')) AS e
    WHERE json_extract(e.value, '$.resource') = used.resource
  )
WHERE COALESCE(json_extract(rs.authz_json, '$.customers'), 0) <> 1
ON CONFLICT (org_id, service) DO NOTHING;
