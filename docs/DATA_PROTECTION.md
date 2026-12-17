# login.2earl.com — Data Protection Notes

Status: **Draft for review** · Owner: @FerhatDundar · Last updated: 2026-12-18

> These are engineering notes on how the service handles personal data. They are **not legal
> advice**. The legal pages (`https://2earl.com/privacy`, `/terms`, `/imprint`, in the `2earl/website`
> repo) must be reviewed by someone qualified before
> sign-up is opened (phase 5). Items marked **[verify]** need that review.

The service is operated from Germany and will have users in the EU, so the GDPR applies, along
with German law on telemedia: TDDDG for cookies, DDG for the imprint **[verify]**.

---

## 1. Principles applied in the design

- **Minimisation.** We ask Google only for `openid email profile`. We keep:
  - the Google `sub`, email, `email_verified` and display name;
  - not the profile picture, locale or Google tokens.
- **Pseudonymisation.** Data stored in KV holds only our internal user ID.
- **Location.** The D1 database and the KV namespace are both created with jurisdiction `eu`
  (`infra/storage.tf`). This cannot be added later. D1 read replication is disabled so no copies
  run outside the EU.
- **No tracking of people.** No advertising, no analytics cookies. Cloudflare Web Analytics counts
  page loads and their speed, without cookies or anything stored in the browser. It is off for
  visitors from the EEA, the United Kingdom and Switzerland (zone setting "Enable, excluding visitor
  data in the EU", checked 2026-12-17). Keep it that way: the privacy policy (§2) promises it.
- **Short retention by default** (§4).

## 2. Data inventory

| Data | Where | Source | Purpose |
|---|---|---|---|
| Google subject ID (`sub`) | D1 `identities` | Google ID token | Identify the account |
| Email, `email_verified` | D1 `identities`, `users.primary_email` | Google | Show the account; contact on security issues; let Prompt Share find the account when someone shares a prompt with that address (only the user ID is returned) |
| Display name | D1 `users` | Google, or the user (`/welcome`, `/account/name`) | Show the account |
| Password hash (scrypt, salted, peppered), when it was set and last used, failed tries and lock | D1 `password_credentials` | The user (DESIGN §4.46) | Sign in with an address and a password. The password itself is never stored |
| Browsers the account signed in from: an HMAC of a random device cookie, a coarse device name, the network prefix, first and last sign-in, until when it skips the second factor | D1 `known_devices`; the cookie `__Host-device` in the browser | Sign-ins (DESIGN §4.50) | Tell the person about a new browser; remember one for the second factor if they ask. Deleted after about 400 days unseen, or with the account |
| Terms accepted at sign-up (the terms' address) and when | D1 `terms_acceptances` | The user | Record of the agreement |
| Email address of an email sign-in method | D1 `identities` (provider `email`), `users.primary_email` | User, verified with a code | Sign in; security notices |
| Email codes in progress (address, HMACs of code, link and cookie, purpose, tries, IP prefix, times) | D1 `email_codes` | System | Verify the address; enforce send limits. Deleted 2 days after creation, and with the account |
| Security notices sent by email (sign-in method or second factor changed, new recovery codes, first approval of an app, account deleted) | Cloudflare Email Service (not stored by us) | System | Tell the user about changes to their account (Art. 6(1)(b), (f)) |
| Session records (hashed ID, timestamps, IP prefix, user-agent hash, a coarse device name such as "Firefox on Windows", how the session signed in) | D1 `sessions` | Request | Keep the user signed in; detect abuse; let the user see and sign out their devices |
| Per-site IDs for "Sign in with 2earl" (a random ID per account and site host) | D1 `oidc_subjects` | When you first sign in to a site with 2earl | Give each site its own ID for you, so sites can't link you to each other |
| Pending device sign-ins (hashed device code, the short code, the app, scopes and, once approved, a one-time authorization code) | D1 `device_codes` | Request | Sign a device in after you approve it elsewhere; at most 10 minutes |
| Pending passkey sign-in challenges (hashed browser cookie, random challenge, account ID only when confirming it's you) | D1 `passkey_challenges` | Request | Check a passkey sign-in; at most 5 minutes |
| Login transaction (`state`, `nonce`, PKCE verifier) | D1 `login_tx` | Generated | Secure the sign-in, ≤ 10 min |
| OAuth grants and tokens (hashed, encrypted props `{uid, authTime}`) | KV | Generated | Authorise apps the user approved |
| Consent decisions | Signed cookie + grants | User | Remember approvals |
| Chosen language (`en`, `tr`) | Cookie `__Host-lang` (1 year) and D1 `users.locale` | User or browser | Show pages and send emails in the person's language. Strictly necessary: it carries out their choice. Deleted with the account |
| Audit events (event, time, IP prefix, client ID, user ID) | D1 `audit_events` | Generated | Security and accountability |
| Second-factor data (passkey public keys, IDs, names and counters; encrypted TOTP secret; hashed recovery codes; wrong-attempt counter and lock time) | D1 `mfa_factors`, `recovery_codes`, `users` | User (enrolment) | Protect the account. Deleted with the factor or the account; included in the export without secrets |
| Second-factor steps in progress (passkey challenge, TOTP secret being set up, new recovery codes before they are shown) | D1 `mfa_pending` | System | ≤ 10 minutes, deleted with the session |
| Organizations: name, status, members and their roles, when each joined | D1 `organizations`, `org_members` | Users who create or join one | Let a team use 2earl together. Members see each other's name and email address; services see account IDs and roles; sites see the organizations only with the `organizations` scope |
| Roles in organizations and across 2earl: custom roles (name, description, permissions), assignments (account or group, role, organization, optional resource and end date, who gave it, when, the reason they typed) | D1 `authz_roles`, `authz_role_permissions`, `authz_assignments` | Organization owners and admins; the 2earl owner for staff | Decide what each person may do in 2earl's apps (DESIGN §4.32). Apps receive only decisions and permissions, never the reason. Deleted when the assignment ends, the person leaves the organization, the account or group is deleted, or the organization is deleted |
| Service accounts (name, the service and scopes, hashed secret or public keys, who made it, when last used) | D1 `service_accounts`; their tokens in KV | Organization owners | Let an organization's own servers call a 2earl service. No personal data except who made it. Deleted by an owner or with the organization |
| Which apps an organization uses (app, status, who turned it on, when) | D1 `org_services` | 2earl staff | Let an organization use the apps it has an agreement for (DESIGN §4.35). No personal data except who turned it on. Deleted when turned off, or with the organization |
| Groups an organization makes (name, members, who made it) | D1 `org_groups`, `org_group_members` | Organization owners and admins | Give app roles to several members at once (DESIGN §4.32). A person leaves the group when they leave the organization or delete their account; deleted by an owner or admin or with the organization |
| Access requests (who asked, the role, for how many hours, the reason they typed, who decided and when) | D1 `access_requests` | The member asking; the owner or admin deciding | Let a member ask for a role for a while. Withdrawn when they leave the organization; deleted with their account, and 90 days after the request was decided, withdrawn or lapsed (7 days) |
| Support access (the app, which owner let 2earl staff in, the reason, until when) | D1 `support_access`; each use in `audit_events` | Organization owners | Let 2earl staff look at the organization in one app, read-only, for at most 72 hours. Deleted 90 days after it ended or ran out, or with the organization |
| Access reviews (who started and finished it; for each role given: the account, group or service account ID, the role, keep or remove, who decided and when) | D1 `access_reviews`, `access_review_items` | Organization owners and admins | Check regularly who holds which role. The ID stays in a review after the account is deleted; deleted a year after the review finished, or with the organization |
| Organization invitations (invitee's address, role, who invited, HMAC of the link's token) | D1 `org_invitations` | The inviting member | Invite someone by email; at most 7 days, then deleted; also deleted when accepted, declined or withdrawn |
| Directory records (address, the directory's ID, given, family and display name, active) | D1 `scim_users` | The organization's directory (SCIM), for addresses at its verified domains | Make organization membership follow the company directory. People without a 2earl account yet are known only by these fields; deleted when the directory deletes them or the organization is deleted |
| Single sign-on settings and sign-ins in progress (IdP entity ID, URL and public certificate; the IdP's response for up to 10 minutes) | D1 `org_saml`, `saml_states`, `saml_cache` | Organization owners; the IdP | Sign members in through their organization; a response holds the person's work address and is deleted when used or after 10 minutes |
| Verified domains and directory tokens (domain, challenge value, hashed token) | D1 `org_domains`, `scim_tokens` | Organization owners | Prove control of a domain; authenticate the directory. No personal data |
| Pushed authorization requests (the app's request parameters, which may include an address the app suggests in `login_hint`) | D1 `pushed_requests` | The app | Start a sign-in the app prepared; at most 10 minutes, deleted daily |
| DPoP proofs seen (a hash of the app's key and the proof's ID) | D1 `dpop_proofs` | The app | Refuse a replayed proof; 2 minutes, no personal data |
| Error log (refused and failed requests: route pattern, status, Ray ID, Cloudflare colo and country, network prefix; for exceptions the error with addresses and tokens removed) | Cloudflare Workers Logs, 7 days | Request | Keep the service working; never paths, queries, tokens or form fields (DESIGN §9.4) |

IP addresses are stored only truncated (/24 IPv4, /48 IPv6).

## 3. Legal basis **[verify]**

| Processing | Basis |
|---|---|
| Account, sign-in, sessions, grants, consent | Art. 6(1)(b) GDPR: necessary to provide the service the user signs up for |
| Security logging, rate limiting, audit | Art. 6(1)(f) GDPR: legitimate interest in securing the service. Minimised; short retention |
| Accounts an organization manages (DESIGN §4.18) | The organization is the controller and decides about them (deactivation, deletion, required SSO); 2earl processes them on its behalf under its data processing terms (Art. 28, `https://2earl.com/dpa`), which an owner accepts when turning managing on. The person's own choice to let it manage the account is recorded (`org.account_managed`) |
| Single sign-on with OpenID Connect (DESIGN §4.20) | As for SAML: the organization's provider asserts the address; login keeps the address on the account and not the provider's subject or tokens. The client secret is the organization's credential, stored encrypted |
| The organization's audit log (DESIGN §4.23) | Security events of accounts it manages go to the organization, which is their controller: shown, downloaded, or streamed to its endpoint. Nothing about accounts it doesn't manage |
| An organization's allowed networks (DESIGN §4.19) | The request's address is compared with the ranges the organization set and not stored; the ranges are the organization's settings, not personal data |
| Strictly necessary cookies | § 25(2) No. 2 TDDDG: no consent banner needed for `__Host-session`, `__Host-login_tx` and the consent-remember cookie |

## 4. Retention

| Data | Retention |
|---|---|
| Login transactions | 10 minutes, then deleted |
| Passkey sign-in challenges | 5 minutes, then deleted |
| Device sign-in requests | Until collected, denied or 10 minutes, then deleted |
| Email codes | Usable 10 minutes; the row is deleted 2 days after creation (send limits count it), or with the account |
| Sessions | 12 h idle / 7 days absolute |
| OAuth grants | 7 days idle / 90 days absolute, or until revoked |
| Audit events | 90 days, then deleted (daily cron) |
| Role assignments | Until withdrawn or their end date (swept daily), or with the account, group, membership or organization |
| Account data | Until the user deletes the account or the owner deletes it |
| Organizations and memberships | Until the organization is deleted, or the member leaves or deletes their account |
| Organization invitations | Until accepted, declined, withdrawn or 7 days, then deleted (daily cron) |
| Directory records | Until the directory deletes the user, or the organization is deleted |
| Invitations (allowlist) | Until the invitation is withdrawn or the invited user deletes their account |
| Deletion notices (`deletion_notices`: a deleted account's internal ID, per service) | Until that service confirms it deleted the user's data; then nothing about the account is kept |
| Account events (`account_events`: an event's type and the IDs it names — account, organization, role, service — per subscribed service) | Until the service takes it; given-up events after two weeks stay until staff send them again or the service is removed |
| Mail delivery counts (`mail_stats`: per day, how many emails the provider took and refused, and the last refusal's error code; no addresses or subjects) | 90 days |
| After account deletion | Deleted immediately from D1 and KV. D1 point-in-time recovery may hold copies for up to 30 days **[verify the Time Travel window]**; not restored except for disaster recovery |

## 5. Recipients and processors

| Party | Role | Notes |
|---|---|---|
| Cloudflare, Inc. | Processor (hosting, Workers, D1, KV, network) | Cloudflare's DPA applies through its terms **[verify that the account has accepted it]**. US company: transfers rely on the EU-US Data Privacy Framework and/or SCCs **[verify current status]**. D1 and KV data stay in the EU jurisdiction; request processing at the edge is global |
| Cloudflare Email Service | Processor (part of Cloudflare, above) | Delivers sign-in codes and security notices from `noreply@2earl.com`. Receives the recipient address and the message |
| Cloudflare Web Analytics | Processor (part of Cloudflare, above) | For visitors from outside the EEA, the United Kingdom and Switzerland: page address without its query, referring page, loading times, country, kind of browser, operating system and device. Single measurements 7 days, then a sample; visible to us for 6 months |
| Cloudflare Turnstile | Processor (part of Cloudflare, above) | Only when the owner turns the captcha on: the browser loads Turnstile from challenges.cloudflare.com, and we send Cloudflare the widget's answer and the network address to check it (DESIGN §4.46) |
| Have I Been Pwned (Pwned Passwords) | Not a recipient of personal data | When a password is chosen, the first five characters of its SHA-1 hash are sent; the password, the rest of the hash, the address and the network address are not (k-anonymity) |
| Google | Independent controller for the user's Google account | We receive identity claims when the user chooses "Sign in with Google". Google's privacy terms apply to the user's Google account |
| GitHub, HashiCorp | Not recipients of user data | Hold code, infrastructure state and secrets only. **Terraform state must not contain user data** |
| OAuth clients (MCP apps) | Separate controllers | Receive only what the user approves. In v1 the gateway receives the internal user ID and scopes, not email or name |
| An organization's identity provider (SAML) | The organization's own processor, not ours | Tells us, when someone signs in through it, their work address. We send it only the sign-in request |
| An organization's directory provider (e.g. Okta, Microsoft) | The organization's own processor, not ours | Sends us the records above; we send it only SCIM responses about the records it sent |
| Other members of an organization | Not processors; members of the same team | See each member's name, email address and role. Owners and admins also see the organization's activity: who joined, left, was removed or changed role, and when. An invitee sees the inviter's name and address in the email |
| 2earl staff (admins and support named by the owner) | People acting for the controller, not recipients | See accounts (name, addresses, sign-in methods, last sign-in), organizations (members, invitations, domains, recent activity) and the security log, to run the service and help people. Bound by the owner's instructions; every action is in the security log, and opening an organization is in its activity |
| A person invited to set up an organization | Recipient of one email | Receives a setup link from 2earl at the address an admin entered, and an optional suggested name |
| Sites using "Sign in with 2earl" (OpenID Connect) | Separate controllers | Receive, when the user approves: that site's own ID for the user, how and when they signed in, and the name and address only if the user left those ticked. Their own privacy terms apply to what they do with it |

## 6. Data subject rights — how the system supports them

| Right | Implementation |
|---|---|
| Access (Art. 15) | `/account` shows the data; `/account/export` downloads JSON: account, sign-in methods, sessions (shortened IP, user-agent hash), connected apps, invitation, the user's security log, what each other 2earl service holds (asked of that service, e.g. the MCP gateway's security log), and notes on what is not included (hashes of cookies and tokens) |
| Rectification (Art. 16) | Name: `/account/name`. Email: add the right address as a sign-in method, then remove the old one. A Google method's address follows Google |
| Erasure (Art. 17) | `/account/delete`, confirmed through Google or a code to the account's address: revokes grants, deletes the account, sign-in link, sessions and invitation; the security log is re-keyed to a random ID and expires after 90 days (DESIGN §6.3) |
| Restriction / objection | Owner can suspend an account on request |
| Managed accounts | Access and portability work as above. Erasure goes through the organization, which is the controller; 2earl forwards requests it receives to the organization's owners (data processing terms) |
| Portability (Art. 20) | Same JSON export |
| Withdraw approvals for apps | `/account` → Connected apps → Disconnect |

Requests can also be sent to the contact address on `https://2earl.com/privacy`.

## 7. Security measures (Art. 32)

The measures are in [THREAT_MODEL.md](THREAT_MODEL.md):
- TLS-only, HSTS;
- hashed tokens and sessions, encrypted grant properties;
- least-privilege CI;
- owner-approved production deploys;
- audit logging;
- rate limiting.

**Breach procedure:** [OPERATIONS.md §2](OPERATIONS.md#2-incident-and-breach-procedure): assess
within 24 h, notify the supervisory authority within 72 h where required (Art. 33), people where
the risk is high (Art. 34), and organizations about their managed accounts within 48 h.

## 8. Owner to-dos before opening sign-up

1. Controller identity: done. Name, postal address and contact email are published on
   `https://2earl.com/imprint` and `/privacy` (`2earl/website`). Consider a role address on the
   domain (for example `privacy@2earl.com` via Cloudflare Email Routing) instead of a personal
   mailbox.
2. Confirm the Cloudflare DPA is in place for the account.
3. Have the privacy policy and imprint reviewed **[verify]**.
4. Create a record of processing activities (Art. 30) — this document is a starting point.
5. Google consent screen: privacy and terms links are set to `https://2earl.com/privacy` and
   `https://2earl.com/terms`. Publish the consent screen ("In production") only when sign-up opens;
   until then it stays in Testing with the owner as test user. **Sign-up opens with phase 7
   (2026-11-10): publish it now, or new Google sign-ups fail while email sign-up works.**
6. Roll the credentials shared during setup (THREAT_MODEL R5b) before the phase 7 deploy.
