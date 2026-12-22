# login.2earl.com — Design

Status: **Draft for review** · Owner: @FerhatDundar · Last updated: 2026-11-08

This document describes v1 of the 2earl identity service: an OAuth 2.1 authorization server at
`https://login.2earl.com` whose first protected resource is the 2earl MCP gateway. It is written
to be reviewed before any authentication code exists.

Companion documents: [THREAT_MODEL.md](THREAT_MODEL.md) · [DATA_PROTECTION.md](DATA_PROTECTION.md)

---

## 1. Scope

### In scope for v1

- OAuth 2.1 authorization server for 2earl-owned resources (first: the MCP gateway).
- Sign-in with Google as the only identity source.
- Users, linked identities, consent, grant revocation, account deletion.
- A minimal owner-only admin area.
- Compliance with the MCP authorization specification, revision **2026-07-28**.

### Explicitly out of scope for v1

| Not in v1 | Why | When |
|---|---|---|
| OpenID Connect provider (ID tokens, `userinfo`, JWKS, OIDC discovery) | The library does not provide it; building token signing ourselves adds risk before the core is hardened. "Sign in with 2earl" for third-party apps is not needed by the gateway. | Later phase, separate design |
| JWT access tokens | Opaque tokens validated over a Service Binding allow immediate revocation; there is no external resource server that needs offline validation. | Revisit with OIDC |
| Email/password, email or phone verification, other social logins | Not required now. The data model (§6) supports them without migration. | Later |
| Dynamic Client Registration (RFC 7591) | Deprecated by MCP 2026-07-28 in favour of Client ID Metadata Documents. | Only if a required client lacks CIMD |
| DPoP / sender-constrained tokens | Hardening step, not needed for launch. | Phase 5+ |

---

## 2. Decisions so far

| # | Decision | Source |
|---|---|---|
| D1 | Public repo `2earl/login`, proprietary since 2026-11-14 (AGPL-3.0 before); private when the GitHub plan allows it (OPERATIONS §8) | Owner |
| D2 | Cloudflare Workers + D1 + KV; domain `2earl.com` already on Cloudflare | Owner |
| D3 | Build on `@cloudflare/workers-oauth-provider` **1.2.x** (`OAuthAuthorizationServer` / `OAuthResourceServer`), not a hand-written OAuth implementation | Agreed |
| D4 | Google is the only login method in v1. **Superseded** 2026-11-10: Google or a one-time code by email (§4.9) | Owner |
| D5 | No OIDC in v1; opaque access tokens | Owner, 2026-11-08 |
| D6 | Production only for now; no staging environment | Owner |
| D7 | Terraform state and runs in HCP Terraform, workspace `2earl-login-prod`, VCS-driven, manual apply | Owner |
| D8 | One Cloudflare account API token used by both Terraform (HCP) and deploys (GitHub) | Owner (accepted risk, see THREAT_MODEL R2) |
| D9 | Launch **locked**: only allowlisted Google accounts may sign in until phase 5 is complete. **Opened** 2026-11-10 (§4.9): sign-up is open by default; the owner can close it on `/admin/invitations` without a deploy | Confirmed (PR #1 merged); owner, 2026-11-10 |
| D10 | Second factor in our own service, controlled by a feature flag: optional when off, enforced when on (§4.7) | Owner, 2026-11-08 |
| D11 | `/admin` always requires a second factor, regardless of the flag | Owner, 2026-11-08 |
| D12 | KV namespace in the EU jurisdiction too (supported by the Cloudflare provider, verified in phase 3) | Phase 3 |
| D13 | login is the authorization service for 2earl's apps: permissions per service in code, roles and scoped assignments in D1, decisions read live over a Service Binding; no policy language (§4.32) | Owner, 2026-11-28 |

---

## 3. Architecture

```
                         ┌──────────────────────────── Cloudflare ─────────────────────────────┐
                         │                                                                      │
 Browser / MCP client ──►│  login.2earl.com  ── Worker "login" (this repo)                      │
                         │     OAuthAuthorizationServer  (metadata, /authorize, /oauth/token,   │
                         │                                revocation, CIMD fetch)               │
                         │     App routes (login UI, Google callback, consent, account, admin)  │
                         │        │            │                     ▲                          │
                         │        ▼            ▼                     │ Service Binding (RPC)    │
                         │   D1 "login" (EU)  KV "OAUTH_KV" (EU)     │ validateToken()          │
                         │   users, identities, grants/tokens/       │                          │
                         │   sessions, audit  codes (hashed)         │                          │
                         │                                           │                          │
 MCP client ────────────►│  mcp.2earl.com  ── Worker "gateway" (separate repo, later)          │
                         │     OAuthResourceServer  (RFC 9728 metadata, 401/403 challenges)     │
                         └──────────────────────────────────────────────────────────────────────┘
                                    │ OIDC (we are the client)
                                    ▼
                           accounts.google.com
```

- **One Worker, `login`**, serves `login.2earl.com`. It is the authorization server and hosts the
  human-facing pages.
- **The gateway is a separate Worker** (other session). It validates tokens by calling the
  `login` Worker over a **Service Binding**, never over the public Internet and never by reading
  KV directly.
- **Google** is an upstream OpenID Provider. We are an OIDC *client* of Google; we do not expose
  OIDC ourselves.
- Hostname `mcp.2earl.com` for the gateway is an assumption; the resource registry (§5.3) is the
  single place to change it.

### Technology

- TypeScript (strict), pnpm, Wrangler, `@cloudflare/vitest-pool-workers` for tests on the
  Workers runtime.
- Routing: a small router (Hono) in front of `authorizationServer.fetch()`.
- Google ID-token verification: `jose` (JWKS fetch + `jwtVerify`).
- Server-rendered HTML with no client-side framework; no inline scripts.
- Dependencies kept minimal and pinned via the lockfile.

---

## 4. Flows

### 4.1 OAuth authorization (MCP client → login.2earl.com)

1. Client discovers us via the gateway's protected resource metadata (RFC 9728), then fetches
   `/.well-known/oauth-authorization-server` (RFC 8414).
2. Client identifies itself with a **Client ID Metadata Document** URL as `client_id`
   (or a pre-registered client ID).
3. Client sends `GET /authorize` with `response_type=code`, `code_challenge` (**S256 only**),
   `redirect_uri`, `state`, `scope`, and `resource` (RFC 8707, required).
4. `/authorize` handler:
   1. `parseAuthRequest()`; reject anything but `code_challenge_method=S256`.
   2. Reject a `resource` not in the registry.
   3. No valid session → store the parsed request in a short-lived login transaction and send
      the user through Google sign-in (§4.2), then resume.
   4. Signed in but not allowlisted (while locked) → access-denied page; nothing is sent to the
      client beyond `error=access_denied`.
   5. Consent needed → consent page (§4.3). Consent already remembered for this
      user + client + resource + scopes → skip.
5. `completeAuthorization()` issues the code; the redirect carries `code`, `state` and `iss`
   (RFC 9207, always on in the library).
6. Client exchanges the code at `POST /oauth/token` with the PKCE verifier and `resource`.
   It receives an opaque access token bound to that resource, plus a refresh token if allowed.

### 4.2 Google sign-in (login.2earl.com → Google)

1. Create a login transaction: random `state`, `nonce` and PKCE verifier. Store server-side in
   D1, keyed by a random ID in a `__Host-login_tx` cookie (HttpOnly, Secure, SameSite=Lax,
   10-minute lifetime).
2. Redirect to Google with `scope=openid email profile`, `response_type=code`, `state`, `nonce`,
   `code_challenge` (S256), and `prompt=select_account`.
3. `GET /callback/google`:
   1. Match `state` to the transaction (one-time use); exchange the code with the client secret
      and PKCE verifier.
   2. Verify the ID token with Google's JWKS:
      - `iss` ∈ {`https://accounts.google.com`, `accounts.google.com`}
      - `aud` = our client ID
      - `exp`/`iat` within 60 s skew
      - `nonce` matches
      - `email_verified` = true
4. Find the user **by `(provider='google', subject=sub)`**, never by email. If none exists:
   - Locked mode (`LOGIN_LOCKED`, default `"true"`): allow only if the `sub` or the email is on
     the allowlist, checked **before** any account is created. An email entry is replaced by a
     `google_sub` entry on the first successful sign-in, so a different Google account that later
     gets the same address is not admitted.
   - Open mode: create user + identity.
5. **Rotate the session**: delete any pre-existing session cookie, create a new session, set
   `__Host-session`.
6. Discard Google's access token immediately; we do not call Google APIs in v1. Store no Google
   refresh token.

### 4.3 Consent

- Uses the library's `beginConsent()` / `approveConsent()`. These bind the form handle to this
  browser via a cookie, make it single-use, and set anti-framing headers.
- The page shows:
  - the client's `client_name`;
  - the **host of its `client_id` URL** (for CIMD clients) and the host of the redirect URI;
  - the target resource;
  - each requested scope in plain language.
- CIMD clients are labelled "not verified by 2earl" unless the owner has marked them trusted.
- The user may approve fewer scopes than requested.
- "Remember" stores the approval in the library's signed cookie, scoped to user + client.
- Any new scope re-prompts.

### 4.4 Token validation (gateway → login, via Service Binding)

- The `login` Worker's default export is a `WorkerEntrypoint` (`src/index.ts`) with an RPC
  method `validateToken(resource, token)`. It is reachable only through a Service Binding, never
  over HTTP.
- The gateway binds it and hands it to `OAuthResourceServer`:

  ```jsonc
  // gateway wrangler.jsonc
  { "services": [{ "binding": "AUTH_SERVER", "service": "login" }] }
  ```

  ```ts
  validateToken: (env) => env.AUTH_SERVER.validateToken,
  ```

- It returns `{ props: { uid, authTime }, audience, expiresAt, scope, userId, clientId }` or
  `null`. A resource other than the gateway's own (its row in the catalog, §4.38) is rejected.
- The gateway enforces per-tool scopes and returns `insufficientScope()` for step-up. It never
  forwards the token upstream.
- Revocation takes effect at once where it was made and within about a minute elsewhere: grants
  and tokens live in Workers KV, which is eventually consistent ("up to 60 seconds or more").
  Access tokens expire after 15 minutes regardless.
- A resource login doesn't serve makes `validateToken` throw (the gateway answers `503`), not
  return `null`. The full contract, constraints and open decisions for the gateway:
  [GATEWAY_INTEGRATION.md](GATEWAY_INTEGRATION.md).

### 4.5 Account page

**The signed-in app.** Every page under `/account`, `/orgs` and `/admin` shares one frame
(`src/shell.ts`, `page()` in `src/pages.ts`):
- a top bar with the account menu, a `<details>` holding who is signed in and Sign out;
- navigation on the left: Overview, Sign-in & security, Devices, Connected apps, Organizations,
  Your data, and Admin for the owner. On phones it becomes one menu, named after the current page,
  under the top bar.

Who is signed in reaches `page()` through an `AsyncLocalStorage` set once per request by a
middleware, so page functions don't pass it along. Every page still works without JavaScript and
keeps the strict CSP. The sign-in, consent and second-factor pages stay outside the frame, so the
one thing to do there has all the attention.

| Page | What it holds |
|---|---|
| `/account` | Overview: who you are, and the account at a glance (second factor, sign-in methods, connected apps, organizations), each with where to change it |
| `/account/security` | How you sign in (add or remove methods), passkeys, authenticator app, recovery codes, and recent activity: the account's security events of the last 30 days with the network they came from, so a person can spot what they didn't do |
| `/account/sessions` | Signed-in devices |
| `/account/apps` | Connected apps |
| `/account/orgs` | Organizations; each has the tabs Members, Activity, Domains & SSO and Settings (§4.14) |
| `/account/data` | Download a copy; delete the account |

`/account` used to provide all of these on one page:
- Connected apps: grants listed per client, with revoke.
- Export my data (`/account/export`): a JSON download of the account, sign-in methods, sessions,
  connected apps, invitation and the user's security log. Hashes of cookies and tokens are not
  included.
- Delete account (`/account/delete`): a confirmation page that lists what is deleted and what is
  kept, a required checkbox, then a round trip to Google (`prompt=select_account`, `login_hint`)
  with its own sign-in transaction (`purpose = 'delete_account'`, bound to the user). The callback
  deletes only if the browser still holds that user's session **and** Google returns the subject
  linked to the account; it never creates a session. Then a hard delete (§6.3).
  - **Limit:** Google does not support forced re-authentication ("Google does not support Google
    Account reauth requests"), and `auth_time` is only returned to published, verified apps with
    the security bundle enabled. The round trip therefore proves the browser holds the linked Google
    session, not that the person re-entered a password. It stops a stolen `login.2earl.com` session
    cookie on its own; it does not stop someone at an unlocked computer. Phase 5 adds: if the user
    has a second factor, deletion requires it (THREAT_MODEL R9).

### 4.6 Admin

- `/admin` is available only to 2earl staff (§4.29): the owner, whose Google `sub` equals
  `OWNER_GOOGLE_SUB` (secret), and the admins and support people the owner names. Until phase 11
  it was the owner alone; the rules below hold for every staff member, and §4.29 says which role
  sees and does what.
- It provides:
  - allowlist management;
  - user list, with suspend and delete;
  - pre-registered clients;
  - marking CIMD clients as trusted;
  - audit log view.
- Every admin action is audited.

**Implementation (phase 5b, `src/admin.ts`):**
- Access: signed in as staff (§4.29), a second factor enrolled and the session at `aal2`. Anyone
  else, and staff asking for what their role can't do, gets the ordinary 404 page, so `/admin`
  doesn't reveal that it exists.
- Changes (all POST): same-origin check, the `admin` rate-limit key, and a second-factor proof from
  the last 15 minutes (otherwise `/mfa?step_up=1`).
- Users: suspend (status `suspended`, sessions deleted, grants revoked; sign-in is refused
  while suspended), reactivate, reset second factor (factors, recovery codes and lockout cleared,
  sessions ended), delete (same path as self-deletion, §6.3; needs a confirmation box). The owner's
  own account can't be changed here.
- Invitations: add by email (stored in lower case; matching is case-insensitive), withdraw. The
  owner's own invitation can't be withdrawn.
- Apps: mark a client ID as verified (it must resolve: registered, or a fetchable CIMD document);
  register a public client (PKCE, no secret; redirect URIs https or http on loopback, 1–10);
  delete a registered client.
- Security log: latest 200 events, filtered by a fixed list of event prefixes.

### 4.7 Second factor (MFA), behind a feature flag

Google sign-in proves the Google account. A second factor proves the person at login.2earl.com
too, independent of how the Google account is protected. Google's ID token does not reliably say
whether the user passed 2-step verification, so we cannot rely on Google for this.

- **Factors:**
  - **Passkeys / security keys (WebAuthn)**: primary, phishing-resistant.
  - **TOTP** (authenticator app): fallback.
  - **Recovery codes**: 10 single-use codes, shown once, stored hashed.
- **Feature flag `MFA_REQUIRED`** (Worker variable, default `false`):

  | Flag | User has no factor | User has a factor |
  |---|---|---|
  | `false` | Signs in with Google only; may enrol in `/account/security` | Challenged after Google on every new session |
  | `true` | Must enrol before the session is usable: no consent, no account changes | Challenged after Google on every new session |

  - A user who has enrolled is **always** challenged, whatever the flag. Turning the flag off
    never downgrades an enrolled account.
  - **Admin (D11):** `/admin` always requires a second factor, independent of the flag. The owner
    must enrol before `/admin` opens; an owner session at `aal1` is treated as a normal user
    session. `MFA_REQUIRED` only governs ordinary users.
- **Where the challenge sits:** after the Google callback and before the session is marked
  `aal2`. Consent, account changes and admin actions require `aal2` when MFA applies to that user.
- **Changing factors:** adding or removing a factor requires a fresh second-factor challenge
  (≤ 5 min old). Removing the last factor is refused while the flag is on.
- **Lost factors:** recovery code; otherwise the owner resets MFA for the user from `/admin`,
  audited.
- **Phase:** built in phase 5 (§12). The flag ships `false`.

**Implementation (phase 5a):**
- Passkeys: `@simplewebauthn/server`, RP ID `login.2earl.com`, attestation `none`, user
  verification preferred (a security key without a PIN still counts: it is the *second* factor).
  The browser side is `public/passkey.js`, the only script in the service, loaded only on
  `/account/security` and `/mfa` under `MFA_CSP` (`script-src 'self'; connect-src 'self'`).
- Where a passkey lives (`src/passkey-providers.ts`, migration 0036): a site can't choose where
  the browser saves a passkey (Safari: iCloud Keychain; Chrome: Google Password Manager unless
  iCloud Keychain is picked in its window; tried and confirmed in Chrome on macOS). So
  `/account/security` has one *Add a passkey*, every passkey in `excludeCredentials`, and the
  provider is read from the AAGUID at registration (a zero AAGUID from a platform
  authenticator falls back to the platform the browser names: a label only) and stored with
  it. The list shows it. Passkeys from before 0036 have no provider. Adding needs a
  second-factor proof from the last 5 minutes: without one the request goes to `/mfa` (a
  passkey *sign-in*) and comes back to `/account/security?add=1`, where `passkey.js` carries
  on with the add.
- Challenge: `/mfa` starts the passkey request as it opens (Safari allows one request per page
  without a click), allowing only this device's provider's passkeys (and those without a
  provider) when there are any, so the browser goes straight to Touch ID or its PIN. The app
  code and recovery code stay folded away until that is cancelled or fails; then *Use another
  passkey or a phone* allows every passkey. After a wrong code the page doesn't start it again.
- Authenticator app: RFC 6238 (SHA-1, 6 digits, 30 s, ±1 step), `src/totp.ts`. The secret is
  encrypted with AES-256-GCM under a key derived from `MFA_ENCRYPTION_KEY`, bound to the user ID.
  The last accepted step is stored and the update is conditional, so a code works once even under
  concurrent requests.
- Recovery codes: 10 × 50-bit codes (`xxxxx-xxxxx`, Crockford base32), stored as
  HMAC-SHA-256 under `MFA_ENCRYPTION_KEY`, bound to the user. Shown once: the plaintext lives
  encrypted in `mfa_pending` until the page that shows it is opened.
- Gate: a middleware sends a session that must pass the challenge to `/mfa`, and one that must
  enrol (flag on, no factor) to `/account/security`; other non-GET requests get 403. Export and
  deletion stay reachable without a factor (GDPR).
- Changes: with a factor, adding, removing or regenerating needs `aal2` from the last 5 minutes;
  the first factor needs a Google sign-in from the last 10 minutes (`/login?reauth=1` otherwise),
  so a stolen session cookie can't attach the thief's factor later. Deletion needs a fresh
  second factor too, when the user has one (THREAT_MODEL R9).
- Lockout: 5 wrong answers in a row lock the user's second-factor step for 15 minutes
  (`users.mfa_failed_attempts`, `mfa_locked_until`), on top of the per-network rate limit. This
  caps guessing a 6-digit code at 480 attempts a day (about 1 in 700 per day, with 3 valid codes
  per attempt).

---

### 4.8 Services: per-service permissions and account deletion

Decided by the owner on 2026-11-09:
- each service has its own permission set;
- deleting an account must delete the user's data in every 2earl service.

- **Registry (the service catalog, `registered_services`; §4.38; until phase 16 a list in
  `src/services.ts`):** each service that accepts tokens declares:
  - `id`, which is also its scope prefix;
  - a display name;
  - its canonical resource URL;
  - its scopes with consent wording;
  - the Service Binding that receives deletion notices.

  The authorization server registers every service's resource. `validateToken` accepts only those.
- **Per-service permissions:** `/authorize` resolves the service from `resource` and offers only
  that service's scopes. The consent page carries the offered scopes, HMAC-signed and bound to the
  single-use consent handle. `POST /authorize` grants only scopes that were offered **and** ticked.
  This is needed because the library accepts any supported scope from the form.
- **Deletion notices (`deletion_notices`, migration 0005):** `deleteAccount` writes one row per
  service in the same D1 batch as the deletion (an outbox). `deliverDeletionNotices` calls each
  service's `AccountEvents.deleteUser(userId)` over its binding and deletes the row when the call
  returns. It runs:
  - right after a deletion (`waitUntil`);
  - every 15 minutes (cron).

  Failures are retried, counted and shown in `/admin`. A service without a binding yet keeps its
  notices until it has one. `user.deletion_delivered` is audited, naming the service only.
- **Adding a service:** an entry on `/admin/services` (§4.38), then, if it takes deletions over a
  Service Binding and not at a webhook, its binding in `wrangler.jsonc`
  (docs/GATEWAY_INTEGRATION.md §5).
- **Looking an account up by email (Prompt Share only).** Decided by the owner on 2026-11-09, so
  a prompt can be shared with someone by their address (Prompt Share DESIGN §4.1). The named
  entrypoint `PromptshareDirectory` (`src/directory.ts`) has one method, `uidForEmail(email)`:
  - it returns the user ID of the one **active** account with that **Google-verified** address;
  - it returns nothing for an unknown, unverified, suspended or ambiguous address;
  - it never returns the address itself, a name or anything else.

  Only Prompt Share's `wrangler.jsonc` binds it. Prompt Share limits how often an author may
  try addresses that have no account, because the answer shows whether an address has one.

### 4.8a People lookup for 2earl KYC

Asked for by the owner on 2026-11-28: KYC's console must name people by email address, not by
account ID, and KYC's administrators add staff by searching login's accounts. The named
entrypoint `KycDirectory` (`src/kyc-directory.ts`), bound only by KYC's `wrangler.jsonc`:

- `search(query)`: active accounts whose address or display name contains the query (3 to 254
  characters, wildcards literal), at most 10;
- `findByEmail(email)`: the one active account with that verified address, or nothing (same rule
  as Prompt Share's lookup);
- `profiles(userIds)`: for up to 100 IDs KYC already holds, address, name and whether active.
- `searchOrganizations(query)` (owner, 2026-11-28: typing an `org_…` ID to connect a customer
  was poor UX): active customer organizations (never an app's team) whose name contains the
  query, whose ID is the query, or one of whose owners' addresses contains it (2 to 254
  characters, wildcards literal), at most 10, by name; each with ID, name, creation time, active
  member count and up to three owners' addresses. Name matching is case-blind for ASCII only
  (SQLite `LIKE`).

The people methods return account ID, address (primary, else a verified sign-in address),
display name and active, nothing else. This is wider than Prompt Share's lookup: `search` lets a KYC operator
administrator see the addresses of any 2earl account. KYC limits it to its `platform_admin`
staff, who work for 2earl's operator, and logs each search without the query; KYC customers'
members can't search.

### 4.9 Open sign-up and sign-in with an email code (phase 7)

Decided by the owner on 2026-11-10: sign-up opens, with email verification, now that Cloudflare
Email Service sends from `2earl.com` (Workers Paid).

**Sign-in page (`/login`).** "Continue with Google" (`/login/google`) or an email address. The same
page signs in and signs up. With `reauth=1` a signed-in user confirms it's them with the methods
their account has.

**Email code (`src/email-codes.ts`, `src/email-routes.ts`).**
1. `POST /login/email`: the address is normalised (trimmed, lower case). The answer is the same
   whether or not it has an account: a code is sent either way.
2. A 6-digit code (uniform, rejection sampling) and a 32-byte link token are created. Only HMACs
   are stored (`email_codes`, keyed by the HMAC of the `__Host-email_code` cookie, which binds the
   code to this browser). 10 minutes, 5 wrong tries, single use (`used_at` set in one statement).
3. The email (`src/mail.ts`, from `noreply@2earl.com`, replies to `legal@2earl.com`) has the code
   and a link: a button, with the address under it for clients that block buttons. The
   link opens a page with a button: mail scanners open links, and only the POST signs in. The link
   works only in the browser that asked; elsewhere the page says to type the code instead.
4. On success: the account with this email method, or a new one. A new one needs sign-up to be
   open, or an invitation naming the address (`allowlist` kind `email`). New accounts go to
   `/welcome` (a name; a nudge to add a second factor) before `return_to`.
5. **Send limits** (counted in `email_codes`, kept 2 days): 5 per address per hour and 10 a day, 20
   per network (/24, /48) per hour, 2,000 a day for the service. Plus `AUTH_RATE_LIMITER` and the
   zone rule on the paths.

**One account per address.** Accounts are never joined by address (THREAT_MODEL B3). An email
sign-in with an address that a Google account already uses is refused and pointed to Google; a new
Google sign-in with an address that already signs in by email is refused and pointed to email.
Joining happens only while signed in to both:

**Sign-in methods on `/account`.** "Add Google" (a trip to Google with `login_tx.purpose =
'link_google'`, bound to the session) and "Add an email address" (a code with purpose
`link_email`). Whether another account has the address is told only after the code proves it's
the user's. A method can be removed if another remains; the owner's Google account (`OWNER_GOOGLE_SUB`)
can't be. Adding or removing needs a recent proof, as for second factors (`changeCheck`: a second
factor in the last 5 minutes, or a sign-in in the last 10). Removing the method that carried the
account's address moves it to a remaining one.

**Deletion and re-authentication.** An account that signs in by email confirms deletion with a code
sent to that address (purpose `delete_account`, bound to the session and the account), instead of
Google. Accounts with both choose.

**Profile.** The name is the user's (`/account/name`, `/welcome`); Google's name fills in only a
missing one. The account's address follows Google only when the account has no email method.

**Security notices by email** (`notify`, sent after the response): a sign-in method or second
factor added or removed, new recovery codes, the first approval of an app, and the account's
deletion (to the address it had). Nothing marketing; nothing else.
- **What each says:** what changed, and when, from which device and from which network (`/24`, as
  the audit log keeps it). These are the facts that tell a person whether it was them.
- **The button** leads to the page where it can be undone: Sign-in & security, or Connected apps.
- **An organization's new owner** is told only when it happened, never the previous owner's device
  or network.

**How emails look** (`src/mail.ts`). Each message is written once, as a `Mail`, and rendered
twice:
- **Plain text.** The code is on an indented line of its own, and each link is labelled.
- **HTML that matches the web pages:**
  - the 2earl wordmark, and the mark's four-colour band across the top of a white card;
  - one vermilion button;
  - the code set large;
  - a small table for when, device and network;
  - the web pages' dark colours where the client supports `prefers-color-scheme`;
  - a hidden preview line for inboxes.

  It is built from tables with inline styles, so it works in Gmail and Outlook.
- **Kept out:** no images, no remote fonts or styles, no tracking. Only our own addresses become
  links, and a button never leads anywhere else (tested).
- **Footer.** It says why the email came, and that 2earl never asks for a password or code by
  email or phone. It links Privacy and Imprint, and the account unless the account was deleted.

**Sign-up switch.** `settings.signup` (`open` | `invite`) on `/admin/invitations`, audited as
`admin.signup_changed`. Without a saved setting, `LOGIN_LOCKED` decides (`"false"` = open, the
default from this phase). Closing sign-up stops new accounts only; existing ones keep working.

### 4.10 Sign in with a passkey, and signed-in devices (phase 8a)

**Passkey sign-in.** A passkey added under Security is also a way to sign in on its own:

1. The sign-in page asks `/login/passkey/options` for a challenge.
   - `userVerification: required`.
   - No `allowCredentials`, so the browser offers the passkeys it has for `login.2earl.com`.
   - The challenge is kept 5 minutes, keyed by the HMAC of the `__Host-passkey_tx` cookie, which
     binds it to this browser.
2. The person picks one of two ways:
   - **Autofill:** the email field has `autocomplete="email webauthn"`, so the browser lists
     passkeys among its suggestions (WebAuthn conditional mediation).
   - **Button:** "Sign in with a passkey".
3. `/login/passkey` checks the assertion against the stored public key:
   - origin and RP ID must match;
   - user verification is required;
   - the signature counter is checked;
   - the challenge is used once.

   The account is the one that owns the credential. A credential no account has is refused, with a
   pointer to sign in another way and add it.
4. The session starts at **`aal2`**. A passkey with user verification is phishing-resistant and
   two factors in one gesture (possession, plus biometric or PIN), so no second step follows.
   `method = 'passkey'`.
5. **Confirming it's you** (`/login?reauth=1`) offers the passkey too. The challenge then names the
   signed-in account (`user_id`), and only that account's passkeys are accepted.

There is no new credential type. A passkey is still one `mfa_factors` row, used both for the
second step (§4.7) and for signing in. Passkeys created before this phase used
`residentKey: preferred`; the ones the authenticator stored as discoverable work for sign-in, the
others stay second-factor-only, which the browser handles by not offering them.

**Signed-in devices** (`/account/sessions`):
- Every active session of the account, with:
  - a coarse device name (`src/devices.ts`, e.g. "Safari on iPhone", never the user agent);
  - when it was last active and when and how it signed in.
- Signing out works on one device or on all others; this browser stays signed in. Both actions
  are audited (`session.ended`).
- Sessions are named in the form by an HMAC reference, never by their key.
- Signing a device out doesn't disconnect apps: grants are separate (§4.3), and the page says so.

### 4.11 OpenID Connect provider: "Sign in with 2earl" (phase 8b)

Any site or app can sign people in with their 2earl account, with the standard OpenID Connect
authorization code flow (with PKCE). Discovery is at `/.well-known/openid-configuration`.

**Request.**
- `scope=openid`, optionally `profile` (the name) and `email` (the address, always verified).
- `profile` and `email` can't be combined with a 2earl service's scopes; `openid` alone can
  (§4.57). Without a service, the token is for the account's
  UserInfo endpoint (`${ISSUER}/userinfo`), which is the library's `defaultResource`, so an
  OpenID Connect client may leave out `resource`. Every other request must still name its
  resource (RFC 8707, MCP).
- `nonce` (1–255 characters) is carried through the consent form, bound to the single-use consent
  handle by an HMAC, like the offered scopes.
- `prompt`:
  - `none` answers `login_required`, `consent_required` or `interaction_required` instead of
    showing a page;
  - `login` signs the person in again first;
  - `consent` shows the consent page even when consent is remembered.
- `max_age`: a sign-in older than this is redone. The request then comes back without `login`
  and `max_age`, so it doesn't ask twice.
- `acr_values=urn:2earl:aal2` works as before (§4.7).

**Consent.** `openid` is shown ticked and can't be unticked: signing in is what the app is for.
The name and the address can be refused.

**ID token** (`id_token` beside the access token, from the code exchange and from each refresh):
- ES256, signed with the Worker secret `OIDC_SIGNING_KEY`, a private P-256 JWK made by
  `pnpm oidc:key`.
- `kid` is the key's RFC 7638 thumbprint.
- Lifetime 10 minutes.
- Claims:

| Claim | Value |
|---|---|
| `iss`, `aud`, `azp` | The issuer; the client |
| `sub` | **Pairwise**: a random ID per account and sector, stored in `oidc_subjects`, never derived from a secret, so no key rotation can change it |
| `auth_time` | When the approving session signed in |
| `acr` | `urn:2earl:aal2` if a second factor or passkey was verified, else `urn:2earl:aal1` |
| `amr` (RFC 8176) | `fed` for Google, `otp` for an email code, `pop user` for a passkey, plus `mfa` at aal2 |
| `at_hash` | Of the access token it came with |
| `nonce` | Only in the ID token from the code exchange |
| `name`, `updated_at` | With `profile` |
| `email`, `email_verified` | With `email` |

The sector is the host of the redirect URI. Apps on the person's own device (loopback redirects)
are each their own sector, by client ID.

**UserInfo** (`GET`/`POST /userinfo`):
- Bearer token bound to the UserInfo resource, with `openid`; tokens for any other resource are
  refused.
- Answers `sub` and the claims of the granted scopes, read now (a changed name shows at once).
- CORS for bearer requests, no cookies; limited like the token endpoint.

**Keys** (`/.well-known/jwks.json`): the current public key, plus `OIDC_NEXT_PUBLIC_KEY` when a
rotation is announced. To rotate:
1. Make a new key.
2. Publish its public half as `OIDC_NEXT_PUBLIC_KEY` (`pnpm oidc:key --public < key.json`).
3. Wait at least a day, so relying parties' caches pick it up.
4. Swap `OIDC_SIGNING_KEY` and clear `OIDC_NEXT_PUBLIC_KEY`.

ID tokens signed with the old key expire within 10 minutes.

**RP-Initiated Logout 1.0** (`/oidc/logout`) and **one sign-out screen** (owner, 2026-12-05):
1. The app ends its own session, then sends the browser to `/oidc/logout`, naming itself by
   `client_id` or by an `id_token_hint` signed by us. Expired hints are accepted, as the spec
   allows. Signed out of login already, the browser goes straight back.
2. Signed in, the person sees the sign-out screen (`signOutPage`, `src/logout.ts`), the same one
   login's own "Sign out" opens at `GET /logout`. Without that step, a link on any site could
   sign people out. It offers:

   | Choice | Ends |
   |---|---|
   | Only *App* (only when an app asked) | Nothing in login: the app already ended its session |
   | All 2earl apps in this browser (preselected) | This browser's 2earl session; every app with a session from it hears it (back-channel logout with `sid`, §4.45) |
   | Everywhere | Every 2earl session of the account on every browser and device (the screen counts the others); every app hears it for all its sessions (back-channel logout without `sid`) |

   "Everywhere" ends sessions, not access: apps people connected themselves (assistants, the
   CLI) keep their tokens; the screen says so and points to Connected apps. Each choice is in the
   security log as `logout` with `scope` and the number of sessions ended. The earlier screen's
   `sign_out`/`stay` values still work (`browser`/`app`); a bare `POST /logout` ("Not you? Sign
   out") is `browser`.
3. The browser returns to `post_logout_redirect_uri` with `state`, but only to an address the app
   registered as a redirect URI or another address on the same origin as one (its home page).
   login keeps no separate list of logout addresses, and client metadata documents have no field
   for one. Any other address gets the signed-out page.

**Not included:**
- implicit and hybrid flows (`response_type` other than `code`);
- the `claims` request parameter and request objects;
- front-channel logout (back-channel logout came later, §4.45);
- dynamic registration.

Apps register through a client metadata document or `/admin/apps`.

### 4.12 Token introspection and step-up (phase 8c)

**Introspection** (RFC 7662, `POST /oauth/introspect`) is for a resource server that can't use a
Service Binding: a 2earl service outside Cloudflare, or a partner. The gateway keeps the binding.

**Credentials.**
- The owner creates them in `/admin/apps → Resource servers`: a name, and the one resource
  (from `allResources`) the server may check tokens for.
- The secret is 256 random bits, shown once. Only its SHA-256 is stored (`resource_servers`).
- Revoking deletes the row.

**Request.**
- HTTP Basic (`client_secret_basic`), form parameter `token`.
- Limited per address like the token endpoint.

**Answer** (`Cache-Control: no-store`):
- An access token for the server's own resource:

  | Field | Value |
  |---|---|
  | `active` | `true` |
  | `token_type` | `Bearer` |
  | `scope`, `client_id`, `aud`, `iss`, `exp` | From the grant and token |
  | `sub` | The internal account ID, as the gateway gets it |
  | `auth_time`, `acr`, `amr` | When and how the person signed in (RFC 9470, RFC 8176) |

- Everything else is `{"active": false}`: a token for another resource, a refresh token, a revoked
  or unknown token. A resource server can't learn about tokens that aren't its own, not even
  whether they exist.
- Wrong credentials: `401` with a Basic challenge.

**Step-up** (RFC 9470). Resource servers decide when a token isn't enough, and say so with:

```
WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="…", max_age=N
```

(GATEWAY_INTEGRATION.md has the gateway's version.) login's side:
- `acr_values=urn:2earl:aal2` and `max_age` work for every authorization request, not only
  OpenID Connect: a sign-in older than `max_age` is redone first (§4.11).
- Every grant records `signedInAt` and `method` beside `aal2At`. Introspection and ID tokens turn
  them into `auth_time`, `acr` and `amr`. Grants approved before 8c fall back to the approval
  time.

### 4.13 Device authorization grant (phase 8d)

RFC 8628, for devices without a browser, first the 2earl CLI. The library has no device grant, so
login builds it around the ordinary code flow and never mints tokens itself.

**Which apps.** Only a client that registered `https://login.2earl.com/device/callback` as a
redirect URI may use the device grant. That is its explicit opt-in.

**Steps:**

1. **The device asks.** It calls `POST /oauth/device_authorization` with `client_id`, `scope` and
   `resource` (or `openid` without a resource, as in §4.11). Scopes and resource are checked like
   `/authorize`. login stores the request in `device_codes`:
   - the HMAC of a 256-bit `device_code`, never the code itself;
   - an 8-letter `user_code` (`BCDF-GHJK`: 20 consonants, so it spells no words, about 34.6 bits);
   - a random `state`.

   It answers with both codes, `verification_uri` (`/device`), `verification_uri_complete`,
   `expires_in` 600 and `interval` 5.
2. **The person approves** at `/device`:
   - They sign in, enter the code (any case, with or without the dash) and press Continue. A
     prefilled `?user_code=` only fills the field; a link alone never approves anything.
   - The page warns: only continue if you started this yourself.
   - login then sends the browser through the ordinary `/authorize`: second factor, step-up,
     consent with the app's name and verified badge, everything as in §4.3. The redirect URI is
     `/device/callback`, and the PKCE challenge comes from a verifier derived as
     `HMAC(SESSION_PEPPER, device_code hash)`, never stored.
   - The callback finds the request by `state` and stores the authorization code, or marks the
     request denied.
3. **The device polls** `POST /oauth/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code` and `client_id`:

   | Request state | Answer |
   |---|---|
   | Pending | `authorization_pending`; polling faster than `interval` gets `slow_down` and 5 more seconds |
   | Denied | `access_denied` |
   | Expired | `expired_token` |
   | Approved | login takes the code once (atomic delete) and exchanges it with the library, using the derived verifier; the answer is the library's token response, with an ID token for `openid` (§4.11) |
   | Unknown code, or another client | `invalid_grant` |

**What an attacker gets.** Someone with read access to D1 sees, at most, an authorization code
for up to 10 minutes. Exchanging it also needs the verifier, which needs the device code (not
stored) and `SESSION_PEPPER` (not in D1).

**Limits.**
- `/oauth/device_authorization` and polling use the token endpoint's per-address limit.
- Code entry at `/device` has its own (`device`).
- The zone rate limit covers `/device` and `/oauth/device_authorization`.
- Expired requests are deleted daily.

### 4.14 Organizations and roles (phase 9a)

A team of 2earl accounts. Everyone keeps their own account; the organization records who belongs
to it, with which role, so 2earl services and "Sign in with 2earl" sites can give a team shared
access. login doesn't hold anything *for* an organization beyond its name.

**Roles** (`src/orgs.ts`, `can*` functions; the routes only ask them):

| | Member | Auditor (§4.28) | Admin | Owner |
|---|---|---|---|---|
| See members (name, email, role) | ✓ | ✓ | ✓ | ✓ |
| See and download the activity | | ✓ | ✓ | ✓ |
| Invite, withdraw invitations | | | ✓ (as member, auditor or admin) | ✓ |
| Change roles between member, auditor and admin; remove members, auditors and admins | | | ✓ | ✓ |
| Make or unmake owners; remove owners | | | | ✓, with a recent proof it's them (`changeCheck`) |
| Rename; delete (type the name, recent proof) | | | | ✓ |
| Leave | ✓ | ✓ | ✓ | ✓, unless the last owner |

Nobody changes their own role on the page; to step down, an owner makes someone else owner, then
leaves or is changed by them. **An organization always keeps an owner**: every statement that could
remove the last one checks the owner count in the same SQL statement, so two requests at once
can't both succeed.

**Invitations.** By email address, as member or admin. Owners are made from members once they've
joined, so an emailed link never grants full control.
- The link holds a 256-bit token; D1 holds only `HMAC(SESSION_PEPPER, token)`. It works 7 days.
- Accepting needs the signed-in account to sign in with the invited address (a verified address
  of one of its methods). A forwarded link is useless to anyone else, who can't decline it
  either. Someone without an account signs up first, under the sign-up switch (§4.9): an
  organization invitation never opens sign-up.
- The email names the inviter (name and address), the organization and the role, and its only
  link is ours. Organization names are plain words: 1–60 characters, no control or bidi
  characters, no `://`, `www.` or domain-like endings, so a name can't carry a link
  (THREAT_MODEL O2).
- Limits: 50 invitation emails per account per day (counted from the audit log), 100 open
  invitations and 1,000 members plus invitations per organization, 50 organizations per account.

**Deleting.** An owner deletes the organization after typing its name. Members and invitations
go with it (`ON DELETE CASCADE`). Services with `organizationEvents: true` in `src/services.ts`
get a notice in `org_deletion_notices`, delivered to `AccountEvents.deleteOrganization(orgId)`
with the account-deletion notices (§4.8). None opts in yet.

**When an owner deletes their account** (§6.3): where they are the only owner, the
longest-standing admin becomes owner, else the longest-standing member, and that person gets an
email. An organization with nobody else is deleted. The deletion page lists both beforehand.

**Activity** (`/orgs/:id/activity`, owners and admins): the organization's events from the audit
log, newest first:
- who joined, left or was removed;
- role changes and invitations;
- domain, directory sync and single sign-on changes;
- what the directory did.

Each entry names the people by their names in 2earl. It shows no addresses of invitees, and no IP
addresses. Events are kept 90 days, like the rest of the audit log. An index on the `org` that
the events carry keeps the page fast (`0016`).

**Suspension** (`/admin/orgs`): the 2earl owner can suspend, reactivate or delete an
organization. A suspended one can't be changed and services don't see it; members can still
leave.

**For services.** A named entrypoint, `OrganizationDirectory`, for Service Bindings only:
- `membershipsOf(userId)`;
- `roleOf(orgId, userId)`;
- `members(orgId)`, which returns account IDs and roles, nothing else.

It reads live on every call, so a removed member loses access at once. It leaves out suspended
organizations and suspended accounts. Access tokens don't carry memberships, because they would go
stale for 15 minutes.

**For "Sign in with 2earl" sites** (§4.11): the `organizations` scope releases an `orgs` claim in
the ID token and at `/userinfo`:
- the shape is `[{ id, name, role }]`;
- only active organizations are included;
- it is read when the token is issued.

Organization IDs are the same for every site: two sites can learn that their users share an
organization. That is the point of the scope, and the consent page names it.

**Routes:**
- `/orgs/new` and `POST /orgs`;
- `/orgs/:id`, plus `POST` to `/name`, `/invitations`, `/invitations/revoke`, `/members/role`,
  `/members/remove`, `/leave` and `/delete`;
- `/invite/:token`.

Every change is same-origin and rate-limited (`orgs`). To anyone who isn't a member, an
organization is a 404.

### 4.15 DPoP and pushed authorization requests (phase 9d)

**DPoP (RFC 9449).** A client that sends a `DPoP` proof to the token endpoint gets tokens bound to
its key: a stolen token is useless without the private key. The library has no DPoP, so login
checks the proof itself (`src/dpop.ts`) and binds through the library's `tokenExchangeCallback`
(`src/oauth.ts`). The token endpoint passes the proof's key to the callback in a per-request `env`.

- **The proof** is a JWT. login checks:
  - `typ: dpop+jwt`, with an asymmetric `alg` (`ES256`, `EdDSA`, `RS256` or `PS256`) and a public
    `jwk` in its header;
  - `htm` and `htu` match the request; the query and fragment are ignored;
  - `iat` is no more than 60 seconds old and no more than 10 seconds ahead;
  - `jti` is new: proofs are remembered for 2 minutes in `dpop_proofs`, by a hash of the key's
    thumbprint and the `jti`, so each proof works once;
  - at a resource, `ath` matches the access token.

  A bad proof gets `invalid_dpop_proof`.
- **The grant** (its refresh tokens) is bound to the key of the first proof (`props.dpopJkt`). Any
  later refresh needs a proof from that key. A refresh without one is treated as a stolen token:
  the callback refuses it, and the library then ends the grant (tested). This protects public
  clients, for which RFC 9449 §5 requires bound refresh tokens.
- **The access token** carries `cnf.jkt` only for a resource that checks proofs (`dpop: true` in
  `src/services.ts`), and the response then says `token_type: DPoP`. For any other resource the
  client gets a bearer token (`token_type: bearer`, which RFC 9449 §5 allows), so a DPoP-capable
  client keeps working with a resource that doesn't check proofs yet. Today only UserInfo checks
  them. The MCP gateway can opt in once it uses `validateRequest`.
- **Resources** (`src/token-check.ts`): a bound token is accepted only with the `DPoP` scheme and a
  valid proof; an unbound token only with `Bearer`.
  - `/userinfo` does this, and answers with `WWW-Authenticate` challenges for both schemes.
  - Introspection reports `token_type: DPoP` and `cnf.jkt`.
  - The Worker's RPC `validateRequest(resource, { authorization, dpop, method, url })` does the
    whole check for a Service Binding caller and returns the `WWW-Authenticate` value to send.
    `validateToken` stays for bearer tokens and refuses bound ones.
- **Not implemented:** server-provided nonces (RFC 9449 §8), and binding the authorization code
  with `dpop_jkt`. PKCE already binds the code to the client that started the request.

**Pushed authorization requests (RFC 9126, `src/par.ts`).**
- **Pushing.** A client posts the authorization request to `POST /oauth/par`. login checks what
  the authorization endpoint's first step checks:
  - a known public client;
  - a registered redirect URI;
  - PKCE with S256;
  - no `request` object (`request_not_supported`).

  It stores the parameters in `pushed_requests` under an HMAC of a 256-bit random value, and
  answers `201` with `request_uri: urn:ietf:params:oauth:request_uri:<random>` and `expires_in`
  600.
- **Using it.** The browser then goes to `/authorize?client_id=…&request_uri=…`. login takes every
  parameter from what was pushed; anything else in the URL is ignored. An unknown or expired
  reference, or another client's, shows an error page; nothing is sent to an unchecked redirect
  URI.
- **Reuse.** A reference works until it expires, so a sign-in on the way comes back to the same
  short URL. The code it leads to still needs the PKCE verifier. When `prompt=login` or `max_age`
  sends the person to sign in again, the request comes back as a plain URL, because its prompt has
  to change.
- **Not required.** Clients may still send requests the plain way
  (`require_pushed_authorization_requests: false`).

Both are announced in the server metadata: `dpop_signing_alg_values_supported`,
`pushed_authorization_request_endpoint`. `/oauth/par` uses the token endpoint's per-address limit.
Expired pushed requests and proofs seen are deleted daily.

### 4.16 Verified domains and SCIM provisioning (phase 9b)

An organization's own directory (Okta, Microsoft Entra ID, Google Workspace via a connector, any
SCIM 2.0 client) adds and removes its members. login is the SCIM service provider for Users.

**Verified domains** (`src/org-domains.ts`).
- An owner adds a domain on `/orgs/:id/directory`. login gives a TXT record to publish at
  `_2earl-challenge.<domain>`, with the value `2earl-verification=<random>`.
- "Check DNS" looks the record up over DNS over HTTPS (`cloudflare-dns.com`, through
  `deps.fetch`). If it's there, the domain is verified.
- A domain is verified by one organization at a time: a unique index on verified rows. An
  organization can have up to 10 domains.
- Host names are normalised to lower-case ASCII (punycode). IP addresses and single labels are
  refused.

**Credentials.**
- A directory authenticates with a bearer token (`scim_…`, 256 bits), stored as SHA-256 and shown
  once.
- Only an owner can create one, after a recent proof it's them, and only once a domain is
  verified.
- An organization can hold two tokens, so it can rotate them. Revoking a token is immediate.
- A suspended organization's tokens stop working.

**What provisioning does** (`src/scim.ts`):
- **Addresses.** A SCIM User is an address (`userName`, normalised like an email) at one of the
  organization's verified domains. Anything else is refused (`invalidValue`), so an organization
  can't touch anyone it has no authority over.
- **No new accounts.** Provisioning **never creates a 2earl account**. The account that signs in
  with the address (one active account with it as a verified address) is linked. With none yet,
  the record waits, and the person is linked at their first sign-in with that address
  (`claimProvisioned` in `openSession`). The sign-up switch still applies (§4.9).
- **Active means member.** While a record is active, its account is a member (role `member`,
  within the 50-organization cap). Deactivating it (`active: false`, or `"False"` as Entra sends
  it) or deleting it removes the membership.
- **The last owner stays.** That change is refused with `409 mutability`; an owner hands over
  first.
- **Roles.** They stay in 2earl: SCIM adds members, and an owner promotes them.
- **Changing `userName`** moves the membership to the account with the new address.

**API** (`src/scim-routes.ts`, RFC 7644):
- `GET /scim/v2/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`.
- `GET|POST /scim/v2/Users`; `GET|PUT|PATCH|DELETE /scim/v2/Users/:id`.
- Filters: `userName eq` and `externalId eq` (what directories use). Paging with `startIndex` and
  `count` (at most 100).
- PATCH: `add`, `replace` and `remove`, with or without a path. Attributes login doesn't keep are
  accepted and ignored.
- Bulk, sort and ETags are not supported (`501`). Groups: §4.21.
- Bodies are limited to 64 KB. Limit: 1,000 requests a minute per address (the token
  endpoint's).
- The zone firewall allows PUT, PATCH and DELETE on `/scim/v2/` only (`infra/firewall.tf`).

**Data.** Kept per provisioned user: the address, the directory's `externalId`, given, family and
display name, active, and the linked account. It is deleted when the directory deletes the user or
the organization is deleted. When the account is deleted, the link is cleared. The person's export
lists every record linked to them (`directoryRecords`).

### 4.17 Single sign-on with SAML 2.0 (phase 9c)

An organization's members sign in through its own identity provider (Okta, Microsoft Entra ID,
Google Workspace, ADFS…). login is the SAML **service provider**.

**Setup** (an owner, on `/orgs/:id/directory`, after a recent proof it's them and once a domain
is verified):
- **Owner enters:** the IdP's entity ID, its sign-in URL (https, HTTP-Redirect binding) and its
  signing certificate, as PEM or bare base64.
- **login gives:** its entity ID `https://login.2earl.com/saml/<org>`, the ACS URL `…/acs`
  (HTTP-POST), and metadata at `…/metadata`.
- **Name ID:** the work email address.

**Sign-in, started by login only.** IdP-initiated responses are refused: without login's own
request there is nothing to check them against.
1. The person chooses "Sign in with your organization (SSO)" on `/login` and enters their work
   address. login finds the active organization that verified that domain (§4.16) and has single
   sign-on on.
2. login stores a state, keyed by an HMAC of a 256-bit RelayState, bound to the browser by
   `__Host-saml_tx` (HMAC stored). It then redirects to the IdP with a deflated AuthnRequest.
3. **The IdP's cross-site POST** to the ACS carries no SameSite=Lax cookie. The response is parked
   in that state, and the browser is sent `303` to `GET …/acs?rs=<RelayState>`. That same-site
   GET carries the cookie; only the browser that started can finish.
4. **Checking the response.** node-saml with xml-crypto does it; login has no XML-signature code
   of its own. It requires:
   - a **signed assertion** (RSA-SHA256), not just a signed envelope;
   - the configured IdP issuer;
   - the audience equal to login's entity ID for this organization;
   - the recipient equal to the ACS URL;
   - `InResponseTo` naming the request of **this** sign-in. The cache is scoped to the state,
     and every ID is used once (`consumeAsync`);
   - assertion IDs never seen before (`rejectReplayedAssertions`);
   - validity times within 60 seconds of clock skew, and the assertion at most 10 minutes old.
5. **The address.** It comes from an email attribute or an email-format NameID, and must be at one
   of the organization's verified domains. Anything else is refused.
6. **The account.** The account that signs in with that address is signed in (`method: saml`,
   `amr: fed`). With none, an account is created like an email sign-up: provider `email`, under
   the sign-up switch (§4.9).
   - **Why the address alone is enough here.** An organization that proved control of a domain
     controls its mailboxes, so it could already sign in with an email code. SAML gives it no
     power it didn't have; it gives its members their company's sign-in.
   - **Second factor.** One set up on 2earl is still asked for.

**Runtime.** node-saml needs the Workers `nodejs_compat` flag (`wrangler.jsonc`), for `crypto` and
`zlib`. The bundle is about 510 KB gzipped.

**Not implemented:**
- IdP-initiated sign-in. A dashboard tile works through login's own start link instead (§4.25);
- single logout;
- encrypted assertions (TLS already protects the POST);
- signed AuthnRequests;
- "require SSO" for personal accounts: other ways to sign in keep working for them. For accounts
  the organization manages, it can require SSO (§4.18).

### 4.18 Accounts an organization manages (phase 10a)

A company expects to own its employees' accounts at its domains: to create them, decide how they
sign in, and close them when someone leaves. Until phase 10a every 2earl account was its person's
own, and an organization could only add or remove members. Now an owner can **manage the accounts
at a verified domain** (§4.16).

**Why this is fair.** An organization that verified a domain controls its mailboxes, so it could
already sign in to any account at that domain with an email code. Managing makes that authority
explicit, puts it in the person's view, and lets them keep an account personal by taking the
address off it.

**Turning it on** (`/orgs/:id/directory`, an owner, after a recent proof it's them): per verified
domain, "Manage accounts at example.com". Turning it off releases the accounts it managed
(below). Removing or losing the domain does the same.

**Which accounts are managed** (`users.managed_by`, `src/managed.ts`):
- **New accounts at a managed domain** are managed from the start, however they are made: by the
  organization's directory (SCIM `POST` or `PUT` of an active user with no account yet: provisioning
  now creates the account), at the first single sign-on, or by signing up with an email code or a
  Google account at that domain. The organization vouches for its own addresses, so SCIM and SSO
  don't depend on the sign-up switch (§4.9); signing up yourself still does.
- **Existing accounts** with a verified address at the domain are not taken over. Their owners get
  an email, and at their next request after signing in they must choose
  (`/account/managed`):
  - **Make it a managed account.** The account joins the organization (as a member, if it wasn't
    one) and is managed from then on.
  - **Keep it personal.** The sign-in methods with addresses at the organization's managed domains
    are removed. That needs another way in first (another address, or a Google account elsewhere);
    the page says so and links to it.
  Until they choose, the session can only reach that page, sign-in methods, the second factor,
  export, deletion and sign-out, and no app can be authorized.
- An account can be managed by one organization. With addresses at domains of two organizations,
  the second one can only be taken off.

**What the organization can do** (owners and admins; admins not on owners, as in §4.14):
- **See** which members are managed.
- **Deactivate** an account: it can't sign in, its sessions end and every app's access is revoked
  at once; the account and its data stay. **Reactivate** it.
- **Delete** it (owners only, recent proof): the account and its data in every 2earl service, as
  if the person had deleted it (§4.8). The person gets the deletion email.
- **Require single sign-on** (owners, recent proof, with SSO on): managed accounts sign in only
  through the organization's IdP. Sessions they started another way end at their next request.
  **Owners are exempt**, so a broken IdP can't lock the organization out; the owner turning it on
  must have a second factor. The rule applies only while SSO is on.
- **The directory** does the same: `active: false` deactivates, `active: true` reactivates, and
  `DELETE` deactivates at once and deletes the account **30 days later** unless the directory or an
  owner reactivates it first (a stolen SCIM token can't destroy data at once; Entra ID deletes the
  same way). For accounts that aren't managed, SCIM keeps its §4.16 behaviour.

**What the person can't do with a managed account:** take an address at the organization's
managed domains off it, leave the organization, or delete the account (they ask the
organization). They can still export their data, change their name, and add passkeys and a
second factor. Being removed from the organization is replaced by deactivation.

**Deactivation and 2earl's own suspension** both set `users.status = 'suspended'`;
`users.deactivated_at` marks the organization's. Reactivating by the organization lifts only its own
deactivation; the 2earl owner's reactivation (`/admin`) lifts either.

**Releasing.** When an organization stops managing a domain (or deletes itself), the accounts it
managed through that domain become their people's own again: no longer managed, still members,
deactivated ones still deactivated (the 2earl owner can reactivate them on request), pending
deletions cancelled.

**Privacy.** For managed accounts the organization decides what happens to them, so it is the
controller and 2earl processes the account for it; the privacy policy says so, and organizations
accept 2earl's data processing terms when they turn managing on. Until someone chooses, the
organization learns nothing about accounts at its domain: no names, no count.

### 4.19 Security rules for managed accounts (phase 10b)

An organization sets rules for the accounts it manages (§4.18) on Domains & SSO
(`/orgs/:id/directory`; owners, with a recent proof). `org_policies`, `src/org-policy.ts`.

| Rule | Effect | Owners |
|---|---|---|
| **Require a second factor** | An account without one adds one before going on (the `enrol` gate, as with `MFA_REQUIRED`) | Apply |
| **Require a passkey** | An account without a passkey passes the challenge with what it has, then adds a passkey. Once it has one, authenticator-app codes are refused; recovery codes still work. The last passkey can't be removed | Apply |
| **Session length** (1, 8, 12, 24 or 72 hours) | Sessions end that long after sign-in. The 12-hour idle limit and the 7-day maximum stay | Apply |
| **Ways to sign in** (Google, email code, passkey) | Sign-in another way is refused with the organization's name; sessions started another way end. SSO is always allowed while it's on; at least one way, or SSO, must stay | Exempt |
| **Allowed networks** (up to 50 IPv4 or IPv6 ranges, nothing wider than /8 or /16) | Sign-in from elsewhere is refused; a session used from elsewhere ends. The address is compared and not stored | Exempt |

**Owners are exempt from the ways in and the networks** for the same reason as from required SSO
(§4.18): a broken identity provider, a removed sign-in method or a new office network must not
lock the organization out. The factor rules and the session length make an owner's own access
stronger, so they apply to owners too.

**Where they're checked.** At every sign-in (`signInRefusal`), and on every request: the session
lookup reads the rules with the session, ends sessions that are too old or started a way no longer
allowed, and the session middleware ends sessions used from another network. Rules apply from each
person's next request; nothing is sent.

**Not covered.** Access tokens that apps already hold are used from wherever those apps run, so
networks don't apply to them; their lifetimes (§4.4) and deactivation (§4.18) do. Accounts the
organization doesn't manage never get its rules.

### 4.20 Single sign-on with OpenID Connect (phase 10c)

Many companies prefer OpenID Connect to SAML: Microsoft Entra ID, Google Workspace and Okta all
offer it. An organization's owner connects its provider on Domains & SSO, next to SAML (§4.17);
**one way of single sign-on is on at a time**, and turning one on turns the other off.
`org_oidc`, `src/sso-oidc.ts`.

**Setup** (an owner, recent proof, a verified domain): the issuer URL, a client ID and a client
secret. login reads the provider's discovery document before saving: it must name exactly that
issuer, over https, with authorization, token and key endpoints; otherwise saving is refused.
Microsoft's multi-tenant issuers (`common`, `organizations`, `consumers`) are refused: only the
organization's own tenant will do. The secret is encrypted with `MFA_ENCRYPTION_KEY`, bound to
the organization, and never shown again; a blank field keeps it.

**Signing in.** `/login/sso` finds the organization by the address's verified domain, as for
SAML, and sends the person to the provider with the authorization code flow: `state`, a `nonce`,
PKCE (S256), `login_hint`, scopes `openid email profile`. The way back
(`GET /sso/:org/oidc`) must carry the state, from the same browser (a `__Host-` cookie, Lax, ten
minutes), once. login exchanges the code with the client secret (HTTP Basic) and the PKCE
verifier, and verifies the ID token with the provider's published keys: signature (RS/PS/ES
algorithms only), issuer, audience, the nonce, issued in the last ten minutes. The asserted
address is `email` (refused if `email_verified` is false), or Entra ID's `preferred_username`
when there's no `email` claim; for Google, the hosted domain `hd` must be the address's domain, so
personal Google accounts made with a work address don't count. From there it is the same as SAML:
the address must be at one of the organization's verified domains (THREAT_MODEL L1), then the
account that signs in with it, or a new one (managed if the domain is, §4.18), the organization's
rules (§4.19) and the second factor. Sessions record `oidc`; required SSO counts both ways.

**Not done:** several connections per organization, provider-initiated sign-in, back-channel or
front-channel logout, client authentication with a private key. Revisit when an organization
needs one.

### 4.21 Groups from the directory, and roles (phase 10d)

The organization's directory sends groups as well as users (SCIM 2.0 `/Groups`, RFC 7643 §4.2):
create, list, filter (`displayName eq`, `externalId eq`), read (with
`excludedAttributes=members`), replace, patch and delete. Patches cover what Microsoft Entra ID
and Okta send: members added, removed by path filter (`members[value eq "…"]`) or by value, all
removed, replaced; `displayName` and `externalId` replaced, with or without a path; operation
names in any case. Members are users this organization's directory provisioned; others are
skipped. At most 500 groups per organization and 5,000 members per group; names are unique per
organization, ignoring case. `scim_groups`, `scim_group_members`, `src/scim-groups.ts`.

**Roles.** An owner marks a group "admin" on Domains & SSO (recent proof). From then on **the
directory decides admin or member** for every account it provisioned: admin while the person is
active and in a group marked admin, member otherwise. Roles follow every change: a user saved or
deleted, a group changed, a mark set or removed. In 2earl, those people's roles can't be changed
by hand any more, except to make one an owner. The directory never makes owners and never
changes owners, so a directory can't take an organization over or lock its owners out. Removing
the last mark leaves roles as they are. Accounts the directory didn't provision keep the roles
set in 2earl.

App access by group: §4.22.

### 4.22 Which apps managed accounts may use (phase 10e)

By default the accounts an organization manages may connect any app, as everyone can. An owner
can turn on **"Only allow the apps below"** (Domains & SSO → Apps, recent proof): from then on
they may use only the apps it allows, **for everyone it manages or for the members of a directory
group** (§4.21). It applies to owners' managed accounts too: login's own pages aren't an app, so
nobody is locked out of changing it. `org_app_access`, `organizations.restrict_apps`,
`src/app-access.ts`.

- **Allowing an app:** from "In use by your people" (apps managed accounts connected in the last 90
  days, from the security log), or by client ID or client metadata URL. Only apps registered with
  login can be allowed, so a typo can't look like it worked. Up to 200 entries.
- **Checked twice:** when an app is authorized (a page names the organization; `prompt=none` gets
  `access_denied`), and at **every code exchange and refresh** (`tokenExchangeCallback`), which
  also covers the device flow and pushed requests. A refused grant is revoked. An app that's no
  longer allowed, or a person who left the group, loses access when its access token expires:
  within 15 minutes.
- Accounts the organization doesn't manage are never restricted by it.

### 4.23 The organization's audit log (phase 10f)

**What's in it** (`src/org-audit.ts`): every event that names the organization (members,
invitations, roles, domains, SSO, directory, rules, apps, managed accounts), and **everything the
accounts it manages did**: sign-ins and refusals, second factors, sign-in methods, apps connected,
refused or disconnected, data downloads. For managed accounts the organization is the controller
(§4.18), so their security events are its to see; accounts it doesn't manage aren't in it. People
are named by ID, and by address when they're members. The security log keeps 90 days (§4.6), and
so does this view of it.

**Activity page** (owners and admins): the latest 200, newest first, in words.

**Download** (owners and admins): the last 7, 30 or 90 days as CSV or JSON, every event, up to
20,000. CSV cells that start with `=`, `+`, `-` or `@` get an apostrophe, so a spreadsheet
doesn't run them. Each download is itself an event.

**Streaming** (owners, recent proof): an https endpoint of the organization's. New events go out
within a minute (the minute cron) as JSON batches of up to 500, in time order, each with
`X-2earl-Signature: t=<unix time>,v1=<hex HMAC-SHA256 of "t.body">` and `X-2earl-Delivery`. The
secret (`whsec_…`) is shown once, kept encrypted (`MFA_ENCRYPTION_KEY`, bound to the
organization), and can be replaced. A batch that isn't accepted with a 2xx is retried with backoff
(1 minute doubling to 6 hours); the cursor only moves on acceptance, so nothing is skipped while
the event is still in the log. Redirects aren't followed; the Worker reaches public addresses
only. A test event can be sent from the page. A new stream starts from its creation.

**Not done:** an API to read the log (with the admin API, next), custom headers for collectors that
want their own token, retention longer than 90 days.

### 4.24 The organization API (phase 10g)

Organizations' own scripts (HR syncs, offboarding tools, log collectors) use **API keys** an
owner creates on Settings (recent proof): `2earl_…`, shown once, kept as SHA-256, up to 5,
**read** or **read and write**, revocable at once. `org_api_keys`, `src/org-api.ts`, reference in
[API.md](API.md).

- **Read:** members (role, managed, deactivated, role from the directory), domains, and the audit
  log (§4.23) oldest first with `since` or a cursor, 100 per page.
- **Write:** a member's role (admin or member, not where the directory decides it), deactivate and
  reactivate managed accounts, remove members the organization doesn't manage. Writes are `POST`,
  so the zone's method rule needs no change.
- **Never owners:** the API reads them but doesn't act on them, so a leaked key can't take over the
  organization or lock its owners out.
- Every write is in the organization's activity with `via: api` and the key's ID; requests are
  rate-limited per address. **Pushing changes** is the audit stream's job (§4.23); there are no
  separate webhooks.

API keys rather than OAuth client credentials: one organization's scripts, not third-party apps;
keys are what directory and HR tools expect, and SCIM (§4.16) already uses bearer tokens.

### 4.25 Single sign-on that keeps working (phase 10h)

Most single sign-on failures at companies aren't attacks. The provider changes its signing
certificate, a client secret expires, people start from the company's app dashboard and land on a
page that doesn't know them, or someone types their work address into the email form and waits
for a code that won't let them in. `src/sso-upkeep.ts`.

**Signing in from the provider's app dashboard.** `GET /sso/:org/start` starts the organization's
single sign-on, whichever protocol is on. Owners give it to their provider as Entra ID's "Sign on
URL" or Okta's "Initiate login URI" (or a bookmark app), so the 2earl tile in My Apps or the Okta
dashboard works. It is OpenID Connect's third-party initiated login (OpenID Connect Core §4):
- `iss`, if present, must be the organization's OpenID Connect issuer; otherwise refused.
- `login_hint` is passed on to the provider (OpenID Connect only).
- `target_link_uri` (or `return_to`) is where to go afterwards, only if it is a page of login.
login always sends its own request, so this is not IdP-initiated sign-in: SAML responses still
must answer a request of this browser's sign-in (§4.17, THREAT_MODEL L3). A third party linking to
it only makes a browser start a sign-in at the company's provider, as the person.

**The next SAML certificate.** Domains & SSO takes a second signing certificate. Both are
accepted, so when the provider switches to the new one, sign-in keeps working; the owner moves it
to the first field later. Expiry dates are read from the certificates (not from bare public keys)
when they're saved and shown next to them. login doesn't refuse an expired certificate (the
signature is what counts); the date is when providers change certificates.

**Expiry warnings.** Owners can enter when the OpenID Connect client secret expires (Entra ID's
do, at most two years). The daily cron emails every owner 30, 7 and 1 days before the SAML
certificates (the later of the two) or the secret expire, and once after; each threshold once,
recorded before sending, started over when the settings are saved. Each warning is in the
organization's activity.

**SSO first.** When someone types an address into the email form at a domain the organization
manages and requires single sign-on for (§4.18), no code is sent: the page offers "Continue with
single sign-on". The answer is the same for every address at that domain, account or not, so it
reveals nothing about who has one. Owners, exempt from required SSO, can still ask for a code from
the same page; anyone else who does is refused at sign-in, as before.

**Sign out everywhere.** Owners and admins (admins not on owners, §4.14), and the API with a read
and write key (never owners), can sign a managed account out: every session ends and every app's
access is revoked, but the account stays active, for a lost laptop or a shared device. The person
gets an email; the activity names who did it.

**Not done:** single logout, warnings by anything but email. Reading the provider's metadata is
§4.26.

### 4.26 SAML from the provider's metadata (phase 10i)

Entra ID and Okta publish their SAML settings as metadata at a URL. On Domains & SSO an owner can
give that URL instead of the entity ID, sign-in URL and certificate; `src/saml-metadata.ts`.

- **On save** login reads it (https, no credentials, 8 s, 512 KB, redirects not followed) and
  takes, from the one `EntityDescriptor` with an `IDPSSODescriptor`: its `entityID`, the
  HTTP-Redirect `SingleSignOnService`, and the `KeyDescriptor`s for signing (or without `use`):
  at most two certificates, the two that last longest. A document with a DTD is refused, so no
  entity is expanded. Anything it can't use is said in words and nothing is saved.
- **Daily** (with the cron of §4.25, before the expiry warnings) it reads every stored URL again.
  New certificates and a moved sign-in URL at the same host are taken, the expiry warnings start
  over, and the activity says so. A different entity ID, or a sign-in URL at another host, is
  not taken: that is another provider or someone else's document, and the owner must save it
  again on purpose. Why a read failed or wasn't applied is shown next to the URL.
- Settings entered by hand are never touched. Saving by hand clears the URL.

Whoever controls the metadata URL controls who can sign in at the organization, exactly like
whoever pastes the certificate; owners choose it, with a recent proof, as for every SSO setting.

### 4.27 Security alerts for owners (phase 10j)

An organization's owners are emailed at once when someone changes what decides who can get in,
or what would hide it; `src/org-alerts.ts`. Every owner, the one who made the change too: if
that account is the one being misused, its real owner learns of it. The email says who (a
person's name and address, "The API key “…”", or "2earl"), what, when, and from which device and
network, and links to the activity.

| Change | Alerted when |
|---|---|
| SAML or OpenID Connect settings saved | always (turned off, or changed) |
| New SAML certificates from the metadata URL | always (from "2earl") |
| Require single sign-on | turned off |
| A member's role | made owner or admin, or an owner or admin changed to less |
| A directory group's role | made admin |
| API key, directory token | created |
| Managed domain | no longer managed, or removed |
| Security rules, activity log stream | changed or removed |

Everyday changes (invitations, renaming, members joining, apps allowed) are only in the activity.
There is no setting to turn the alerts off: they are what notices an owner account taken over.

### 4.28 The auditor role (phase 10k)

For security and compliance teams: auditors see the members, the activity and the settings
pages, and download the activity, but change nothing (the table in §4.14). Owners and admins
give the role, by invitation or on the members page; the API takes `"auditor"`; a directory
group can be marked auditors (§4.21), and admin wins when someone is in both kinds of group.
Making someone an auditor is alerted to the owners (§4.27): the activity holds members'
addresses and networks. Migration 0026 widens the role checks by rebuilding `org_members`,
`org_invitations`, `scim_groups` and `scim_group_members` (the last copied first, since
dropping `scim_groups` would cascade into it).

### 4.29 2earl staff: owner, admins, support (phase 11)

2earl is run by more than one person. The owner names **staff** from existing accounts; each
staff member has one role, and `staffCan` (`src/staff.ts`) is the only place that says what a
role may do: the routes and pages only ask it. 2earl's other back offices (Emanet Merkez) ask the
`StaffDirectory` entrypoint for a person's role, live (GATEWAY_INTEGRATION §5.1a).

| | Support | Admin | Owner |
|---|---|---|---|
| Open `/admin`: users (with search), organizations, an organization's detail page, the security log | ✓ | ✓ | ✓ |
| Sign a person out everywhere (sessions ended, app grants revoked; they're emailed) | ✓ | ✓ | ✓ |
| Send a waiting organization setup invitation again (§4.30) | ✓ | ✓ | ✓ |
| Suspend, reactivate, reset a second factor, delete users | | ✓ | ✓ |
| The sign-up switch and sign-up invitations (§4.9) | | ✓ | ✓ |
| Create organizations, invite someone to set one up, withdraw such invitations | | ✓ | ✓ |
| Suspend, reactivate, delete organizations | | ✓ | ✓ |
| Apps: verified clients, registered clients, resource servers | | ✓ | ✓ |
| Give, change and take staff roles (`/admin/team`) | | | ✓ |
| Act on another staff member's account | | | ✓ (never on the owner) |

- **The owner** is not a row: it is the account whose Google identity is `OWNER_GOOGLE_SUB`, so
  the owner can't be demoted from the admin pages or by the database alone.
- **Admin** is an admin but not an owner: it runs 2earl and can't give or take roles, or act on
  other staff (a compromised admin can't lock the owner out or promote an accomplice).
- **Support** helps people and organizations, and changes almost nothing: what it can do ends a
  session or resends an email, nothing that loses data.
- Roles go to accounts that exist, are active and are **not managed by an organization**
  (§4.18): a staff account's sign-in must be 2earl's to decide, not a customer's identity
  provider's. Given by address on `/admin/team` (the account must sign in with it), or changed
  in place. The person is emailed when a role is given, changed or taken (`staff_role` notice).
- Staff need a second factor and `aal2` like the owner, and every change a second factor from
  the last 15 minutes (§4.6). The app shell shows the Admin link to staff only.
- **Organizations see staff only as "2earl".** Opening an organization's detail page is recorded
  as `admin.org_viewed` (at most once an hour per staff member and organization) and shows in its
  activity as "2earl staff opened the organization to help"; suspending and reactivating show
  too. The organization's activity, download and stream never carry the staff member's ID,
  address or network for `admin.*` events (`orgAuditEvents`).
- Audit events: `admin.staff_granted`, `admin.staff_revoked`, `admin.user_signed_out`,
  `admin.org_viewed`, `admin.org_setup_invited`, `admin.org_setup_resent`,
  `admin.org_setup_withdrawn`.
- Table `staff` (migration 0027): `user_id` PK, `role` (`admin` | `support`), `granted_by`,
  `granted_at`. Deleting the account deletes the row.

**App roles for staff** (phase 13b, `/admin/team` → Roles in 2earl's apps): each staff role
gives each app's default staff role (`staffDefaults`, §4.32). The owner gives more, one app's
platform role at a time, to the owner or staff, for good or for 1–365 days, with a reason
(`admin.platform_role_given`, `admin.platform_role_taken`). Roles that would make staff are never
given this way. Removing someone from staff ends their app roles in the same statement (a
trigger).

### 4.30 Organizations are set up by invitation (phase 11)

Only the owner and admins create organizations. Everyone else gets one because 2earl invited
them: the person who will run it, usually at a customer.

1. An admin enters an address and, optionally, a suggested name on `/admin/orgs`. login emails
   the address a link to `/orgs/setup/<id>` ("Set up … on 2earl"; the staff member isn't
   named). The address also goes on the sign-up invitations (`added_by = 'org_setup'`), so it
   can create an account while sign-up is invite-only.
2. The person signs in, or creates an account, **with that address**: the page works only for an
   account that signs in with it (`accountHasAddress`). Anyone else sees which address it is for
   and how to sign in with it; the link alone gives nothing, so it carries no secret.
3. They name the organization and become its **owner**: its top admin, who adds the admins that
   help run it (and auditors and members, §4.14, §4.28), verifies domains, connects SSO and the
   directory. The audit event is `org.created` with `via: 'invitation'`.

- One waiting invitation per address; at most 200 waiting in all. An invitation works for 14
  days, once: the claim and the creation are one step, so two tabs can't make two
  organizations; if creation fails (the account is already in 50 organizations) the claim is
  undone.
- Support can send a waiting invitation again (at most every 10 minutes; it works 14 days from
  then); admins can withdraw it, which also removes the sign-up invitation it added.
- `/account/orgs` shows the account's waiting invitations ("Waiting for you"), and the Create
  button only to staff who may create. `/orgs/new` and `POST /orgs` answer 403 to everyone else,
  with a page that explains how organizations come to be.
- `/admin/orgs` lists the invitations: waiting, set up (linking the organization) or expired.
- Table `org_setup_invitations` (migration 0027): `id` (`osi_…`), `email`, `org_name`,
  `invited_by`, `created_at`, `sent_at`, `expires_at`, `used_at`, `org_id`.

**From another 2earl service's invitation.** Emanet invites companies itself (its own email,
its own onboarding steps), so login offers the same setup to it over a Service Binding: the
`OrganizationProvisioning` entrypoint (`src/org-provisioning.ts`), bound only by Emanet Kurumsal.
`create` makes the organization with the signed-in account as owner, under the same checks as a
setup invitation: the account is active, it signs in with the invited address, and the
invitation came from a member of staff. `org.created` records the service and the inviter.

**Self-service sign-up on a service (KYC).** 2earl KYC lets a company register by itself and pick
a plan (owner, 2026-11-28). KYC calls `OrganizationProvisioning.createSelfService({ ownerId,
name, service })`: allowed only for the services in `SELF_SERVICE` (today `kyc`), for an active
account, at most three such organizations a day per account; the account becomes the owner.
`org.created` records `via: 'kyc:self_service'`. login's own `/orgs/new` stays closed. The new
organization is enrolled in that service at once (§4.35, `admin.org_app_enrolled`, `via:
'self_service'`): before this its owner held nothing in the app they had just signed up for.

`enrolSelfService({ userId, orgId, service })` turns a `SELF_SERVICE` app on for an organization
the account already has, so a company does not sign up a second time; an owner or admin of a
customer organization only. An existing enrolment keeps its state: a 2earl suspension is never
lifted here. KYC also calls it to repair organizations that signed up before enrolment.

### 4.31 Languages (phase 12)

login speaks English and Turkish; adding a language is one catalog file.

- **Which language:** `?lang=` (any page; remembered in the `__Host-lang` cookie for a year),
  then OpenID Connect's `ui_locales` (on `/authorize`, or inside `/login`'s `return_to` to
  `/authorize`), then that same `ui_locales` kept for the rest of the sign-in (`__Host-flow-lang`,
  30 minutes, cleared by a `?lang=` pick), then the account's saved language, then the cookie,
  then the browser's `Accept-Language`, then English (`pickLocale`, `src/i18n.ts`). A client's
  `ui_locales` never changes the remembered language (2026-12-08). Every page's
  footer links to the same page in each language, each named in its own language.
- **One language for every app** (owner, 2026-12-05): the account's language (`users.locale`)
  is shared by login and every 2earl app. Choosing a language while signed in, here or in any
  app, saves it on the account, and every app shows its next page in it:
  - apps read it at sign-in as the OpenID Connect `locale` claim (`profile` scope; also in
    UserInfo), and on each page of a signed-in person through the `AUTH_SERVER.accountLocale
    (userId)` RPC (src/index.ts, `src/preferences.ts`), before their own cookie;
  - an app saves a choice with `AUTH_SERVER.setAccountLocale(userId, locale)` (also bumps
    `updated_at`); login's own `?lang=` saves it the same way;
  - signed in, the account comes before login's cookie, and the cookie is rewritten to the
    account's language, so the browser keeps it after signing out.
  `userId` is the account ID `validateToken` answers. Only services bound to login can call
  these; an unknown language or account answers `false`/`null`.
- **How:** pages and emails are written in English. For another language the middleware
  translates the finished HTML, sentence by sentence, from `src/locales/<code>.ts`: a run of text
  and inline elements is one sentence, with the elements as numbered markers (`<0>…</0>`, so a
  translation can move a link), `{0}` placeholders for names, numbers and dates (a captured part
  is translated too when the catalog has it), month names by rule, and `placeholder`,
  `aria-label`, `title` and `alt`. Code, `svg` and anything marked `translate="no"` (people's
  names, the language switcher) are kept. Links to 2earl.com go to the same page in the language.
  A sentence the catalog lacks stays English: a page never breaks for a missing translation.
  JSON `message`s for our own pages (passkeys) are translated the same way; `passkey.js`
  translates the browser's own errors.
- **Emails** go in the recipient's language: notices in the account's saved language
  (`users.locale`, saved when the person chooses one, or the first time a signed-in request
  shows one), codes and invitations in the language of the request that sends them.
- **Search engines:** login is not for them: `X-Robots-Tag: noindex, nofollow` on every answer.
  `/robots.txt` allows crawling on purpose: a crawler blocked by robots.txt never sees the
  `noindex`, and a blocked address that 2earl.com links to can still be indexed without content.
  2earl.com is the only indexed site (website repo).
- **Coverage:** `test/i18n.test.ts` fails when a sentence of the pages people use most has no
  Turkish. Running the suite with Turkish forced lists every missing sentence.

Adding a language: its code in `LOCALES` and `LOCALE_NAMES`, `src/locales/<code>.ts` (from
`tr.ts`), registered in `CATALOGS`, and `months`. No migration: `users.locale` has no CHECK.

### 4.32 Permissions, roles and assignments (phase 13)

Decided by the owner on 2026-11-28: login becomes the authorization service for every 2earl
app, not only the place people sign in. Until phase 13 each app invented its own roles (Emanet
Kurumsal and Merkez a `can` map each, KYC its own staff and tenant tables); from phase 13 they ask
login. The model is role-based access with scoped assignments (D13), not a policy language.

**Vocabulary.**

| Term | Meaning |
|---|---|
| Principal | Who acts: an account (`uid`), a service account (`sa_…`, §4.33), or a group as an assignee |
| Permission | One thing that can be done in one service: `<service>:<object>.<action>`, e.g. `emanet:cases.write`, `login:members.invite` |
| Role | A named set of permissions of **one** service. *System* roles are in code; *custom* roles are made by an organization |
| Scope of an assignment | `platform` (2earl staff), one organization, or one resource inside an organization (`<type>:<id>`) |
| Assignment | principal × role × scope, with an optional expiry |
| OAuth scope | What a person let an **app** do. A ceiling, never a permission: effective access is the token's scopes ∩ the principal's permissions |

**Where things live.**
- Permissions and system roles: in code, in each service's `authz` manifest (`src/services.ts`;
  login's own in `src/authz/login-manifest.ts`). A permission is meaningless without the code
  that enforces it, so both ship in the same PR. No sync job, nothing to drift.
- Custom roles and every assignment: D1 (`authz_roles`, `authz_role_permissions`,
  `authz_assignments`, migration 0029).
- **Base roles stay.** `org_members.role` (owner, admin, auditor, member, §4.14) and the staff
  role (§4.29) are each principal's base role. A manifest says which of its system roles each
  base role implies (`orgDefaults`, `staffDefaults`). With no assignments at all, every app
  behaves exactly as before phase 13.

**How a decision is made** (`src/authz/engine.ts`): the permissions of a principal in one service
and organization are
1. the system role its base role implies there;
2. plus every unexpired assignment to it, or to a directory group it is an active member of, in
   that organization or at platform scope, of a role of that service;
3. nothing at all if the account or the organization isn't active, or an org-scoped assignment's
   holder is no longer a member.

A permission the manifest doesn't declare throws: a misconfigured app fails loudly, as
`validateToken` does with an unknown resource. Assignments with a condition are skipped until
conditions exist (phase 13e): a condition that can't be evaluated never grants.

**Conditions** (phase 13e, `src/authz/conditions.ts`): an assignment can count only when all its
parts hold: a second factor in the last N seconds (`aal2Within`, from the `aal2At` the app passes),
managed accounts only, from given networks (the `ip` the app passes), on given weekdays and hours
in a time zone. A part that needs something the app didn't pass doesn't hold: an app that passes
nothing gets only unconditioned roles. `subjectsWith` lists only unconditioned holders.

**Who may grant** (phase 13b, in one function, `mayGrant`): the actor holds `login:access.assign`
and every permission in the role; roles marked `privileged` need an owner; nobody assigns to
themselves; owners are made only as today (§4.14), never through an assignment. The last-owner
rule stays in SQL.

**In the organization** (`/orgs/:id/access`, "Roles in apps"; phase 13b): owners, admins and
auditors see each app's built-in roles, the organization's own roles, what each base role gives
by default, and who holds which. Owners and admins give and take roles (to members, directory
groups and service accounts, for good or for 1–365 days, with an optional reason); owners create
and delete the organization's own roles. Every change needs a recent proof, is same-origin, and
is in the activity (`authz.assigned`, `authz.unassigned`, `authz.role_created`,
`authz.role_deleted`). login's own roles are never given here: owners, admins, auditors and
members stay as §4.14 says.

**Groups the organization makes** (phase 13b, migration 0031, `src/authz/groups.ts`): on the
same page owners and admins make groups of members (up to 100, 1,000 members each, names unique
with the directory's groups too) and give them roles like directory groups. They only give roles
in apps: organization roles and app access still follow the directory alone. Leaving the
organization takes a person out of its groups; deleting a group takes its roles back (triggers).

**Emanet Merkez's staff permissions** (owner, 2026-11-28). `emanet:control.change` covered
everything staff can change. It is split by area: `emanet:control.partners`, `.agents` (including
an agent's bank account for payouts), `.deliveries`, `.money`, `.settings` and `.privacy`. The
role `emanet:staff_finance` (privileged) holds review, money and deliveries, and not agents' bank
accounts, so whoever sends payouts can't redirect them. `emanet:staff_admin` holds all of them, and
the 2earl owner and admins keep it by default (`staffDefaults`). Merkez checks the six since emanet-merkez #31; `emanet:control.change` is gone.

**KYC on login's roles** (owner, 2026-11-28). KYC's customers (tenants) become login
organizations, and KYC's roles move here from its own `tenant_members` and `staff_members`.
Organization roles: `kyc:owner` and `kyc:admin` (sessions, reviews, workflows, usage, deletion),
`kyc:developer`, `kyc:reviewer`, `kyc:auditor`, and `kyc:integration` for service accounts (the
API: starting verifications, identities and photos). Base roles give owner, admin and auditor;
a member gets nothing until given a role, as in KYC. Platform roles mirror KYC ADMIN §4
(`kyc:platform_admin`, `finance`, `compliance`, `backoffice_reviewer`, `sensitive_reviewer`,
`backoffice_lead`, `support`); the 2earl owner holds `kyc:operator`, all of them together, as the
only operator today. KYC's rule that `platform_admin` can't also hold finance or reviewer roles
once there are two staff is not expressible here and stays out (owner, 2026-11-28). Until KYC asks
login (2earl/kyc), these roles change nothing in KYC.

**Asking for a role, and help from 2earl** (phase 13e, migration 0032, `src/authz/requests.ts`).
Every member sees "Roles in apps": members only what they may do, and a form to ask for an app
role (not privileged, not login's) for 1–720 hours with a reason; up to 5 waiting, lapsing after
7 days, withdrawn when they leave. Owners and admins who could give the role themselves
(`mayGrant`) approve, which gives it until the hours run out, or deny. **Support access:** an
owner lets 2earl staff into one app for 1–72 hours with a reason, and ends it at any time; while
it's open, staff (and nobody else) hold the app's `supportRole` there (`emanet:viewer`: read, no
change). Each look is `admin.support_access_used` in the organization's activity as "2earl
staff", at most hourly per person and app. The daily clean-up deletes requests 90 days after
they were decided, withdrawn or lapsed, and support grants 90 days after they ended or ran out,
like the activity they appear in.

**Access reviews and "why"** (phase 13e, migration 0033, `src/authz/reviews.ts`,
`/orgs/:id/access/review`). An owner (`login:access.review`) starts a review: every role given in
the organization at that moment, one open at a time. Owners and admins mark each keep or remove;
finishing takes back what was marked remove and leaves the rest (unanswered are kept, and shown
as such in the CSV download). "Why can they?" shows, for one member and one app, each source of
their permissions: their base role's default, roles given to them, roles through a group, with
conditions and end dates. Owners, admins and auditors see both. A review (with its copy of who
held what, by ID) is deleted a year after it finished, or after it was started if left open, so
the last one is there for the next.

**An organization on a person's token** (`organization=org_…` on `/authorize`, also through
PAR): an app asks to act for one of the person's organizations. Only an active member of an active
organization gets past `/authorize` (`access_denied` otherwise); the consent page says "On behalf
of …"; the organization travels through the form bound to the handle, like the nonce; the grant
carries it as `props.org` (`validateToken`, introspection `organization`). Every exchange and
refresh checks the person is still a member, else `grant.refused` (`not_a_member`). Without the
parameter nothing changes.

**Limits:** 50 custom roles per organization, 200 permissions per role, 5,000 assignments per
organization.

**Deletion:** an account's, an organization's or a group's assignments go in the same D1 batch as
the deletion; organizations' custom roles cascade. A daily sweep removes expired assignments.

**login's own checks.** `canInvite`, `canSetRole`, `canRemove`, `canSeeActivity`,
`canManageOrganization` and `staffCan` keep their names and signatures and read login's manifest.
Their inputs are a closed set of roles, so an exhaustive test proves the manifest gives the same
answers as the code it replaces (`test/authz-parity.test.ts`); no runtime shadow mode is needed.

**First-party scopes** (phase 13c, `firstPartyClients` in `src/services.ts`,
`src/authz/client-policy.ts`). An app's own sign-in scope belongs to that app: `emanet:partner`,
`emanet:field` and `emanet:control` to the three Emanet apps' metadata documents,
`promptshare:account` to Prompt Share's website. Before this, any client could ask for them and
only the person's consent stood in the way. Checked at `/authorize` and at every code exchange
and refresh (which covers the device flow and pushed requests). The owner turns it on in two
steps on `/admin/apps`, without a deploy: **reporting** (the default) refuses nothing and lists
each app that would have been refused (`authz.scope_policy_would_refuse`); **enforced** refuses
at `/authorize` (`invalid_scope`) and revokes such grants at their next exchange
(`grant.refused`, `scope_not_for_client`). Enforce once the list shows only strangers.

### 4.33 Service accounts (phase 13c)

Machine identities for organizations' backends: a bank's server calling KYC's API. They act for
the organization, never for a person. `service_accounts` (migration 0030), `src/service-accounts.ts`.

- **Made by owners** on the organization's Settings page, with a recent proof: a name, one
  service, and the scopes it may use, ticked from that service's own (never login's `openid`,
  `email` and the like, never an app's first-party sign-in scope). Up to 20 per organization.
- **Authentication:** a secret (`2earl_sa_…`, shown once, kept as SHA-256), sent as HTTP Basic or
  as `client_id` and `client_secret` in the form; or, if the owner pasted a public JWK set (1–5
  ES256, EdDSA or RS256 keys, no private parts), a JWT signed with the account's own key
  (RFC 7523 `private_key_jwt`): `iss` and `sub` the account's ID, `aud` the issuer or its token
  endpoint, lifetime at most 5 minutes, `jti` used once (`client_assertion_jti`).
- **The grant:** `POST /oauth/token` with `grant_type=client_credentials`, optionally `scope`
  (a subset) and `resource` (the account's). The library has no such grant, so login builds it on
  the code flow, as for the device grant, and never mints tokens itself: each account has its own
  public client in the library with redirect URI `${ISSUER}/service-accounts/callback` (no page;
  `/authorize` refuses that redirect URI); login completes an authorization for the account and
  exchanges the code at once. The answer is `access_token`, `token_type`, `expires_in`, `scope`:
  15 minutes, **no refresh token** (`refreshTokenTTL: 0`), no ID token. DPoP proofs bind the token
  like anyone's.
- **What resources see:** `validateToken` and introspection as for any token; `userId` is the
  account (`sa_…`), `props.kind` is `service_account` and `props.org` its organization
  (introspection: `sub_type`, `organization`). In the authorization API an account holds only
  roles given to it in its organization: no base role, nothing across 2earl.
- **Checked at every exchange** (`tokenExchangeCallback`): the account exists, is active, uses its
  own client, and its organization is active. A suspended organization's accounts get no new
  tokens; existing ones end within 15 minutes.
- **Deleting** an account (or its organization) removes the row; a trigger queues
  `service_account_cleanup`, which revokes every token and deletes the library client right away
  and, until done, every 15 minutes. Expired grants of an account are revoked as new tokens are
  issued, so they don't pile up.
- Audit: `org.service_account_created`, `org.service_account_deleted`, `service_account.used`
  (at most hourly per account).

Not yet: 2earl's own platform-wide service accounts, `jwks_uri` (keys fetched from a URL),
rotating a secret in place (create a second account, switch, delete the first).


**Phase 14: machine identity (2026-11-28).** Owner: "think big": login as the 2earl platform's
security token service for machines.

- **Credentials, many per account** (`service_account_credentials`, migration 0037, which also
  rebuilds `service_accounts` without its one-credential columns and moves existing secrets and
  keys over). Kinds: `secret` (SHA-256 and last four characters kept, at most two at once),
  `public_key` (PEM `PUBLIC KEY`, a certificate, a JWK or each key of a JWK set; RFC 7638
  thumbprint; a key without `kid` gets its thumbprint as `kid`), `jwks_uri` (the customer's
  https JWK set, read when a JWT arrives, cached five minutes, no redirects, 100 kB), and
  `federated` (below). Each has a label, an optional expiry (at most two years) and its own last
  use. Any active one gets a token; adding the new one before removing the old one rotates without
  a new client ID. The last credential can't be removed (disable or delete the account instead).
  `src/machine-credentials.ts`.
- **Workload identity federation** (RFC 8693 token exchange): `grant_type=urn:ietf:params:oauth:
  grant-type:token-exchange`, `subject_token_type` `…:token-type:jwt` (or `id_token`),
  `subject_token` a JWT the workload got from its platform, `client_id` the account. Accepted
  when a `federated` credential names the token's issuer, its `sub` exactly (no wildcards) and an
  `aud` it carries (default: login's issuer). The issuer's keys come from its OIDC discovery
  document, which must name the same issuer; tokens claiming to live more than a day are refused;
  `actor_token` isn't supported. Presets: GitHub Actions, GitLab CI/CD, Google Cloud, Kubernetes.
  The answer adds `issued_token_type: …:token-type:access_token`. No secret exists anywhere.
- **Networks:** an account may be limited to up to 20 CIDR ranges; a token request from elsewhere
  is `400 unauthorized_client` after authentication.
- **Changes:** name, scopes and networks change in place; fewer scopes or disabling end its
  tokens at once. Audit: `org.service_account_credential_added|removed`, `…_updated`.
- **Pages:** Settings lists accounts with their kinds of credential; each has a page
  (`/orgs/:org/service-accounts/:id`, owners) for credentials, permissions, networks, disabling,
  and the commands that get a token with its client ID filled in.
- **Apps manage their customers' accounts** through the `ServiceAccounts` entrypoint, bound with
  `props: { service }`: `list`, `create`, `addCredential`, `removeCredential`, `update`, `remove`,
  only for the app's own resource. Each names the person acting (`{ userId, aal2At }`): an active
  owner or admin of the organization, and for a change a second factor within 15 minutes, checked
  live. Recorded in the organization's activity with `via: <app>`. KYC's developer area uses it.
- **Emanet's creditor API** (2026-11-29): `emanet:cases.read`, `emanet:cases.write`,
  `emanet:events.read`, `emanet:invoices.read` on Kurumsal's resource, for service accounts only
  (Kurumsal refuses a person's token at `/api/v1`). They replace Kurumsal's own `emk_` keys;
  Kurumsal's API keys page uses the entrypoint with `props: { service: 'emanet' }`.

### 4.34 The authorization API (phase 13a)

A named entrypoint, `Authorization`, for Service Bindings only, shaped like the OpenID AuthZEN
Authorization API 1.0 (subject, action, resource, context → decision), so the same questions can
later be asked over HTTP (phase 13e) without a 2earl SDK:
- `check({ subject, action, resource?, context? })` → `{ decision }`;
- `checkMany({ subject, evaluations, context? })`, at most 50;
- `permissionsOf({ subject, service, orgId?, context? })` → permissions, roles, base role: what a
  page needs to decide what to draw;
- `subjectsWith({ action, orgId })` → who holds a permission.

Answers are read live from D1 on every call, like memberships (§4.14): tokens never carry roles
or permissions, which would be stale for 15 minutes. When `context.scopes` is passed (the token's
scopes), the answer is already intersected with what those scopes allow (`scopeGrants`). A
service may only ask about its own permissions. The integration guide is
[AUTHORIZATION.md](AUTHORIZATION.md).

**Over HTTP** (phase 13e, `src/authz/authzen.ts`): the same questions as OpenID AuthZEN
Authorization API 1.0, for apps without a Service Binding: `POST /access/v1/evaluation`,
`/access/v1/evaluations` (defaults, `evaluations_semantic`), `/access/v1/search/subject`, and
`/.well-known/authzen-configuration`. Authenticated with a resource server's credentials (HTTP
Basic, as for introspection); a resource server asks only about its own service. `action.name` is
a permission; the organization is a `resource` of type `organization`, or
`resource.properties.organization` for one of its objects; `{ "type": "platform" }` asks about
staff. Off until the owner turns it on (`/admin/apps`); rate-limited per address.

### 4.35 Customers and app teams (phase 14)

Decided by the owner on 2026-11-28: every company or institution that uses a 2earl app is one
login organization, and the people the app's customer adds are that organization's members. Each
app may also have a team of its own. Individuals (an Emanet field agent, a person verifying their
identity in KYC) stay accounts without an organization.

**Customers.** An app whose manifest says `customers: true` (Emanet, KYC) treats organizations as
customers: an organization holds the app's permissions only while 2earl has enrolled it there
(`org_services`, migration 0034) and the enrolment is active. 2earl staff with
`login:orgs.manage` turn an app on, suspend it, resume it or turn it off on `/admin/orgs/:id`
(turning off asks twice); each change is in the organization's activity (`admin.org_app_*`).
Turning off keeps the organization's roles, which count again if the app is turned on again; the
app keeps or deletes its own data by its own rules. The organization's "Roles in apps" page shows
only the apps it uses. Apps ask `Authorization.customer({ orgId })` and `customers()` (§4.34);
an organization 2earl suspended reads as suspended. Every organization that existed before
migration 0034 was enrolled in Emanet, which it could use until then.

**App teams.** An internal organization (`organizations.kind = 'internal'`, `internal_service`)
is one app's team: its members are that app's staff without being 2earl staff. Their permissions
across 2earl (`permissionsOf` without `orgId`) add up what their staff role gives (if any), the
role their base role in the team implies (`teamDefaults`), and the app's platform roles given to
them, their groups or the team's service accounts inside the team. Only the app's platform roles
are given in a team, by its owners and admins under the same rules as anywhere (`mayGrant`:
only what they hold, privileged ones by owners). A team defines no custom roles, is never a
customer (a trigger refuses it), has no support access, and gives nothing at organization scope.
Only the 2earl owner makes a team (`/admin/orgs`, one per app); they become its first owner.
`/admin/team`'s platform roles for staff stay, for 2earl's own staff.

- **Created by the app.** An organization made through `OrganizationProvisioning` is the app's
  customer when the app says so: always for self-service sign-up (`createSelfService`, KYC), and
  for its staff's invitation (`create`) when the manifest sets `enrolOnInvite` (KYC). Emanet's
  waits for the agreement: Merkez's approval enrols it. Migration 0035 enrols the organizations
  KYC created before this.
- **From the app's back office.** `Authorization.enrol({ orgId, by })` turns the app on when the
  app's own staff approve a customer, so nobody has to repeat it on /admin. `by` must hold the
  manifest's `enrolPermission` across 2earl (read live); an existing enrolment, suspended or not,
  is left as it is.

### 4.36 Sign-in methods and routing by email domain (phase 15)

- **Switches.** `/admin/sign-in` (staff who manage sign-up) turns each way of signing in on or off
  for everyone: Google, a code by email, passkeys. Stored as `settings` rows `method.<id>`; a method
  is on unless turned off. Off: its button leaves the sign-in page and its start is refused
  (`/login/google`, `/login/email`, `/login/passkey/options`, and linking it under Sign-in &
  security). Sessions already open stay open.
- **Never locked out.** The last method that is on can't be turned off, nor one that would leave
  the 2earl owner without a way in (their identities and passkeys). The page shows how many accounts
  sign in only that way before turning it off.
- **Credentials stay Worker settings.** A provider's client ID is a var, its secret a Worker secret.
  The page shows whether they are there and the redirect URI to register; it never stores or
  displays a secret. Microsoft and Apple are listed as coming, with what each will need.
- **Company sign-in is per organization.** Okta, Entra ID and other enterprise providers stay each
  organization's own single sign-on (§4.17, §4.20). Not a global button.
- **Routing by email domain.** An address typed on the sign-in page at a verified domain of an active
  organization with single sign-on on goes straight to its provider (the form is re-posted to
  `/login/sso` with 307). Required or not. Every other address gets a code as before. The single
  sign-on page offers "Send me a code by email instead" (`code=1`): the organization's rules
  (§4.25) still decide whether that code lets the person in. This replaces the earlier
  "single sign-on first" page that only required domains had.

### 4.37 The guide (phase 15)

`/account/guide` for everyone and `/admin/guide` for staff: per page, what it is for, what can be
done there and what to know first, then the words used and what to do when something happens. The
top bar's Guide link opens the section of the page someone is on (`guideHref`). Content lives in
`src/guide.ts`, in English with Turkish in the catalog like every page.

### 4.38 The service catalog, and services per organization (phase 16)

Decided by the owner on 2026-12-03: login defines services as data, and a service is used by an
organization only once an admin turned it on for that organization. Until then five services
(mcp, promptshare, emanet, kyc, hr) were written in `src/services.ts`, later ones were rows of
`registered_services` (migration 0041), and an organization was offered every service that had
no customers of its own (its service-account page listed the MCP gateway and Prompt Share's
endpoint whether it used them or not).

**The catalog.** Every service is a row of `registered_services`: ID, name, resource, endpoints,
scopes with consent wording, first-party clients, DPoP, organization events, where deletion
notices go (a Service Binding name or a webhook), and its permissions and roles (the manifest of
§4.32, with `customers`, `enrolPermission`, `enrolOnInvite`, `selfService`, `teamDefaults`).
Migration 0042 writes the five services as the code defined them, with production's resource
URLs; the `*_RESOURCE` variables are gone from `wrangler.jsonc`. Only login itself (`IDENTITY`)
is defined in code. Staff who may manage staff register, change, disable and delete services on
`/admin/services`; each change is audited (`admin.service_registered`, `_updated`, `_deleted`).

- A change needs no deploy. Each isolate keeps the catalog it last read (`src/services.ts`);
  `ensureCatalog` (`src/service-registry.ts`) asks the table for its count, version sum and
  newest change at the start of every request, scheduled run and entrypoint call, and reads the
  rows again only when that differs. If that question fails, an isolate that has a catalog keeps
  serving with it.
- No two services answer at one address: saving one whose resource or endpoint another holds is
  refused. An endpoint or first-party client list that doesn't fit is refused whole, never
  dropped in part.
- Disabling a service stops it for everyone (no tokens, no roles, not shown to organizations)
  and keeps what organizations set up. A service is deleted only when no organization has it
  on, none holds a service account for it and it has no team.
- Account and organization deletion notices go to every service in the catalog, also a disabled
  one: it still holds what it kept.
- **What still needs a deploy:** a Service Binding (`deletionBinding`, and the app's own
  bindings to login's entrypoints with `props: { service }`) is Worker configuration. A service
  that takes deletions at a webhook needs none. A permission still means nothing without the
  app's code that enforces it: change a manifest together with the app.

**Services per organization.** `org_services` (§4.35) now gates every service, not only the
apps with customers: a customer organization is offered a service's resources for service
accounts and token exchange, sees its roles, and its people hold anything there, only while
the service is on and active for it. Staff with `login:orgs.manage` switch it on
`/admin/orgs/:id` (Services). `customers` in a manifest now means only that the app may turn
itself on for an organization (`enrolPermission`, `enrolOnInvite`, `selfService`) and list its
customers. An app's team is offered its own app only. Migration 0042 turns a service on for
every customer organization that already held a service account for it or a token-exchange
policy towards it, for the services that were open to everyone; what staff had turned off in a
customer app stays off.

### 4.39 Configuration (phase 16)

Decided by the owner on 2026-12-03: what can be a setting is a setting, changed on
`/admin/settings` without a deploy. Until then about a hundred limits and lifetimes were constants
in the code, and the only settings were sign-up, the sign-in methods and the first-party scope
policy.

- **Declared once (`src/config.ts`).** Each setting has a key, a group, what it means, a unit
  (count, minutes, hours, days, flag), a default (the value the code used before) and bounds.
  Thirty-one settings in five groups (thirty-five since §4.44, which also adds text settings): sign-in and sessions, second factor, organizations,
  machine access, roles and access. Code reads `setting('<key>')`: durations in seconds.
- **Stored only when changed.** A changed value is a row of `settings` (`config.<key>`); saving
  the default removes the row, so nothing has to be migrated when a default changes. A stored
  value that no longer fits (unknown key, out of bounds) is ignored and the default holds.
- **Read per request.** `ready()` (`src/runtime.ts`) reads the catalog (§4.38) and the settings
  at the start of every request, scheduled run and entrypoint call; if the database can't be
  asked, the isolate's last copy serves.
- **Who and how.** Staff who may manage staff (the owner) change a group at once, all or
  nothing, after a fresh second factor; each change is audited (`admin.setting_changed`, with
  the value before and after). Lowering a limit removes nothing that exists.
- **`mfa.required`** replaces reading `MFA_REQUIRED` directly: the owner's choice wins, and the
  variable is the default until they choose.
- **Not settings, on purpose:** protocol rules (DPoP and SAML clock windows, code lengths, body
  size caps); retention periods, which the privacy policy states; access and refresh token
  lifetimes, which apps and a constraint of `sts_policies` rely on; and rules that must not be
  weakened by a setting (the admin area always needs a second factor). Credentials stay Worker
  secrets.

### 4.40 Organizations that apps make (phase 16)

Found on 2026-12-03 by reading the apps (KYC, HR, Emanet Kurumsal and Merkez) against §4.38.
`OrganizationProvisioning` and token issuance had five gaps; each is closed here.

- **Who may invite.** `create` took an invitation only from 2earl staff, while KYC's back office
  and Emanet Merkez let the app's own staff invite (members of the app's team who hold its
  `enrolPermission`, §4.35). Their invitations ended in `not_staff` for the invited company.
  Now the inviter is 2earl staff or holds the app's `enrolPermission` across 2earl, read live:
  the same people who may turn the app on (`Authorization.enrol`).
- **A removal stands.** Removing a self-service app from an organization on `/admin` deleted the
  row of `org_services`, and the owner's next sign-in to the app turned it on again
  (`enrolSelfService`). Staff's removal is now a row of `org_service_removals`; while it is
  there the customer's own request is refused (`not_customer`, `removed: true`), and staff
  turning the app on again (on `/admin`, or the app's staff through `Authorization.enrol`)
  lifts it. Migration 0043 fills the table from past `admin.org_app_removed` events that were
  not followed by turning the service on again.
- **A binding acts for one service.** `service` was whatever the caller said. A binding with
  `props: { service }` may now only name that service (`wrong_service` otherwise). A binding
  without props is still served, until every app declares its service.
- **One invitation, one organization.** An app that failed after `create` left an organization
  nobody linked, and the next try made another. `create` takes `ref` (the app's invitation ID):
  the same `ref` from the same account answers with the organization already made
  (`org_provisions`); from another account it is refused (`ref_used`).
- **No token once a service is off.** Service accounts and token-exchange policies were checked
  against `org_services` only when they were made. `/oauth/token` now refuses a service account
  whose service is off or suspended for its organization (client credentials, workload
  federation, downscoping and delegation). Tokens already issued run out within 15 minutes.

### 4.41 Resource indicators from other MCP clients (phase 16)

Found on 2026-12-05 while preparing Prompt Share for ChatGPT, Codex, Gemini CLI and Antigravity
besides Claude. MCP requires one `resource`, the server's canonical URL, on `/authorize` and
`/oauth/token` (RFC 8707). Clients differ, and the library answered each of these with
`invalid_target`:

- **Several values.** Codex and ChatGPT have been seen sending the server's origin beside its URL
  (`resource=https://mcp.2earl.com&resource=https://mcp.2earl.com/promptshare`).
- **A trailing slash** after the URL.
- **No resource**, only the scopes the server's challenge named.

`src/resource-compat.ts` maps such a request, on `/authorize`, `/oauth/par` and `/oauth/token`,
to the one registered resource it means: the values that name a registered resource (exactly, or
without a trailing slash), when they all name the same one; with no `resource`, the narrowest
service or endpoint whose permissions cover every scope asked for (an OpenID Connect sign-in
keeps UserInfo as its default). Anything ambiguous goes through unchanged, so the library's
error still answers. The audience is always one registered resource: a token is never broader
than what the client asked for.

A client that asks for none of the resource's permissions (no `scope`, or only another
service's) is offered all the permissions it may have (less those of §4.32's first-party
rules), and the person chooses on the consent page as always.

### 4.42 Test accounts for app reviewers (phase 16; replaced by §4.47)

Asked for on 2026-12-05 by the owner. Directories review an app by signing in to a demo account:
Anthropic's connector directory (policy 3D), Google's Connected Apps and OpenAI's plugin directory.
OpenAI's rules are the strictest: the account must sign in "with no further configuration", with
no second factor, no email or SMS code and no magic link. Sharing a Google account was the only way
before, and it isn't safe: the account is shared with strangers, and Google challenges sign-ins
from unknown devices.

- **What it is.** A 2earl account with a username and a password, made by staff (sign-up
  permission) on `/admin/invitations` → *Test accounts for app reviewers*. The username comes from
  the label ("OpenAI review" → `openai-review`); the password is generated (24 characters, about
  140 bits), shown once, and kept only as PBKDF2-SHA-256 (100,000 iterations, the Workers limit),
  salted per account and keyed with `SESSION_PEPPER` (`test_accounts`, migration 0045). *New
  password* replaces it and ends the account's sessions; *Delete* deletes the account like any
  other (§4.8), so every service deletes its data.
- **Where it signs in.** Only at `/login/test`, linked from the sign-in page while at least one
  test account exists ("App reviewers: sign in with a test account"), keeping `return_to`, so an
  app's authorization request comes back to consent as usual. Nobody else has a password: the
  page says so.
- **Limits.** The per-address sign-in limit (`password` route) and, per account, a 15-minute lock
  after ten wrong passwords in a row. Unknown usernames cost the same work and get the same answer.
- **No second factor, by design.** `mfaGate` lets a `password` session through without one, even
  when 2earl requires everyone to have one, and the account can't add one (an authenticator app or
  a passkey): that would lock the reviewer out. It has no email address, so it can't be made staff
  (staff are found by address) or invited to an organization; the admin area needs a second factor
  anyway.
- **What services see.** `method: 'password'` in the grant's props; `amr: ["pwd"]` in ID tokens.
- **Risk accepted.** A test account is a password account without a second factor. It holds only
  sample data, staff delete it after the review, and its password goes only to the reviewer.

### 4.43 Agent registration, auth.md (2026-12-05)

The owner asked for auth.md agent registration, so that an AI agent can get access for a person
without the person filling in a form inside the agent. `src/agent-registration.ts`.

**What is offered.** Only `service_auth`: the agent names the person's email address. It is the
device grant (§4.13) with that address attached (`device_codes.login_hint`, migration 0046):

1. `POST /agent/identity` with `{ type: "service_auth", login_hint, resource, scope?, agent_name? }`.
   login registers a public client for the agent (its name as the agent gave it, like RFC 7591)
   and stores a device request. The answer: `claim_token` (the device code; only its HMAC is
   stored), `claim` with `user_code` and `verification_uri` (`/device`), `expires_in` 600,
   `interval` 5. `scope` defaults to every permission of the resource, less §4.32's first-party
   ones; the person can untick them on the consent page.
2. The person opens the link, signs in or signs up, and checks the code. Only an account that
   owns the address (its primary address or a verified sign-in address) may continue to the
   ordinary consent page; any other account sees an error, and the callback checks again.
3. The agent polls `/oauth/token` with `grant_type=urn:workos:agent-auth:grant-type:claim` and
   `claim_token`: the device grant's answers (`authorization_pending`, `slow_down`,
   `access_denied`, `expired_token`), then the library's token response. A plain device code is
   refused there: it needs its client ID on the device grant.

`POST /agent/identity/claim` with `claim_token` gives the code again while it is valid.

**Not offered.** `anonymous` (no access without a person) and ID-JAG (login trusts no agent
provider's issuer yet): they answer `anonymous_not_enabled` and `identity_assertion_not_enabled`.

**Discovery.** The metadata's `agent_auth` block names `skill` (`/auth.md`), the current fields
(v0.6: `identity_endpoint`, `claim_endpoint`, `service_auth`) and the earlier ones that scanners
still check (v0.1: `register_uri` `/agent/auth`, `claim_uri` `/agent/auth/claim`, `identity_assertion`
with `verified_email`). Both paths and both body shapes work. `grant_types_supported` lists the
claim grant.

**Risk.** Someone can get a person to approve a code they did not start, as with any device
grant. The address check narrows it to the account the agent named; the page warns as for
devices; requests last 10 minutes; registration shares the token endpoint's rate limit; every
registration is audited (`agent.registered`).

### 4.44 Words and addresses as settings (2026-12-05)

Asked for by the owner on 2026-12-05: login is to be usable by other companies, so what names
2earl in the code becomes configuration. This section is the foundation; the pages and emails
move onto it in §4.48.

- **`TEXT_ITEMS` (`src/config.ts`).** Settings that hold words and addresses, beside the
  numbers of §4.39: kinds `text`, `url` (https only; `{locale}` is replaced by the page's
  language), `email`, `choice` and `list` (one entry per line: domains, words or addresses).
  Stored and validated like the numbers (`config.<key>` rows, ignored when they no longer fit),
  all or nothing per group on `/admin/settings`, audited with the value before and after.
- **Three layers.** A saved value wins; else a Worker variable the item names (`BRAND_NAME`,
  `SITE_URL`, `OWN_DOMAINS`, `MAIL_FROM_NAME`, `MAIL_REPLY_TO`, `SUPPORT_EMAIL`), so a second
  deployment can set its identity without touching the database; else what the code had.
- **`instance(env, locale?)` (`src/instance.ts`).** The one description of the instance: brand
  name, issuer, website, legal links (empty hides the link), sender name and reply-to, support
  address, own domains. Nothing else needs to know it is 2earl.
- **The sending address is a deploy-time value** (`MAIL_FROM`, default `noreply@2earl.com`):
  Cloudflare Email Service sends only from the addresses `send_email` lists in wrangler.jsonc.
- **Sign-in code limits** (per address per hour and day, per network per hour, per day for the
  service) are settings now, with the old constants as defaults.
- **Still not a setting:** the security log's 90 days, which the privacy policy and many pages
  state (§4.39 still holds).

### 4.45 One deletion pipeline for every entity (2026-12-05)

Asked for by the owner on 2026-12-05 ("deletion functionalities are not well"). Before this, five
code paths deleted an account with different side effects, nothing recorded a deletion that
failed halfway, rows without foreign keys kept the deleted ID, apps with an OpenID Connect
session were never told, deletion webhooks were unsigned, one failing service could hold up every
notice, and an organization went at once behind a tick-box. `src/deletion.ts`, migration 0047.

- **Ledger (`deletions`).** Every deletion of an account, organization, service or app is a row:
  reason (self, staff, organization, directory, owner, temporary_expired, api), who asked, state
  (`scheduled`, `running`, `done`, `failed`, `cancelled`), the step it is on, tries and the last
  error's name. A finished account deletion keeps only the random correlation ID its security
  log entries were re-keyed to: the ledger never says whom it was about. `/admin/deletions` lists
  it; the cron (every 15 minutes) runs failed and interrupted ones again, up to eight tries, then
  they wait for staff ("Try again").
- **Accounts (`deleteUser`).** Every path goes through it: the person, staff, an organization, a
  directory's scheduled deletion, the cron. Access goes before data: (1) ledger row, account
  suspended, sessions ended, in one batch; (2) back-channel logout to every app with an OpenID
  Connect session; (3) every app grant revoked; (4) one transaction for the rows, including what
  names the account without a foreign key (`created_by`, `granted_by`, `removed_by` columns set
  to NULL; staff log entries' `target` replaced; agent registrations naming its address) and a
  notice for every service; (5) a second grant sweep, notices delivered, new owners and the
  person emailed. Triggers now remove IAM policy attachments with their user, group or service
  account, like role assignments (0029), and 0047 removes what earlier deletions left.
- **Organizations.** Deleting one suspends it at once (every check asks for `active`), revokes
  its service accounts' tokens and emails its owners; its data goes after
  `deletion.org_grace_days` (default 30, 0 = at once), when the cron purges it. Until then
  staff restore it to the status it had. Staff type its name to delete, as owners already did.
  An organization with no other member, deleted with its only owner's account, still goes at once.
- **Services.** "Remove everywhere" on `/admin/services` turns a service off for every
  organization, deletes its service accounts through their own path, its custom roles,
  assignments and notices, then removes it. A service with an app team is refused: the team
  organization is deleted first.
- **Apps.** Unregistering revokes every grant to the client first (the library deletes only the
  client), then the client, its back-channel logout URI, trust, organizations' allow-list rows,
  open device codes and pushed requests.
- **Back-channel logout** also goes out when staff suspend or sign out an account and when an
  organization deactivates or signs out an account it manages (pages and API).
- **Notices to services.** Read only for services that can take them now (a binding or a webhook):
  a service that isn't deployed yet holds nobody up. Due ones first; a failure is tried again
  after 1, 2, 4… minutes, at most six hours apart; after two weeks the notice is given up
  (`dead`), listed on `/admin/deletions` until staff send it again. **Webhooks are signed**:
  `X-2earl-Signature: t=<unix>,v1=<HMAC-SHA-256 of "t.body">` with a secret made on
  `/admin/services` and shown once, stored encrypted like audit-stream secrets. A webhook
  without a secret gets nothing (`webhook_no_secret`).

### 4.46 Email and password, sign-up, captcha (2026-12-05)

Asked for by the owner on 2026-12-05: email and password sign-in, registration with email
verification and a captcha, on the important sign-in pages too, with Cloudflare's own captcha.
Codes by email (§4.9) stay; a password is one more way in, switched on `/admin/sign-in`
(`Email and password`), and allowed per organization in its rules (§4.19; organizations that
saved rules before keep them, without passwords, until they add it).

- **A password is a credential, not a kind of account** (`password_credentials`, migration
  0048): any account may have one, beside Google, codes and passkeys. Kept only as scrypt
  (N = 2^15, r = 8, p = 3), salted, the input keyed with a pepper: `PASSWORD_PEPPER` if set,
  else one derived from `SESSION_PEPPER`. The hash records its parameters and pepper, so either
  can change; a hash in an older form is replaced at the next sign-in. `src/passwords.ts`.
- **Policy (NIST SP 800-63B).** At least `password.min_length` characters (12), at most 128, no
  composition rules; not the address or the brand; not in Pwned Passwords (k-anonymity: five
  hex characters of the SHA-1 leave the Worker; if the list can't be reached the password
  passes). Ten wrong passwords in a row lock the password for 15 minutes (settings); unknown
  addresses and accounts without a password cost the same work and get the same answer.
- **Sign-in** at `/login/password` (address and password; linked from the sign-in page, so a
  code stays one click away). Addresses of an organization with single sign-on go there. The
  session's method is `password`; second-factor rules apply as for every method. Staff can
  unlock a locked password and require a new one at the next sign-in; they never see or set one.
- **Sign-up** at `/signup` (name, address, password): the password is checked, hashed and waits
  with an email code (`email_codes.pending_hash`); no row of `users` exists before the address
  is proven. On the code: an address that already has an account gets no second one (B3); while
  sign-up is by invitation only invited addresses get one; otherwise the account, its email
  method, its password and the terms it accepted (`terms_acceptances`) are made in one batch.
- **Reset** at `/login/password/forgot`: the new password is chosen first and waits with a code
  to the address, like sign-up. Confirmed, it replaces the old one, ends every session, sends
  back-channel logout and a notice. Only for an account that has a password: one that signs in
  another way isn't given one through its address (B3). Every answer is the same.
- **The account's own password** on `/account/security/password`: add, change (the current
  password, and a recent sign-in or second factor as for any method), remove (never the last
  way in). Changing signs out every other session.
- **Captcha: Cloudflare Turnstile** (`src/captcha.ts`) on sign-up, password sign-in, before an
  email code is sent, and on the forgotten-password form; each switchable in Settings → Captcha.
  The site key is a setting (or `TURNSTILE_SITE_KEY`), the secret key is written once on
  `/admin/settings` and kept encrypted (or `TURNSTILE_SECRET_KEY`); until both exist no form
  asks. Siteverify must answer `success` for the form's own `action` and this host name; if
  Cloudflare can't be reached the form is refused unless `captcha.fail_open`. Pages with the
  widget get their own CSP (`CAPTCHA_CSP`: Turnstile's script and frame from
  challenges.cloudflare.com only). Not on: Google, passkeys, consent, confirming it's you, any API.
- **Edge.** `/login/password`, `/login/password/forgot` and `/signup` join the zone's sign-in
  rate-limit rule (infra/firewall.tf); the Worker limits per address as for the other routes.

### 4.47 Temporary users (2026-12-05)

Asked for by the owner on 2026-12-05: staff create temporary users with a random but meaningful
address at 2earl.com, with no mailbox, and a good password; this replaces the test accounts of
§4.42 (the "ChatGPT" accounts) and their `/login/test` page. `src/temporary-users.ts`,
migration 0049, `/admin/temporary` (staff who manage users).

- **What staff make.** A label ("OpenAI review"), a purpose (review, demo, pilot, support,
  other), how many days it lasts (`temp_users.default_days` 30, at most `temp_users.max_days`
  90), optionally an organization it joins as a member, and two switches: password alone, no
  second factor (on by default, for directory reviewers) and no captcha (off). The answer shows
  the address and the password once.
- **The address** is the label's slug, a word and two digits at `temp_users.email_domain`
  (default 2earl.com): `openai-review-otter-42@2earl.com`, or `calm-otter-42@…` without a label.
  Never one in use anywhere or a role address (`legal`, `noreply`, `support`…). It has no
  mailbox: `sendMail` sends nothing to a temporary address, whoever asks, and answers as if it
  had, so nothing reveals it.
- **The password** is generated (24 characters, about 140 bits) and kept like every password
  (§4.46). It signs in on the ordinary `/login/password`. Staff can make a new one (every
  session ends) but never see an old one.
- **What it can't do.** Add Google, an address or a password reset (it has no verified address),
  become staff (staff are found by verified address), join an organization by invitation, or,
  when exempt, add a second factor. Apps see `email_verified: false`.
- **Expiry.** Its sessions end and sign-in is refused at `expires_at`; the daily cron deletes it
  through §4.45 (reason `temporary_expired`), so every service deletes its data. Staff can extend
  it or delete it earlier.
- **The old test accounts** became temporary users in 0049: address `<username>@2earl.com`,
  their password kept (its PBKDF2 hash verifies as `pbkdf2-test` and is replaced by scrypt at the
  next sign-in), 30 days left, no second factor, no captcha. `/login/test` answers 410 with the
  way to sign in now.
- **The second-factor exemption** is per account (`temporary_users.mfa_exempt`), no longer for
  any password session.

### 4.48 Nothing about 2earl in the code (2026-12-05)

Asked for by the owner on 2026-12-05: "There are some hard coded and 2earl specific
functionalities on login, these things must be configurable… usable by other companies too".
Builds on §4.44. For 2earl's own instance nothing changes.

- **Rebranding (`rebrand` in `src/instance.ts`).** Every HTML page (after translation) and every
  email passes through it. When the instance's name, website, legal pages or issuer differ from
  2earl's, it replaces the brand's name where it stands as a word, `https://login.2earl.com`
  with the issuer, 2earl.com's legal pages with the configured ones (an empty one points to the
  website), and the site's address and host. Protocol identifiers that integrations rely on stay
  as they are: `urn:2earl:aal1|aal2`, `2earl_` and `2earl_sa_` key prefixes,
  `X-2earl-Signature` and `X-2earl-Delivery`, `_2earl-challenge`/`2earl-verification=`, the
  export format. Writing every sentence with a placeholder instead would have meant rewriting
  about 250 sentences in two languages for no difference on 2earl's instance; the pass is
  covered by a test that renders the public pages and an email as another company and finds no
  "2earl" outside those identifiers.
- **Localized legal links.** 2earl.com has every page under `/<lang>`; another instance gives
  `{locale}` in its links where it wants the language (§4.44).
- **The realm** of `WWW-Authenticate` is the issuer's host, not `login.2earl.com`.
- **An owner without Google.** `OWNER_GOOGLE_SUB` decides as before. An instance without it
  (empty or a placeholder such as `-`) sets `OWNER_EMAIL`: the first account to sign in with
  that address, verified by any method, is pinned as owner (`settings.owner.user_id`); from then
  on the account decides, not the address.
- **People directory for any service (`Directory` entrypoint, `src/people-directory.ts`).**
  Bound with `props: { service }` like `Authorization`; answers only what the service's catalog
  entry allows (`registered_services.directory_json`, checkboxes on `/admin/services`): find an
  account by verified address, profiles by ID, search people, search customer organizations.
  Migration 0050 gives KYC and Prompt Share what their own entrypoints offer; those entrypoints
  stay until their apps move.
- **Still deploy-time:** the sending address (`MAIL_FROM` and wrangler.jsonc's `send_email`),
  service bindings, the Worker's own name and routes.

### 4.49 APIs for everything staff and owners do (2026-12-05)

Asked for by the owner on 2026-12-05 ("ensure that APIs comprehensive enough"). Before this,
everything 2earl staff did existed only as HTML forms.

- **The platform API (`src/platform-api.ts`, migration 0051).** `/api/v1/admin/*` for users,
  temporary users, sign-up and its invitations, organizations (with the grace period of §4.45),
  services, settings (read), the deletion ledger and the security log. Keys (`2earl_pk_…`,
  only their SHA-256 kept, at most ten) are made by the owner on `/admin/api-keys`, each with a
  staff role, an optional expiry, and last use shown. A key can do what its role can on the
  pages, never act on the owner or staff, never change settings or staff. Every change is
  audited with `via: platform_api` and the key's ID. Cursor pages; `Idempotency-Key` on POST
  (`api_idempotency`, a day). Chosen over tokens from login itself for service accounts of a
  staff organization: the same model organizations already use for their API, and nothing to
  bootstrap.
- **The organization API** gains `GET /organization`, invitations (list, create, revoke) and
  deleting a managed account through §4.45.
- **OpenAPI 3.1** for both, built from one list (`src/openapi.ts`), at `/docs/openapi.json`; a
  test fails when a registered `/api/v1` route is missing from it. `docs/API.md` (published at
  `/docs/api`) covers both.
- **Events** to services beyond account and organization deletion (user created, membership
  changed) are not built yet; organizations' audit streams (§4.23) push their own events.

### 4.50 Known browsers: new-sign-in email, remembering a browser (2026-12-05)

From the backlog of the 2026-12-05 plan. `src/known-devices.ts`, migration 0052.

- **Device cookie.** The first sign-in in a browser sets `__Host-device` (random, 32 bytes,
  HttpOnly, Secure, SameSite=Lax, about 400 days). login keeps only its HMAC per account
  (`known_devices`) with the coarse device name, network prefix and first and last sign-in.
  Strictly necessary for security; it identifies the browser to this service only.
- **New-sign-in email.** A sign-in from a browser the account hasn't used before, when the
  account has signed in before, sends `new_sign_in` with the device and network and the way to
  the Security page (`signin.new_device_email`, on by default).
- **Remembering a browser for the second factor** (`mfa.remember_days`, 0 = off, the default; at
  most 90). After a code or recovery code at sign-in, "Don't ask again in this browser" sets
  `mfa_trusted_until`; a later session on that browser passes the second-factor gate without a
  challenge but stays aal1, so staff areas and changes that need a fresh second factor still ask,
  and tokens say aal1. Never offered or honored when the account's organization requires a
  factor or passkeys. Every browser is forgotten for this when a factor is removed, the password
  changes or is reset, or staff reset the second factor.
- **The Security page** lists the browsers, marks this one and those that skip the factor;
  "Forget" and "Forget all" make the next sign-in there new again. Browsers unseen for about 400
  days are deleted daily; all go with the account.

### 4.51 Account events to services (2026-12-05)

From the backlog of the 2026-12-05 plan. `src/account-events.ts`, migration 0053.

- **Subscribing.** A service picks, on /admin/services (and `account_events` in
  `GET /api/v1/admin/services`), the groups it hears: `user` (user.created, user.suspended,
  user.reactivated: every subscribed service), `membership` (membership.added, .role_changed,
  .removed) and `organization` (organization.created, .updated, .suspended, .reactivated,
  .deletion_scheduled, .restored, .service_enabled, .service_disabled). Membership and
  organization events go only to services the organization uses; `service_enabled` and
  `service_disabled` also reach the service they are about, so a service learns of a new customer
  organization from `organization.service_enabled` (an organization is created before it uses
  anything). Team organizations are not customers and send no organization events.
- **One hook.** Events come from the security log as it is written (`audit`), so pages, the
  platform and organization APIs, SCIM and the cron are all covered. A failure to queue never
  fails the action.
- **IDs only.** `{id, type, time, data}` with account, organization, role and service IDs; no
  names or addresses. A service that needs more asks the `Directory` entrypoint (§4.48).
- **Delivery** like deletion notices (§4.45): the service's binding (`accountEvent(event)`), else
  its signed webhook (`X-2earl-Signature`, body `{event, service, id, type, time, data}`), every
  15 minutes, due ones first, with backoff, given up after two weeks. /admin/services shows what
  waits and what was given up, with "Send again"
  (`POST /api/v1/admin/services/{id}/events/retry`). Order is not guaranteed; `time` and the
  event `id` let a receiver ignore stale or repeated events. Account deletion keeps its own
  mandatory notices.

### 4.52 Long lists in /admin (2026-12-05)

`src/paging.ts`. /admin/users and /admin/orgs show 100 rows a page, oldest first, with keyset
cursors (`after=<created_at>.<id>`): a page costs the same however deep, and rows added meanwhile
don't shift it. Search, the organization filters and the counts run in the database, over every
row (they were capped at 1,000 and filtered in the Worker). Organization search also matches
domains. The platform API's lists use the same cursors.

### 4.53 Inviting many at once (2026-12-05)

`src/bulk-invite.ts`. Owners and admins paste a list or choose a CSV file (64 KB at most) under
"Invite many at once": one person a line, `email[,role]`, comma, semicolon or tab, an optional
header; role names in English or Turkish, else the role chosen on the form. Up to 100 a
submission, each through the same `createInvitation` as one at a time (members, open invitations
and seat limits), within the inviter's daily limit. The page lists what wasn't sent and why. The
emails go one after another; each invitation is in the activity with `via: bulk`.

### 4.54 Adaptive captcha (2026-12-05)

`captcha.after_attempts` (0, the default, asks every time). Set to N, the password sign-in and
the email-code forms ask only once the network (the logged prefix) made N failed sign-ins, wrong
codes, refused or sent codes in the last hour (`audit_events` by `ip_prefix`, migration 0054).
Sign-up and the forgotten-password form keep asking whenever their flags are on. The decision is
made again on each answer, so the attempt that tips the count already shows the widget.
Requests without a network prefix are always asked.

### 4.55 Mail delivery health (2026-12-05)

`src/mail-health.ts`, migration 0055. Each send counts as taken or refused by the provider, per
UTC day, with the last refusal's code: counts only, no addresses. /admin shows the week ("Mail
delivery") and asks for attention after a refusal today or yesterday; `GET /api/v1/admin/mail`
gives the same per day. Kept 90 days. The overview also flags account events given up (§4.51).

### 4.56 App and service icons (2026-12-05)

`src/app-icons.ts`, migration 0056. The consent page, the connected apps on /account, and the
services and apps in /admin show icons instead of first letters; the consent page also shows the
service the access is for with its icon. On the consent page the app's icon and 2earl's mark sit
in two identical tiles (same size, frame and inset; the icon fitted inside whatever its shape), so
an icon drawn to its edges never looks larger than 2earl's or spills past its frame.

- **Where an icon comes from**, most trusted first: an app that is one of a registered service's
  own clients gets that service's icon; a service has the icon staff set on /admin/services, else
  its site's; an app with a Client ID Metadata Document uses its `logo_uri` only on the
  document's own host, else that host's site icon; any other app uses its `logo_uri` only when
  staff verified it, else the icon of the site its access is sent to. A picture an unverified app
  merely claims is never shown, so a stranger can't wear another app's logo on the consent page.
- **Fetched by login, served from this origin** (`/icons/app?client=`, `/icons/service/{id}`),
  so the pages keep `img-src 'self'` and the person's browser never contacts the app's site. A
  site's icon is the best `<link rel="icon">` or `apple-touch-icon` on its home page, else
  `/favicon.ico`. https only, no local addresses, 4 s, 256 KB; the type is decided by the bytes
  (PNG, JPEG, GIF, WebP, ICO, SVG without script). Kept in D1 (`app_icons`) a week, a failure a
  day; a site that fails keeps its last good icon. Served with `nosniff` and a sandboxing CSP.
- **Without an icon**, a letter drawn by login. Only signed-in people may ask, so the routes can't
  be used to make login fetch arbitrary sites.

### 4.57 A service's app signs the person in too (2026-12-05)

`openid` may be asked beside a service's own scopes, with that service as `resource`: the access
token is for the service, as always, and an ID token comes beside it with `sub` (pairwise per
site), `sid`, `nonce`, `auth_time`, `acr` and `amr`, so the app can match OpenID Connect
back-channel logout to its sessions. `profile`, `email` and `organizations` stay login's own and
are refused with a service's scopes (`invalid_scope`); the access token, being for the service,
can't read UserInfo. `openid` alone with a service's resource is offered that service's scopes, like
a request naming none of them (§4.41).

Before, `openid` with a service's scopes was refused outright. Emanet's three apps ask for
`openid emanet:…` since their back-channel logout (2026-12-02), and every sign-in there failed
with `invalid_scope` from then until this change.

### 4.58 Who may use a service (2026-12-05)

Every service in the catalog carries one choice, "Who may use it" on `/admin/services`
(`registered_services.team_only`, `staff_team_only`):

| Choice | Customer side | Staff side |
|---|---|---|
| **Anyone with a 2earl account** (MCP gateway, Prompt Share) | Anyone | 2earl staff, by the manifest's `staffDefaults` and platform roles |
| **Anyone, but its staff side only its team** (Emanet, 2earl KYC, 2earl HR) | Anyone | Only its team and the 2earl owner |
| **Only its team** (2earl Books) | Only its team and the 2earl owner | Only its team and the 2earl owner |

A service's team is its app team (§4.35: the internal organization whose `internal_service` is the
service), while that team is active. People are let in and taken out by changing the team; there is
no second list to keep.

**Its people.** A person is not added to an open service by hand. The first time they sign in to
it or give an app its permissions (token exchange or refresh), a row is written to
`service_people (service_id, user_id, first_at, last_at)`; `last_at` moves at most once a day.
`/admin/services/:id/people` shows who may get in (the team) and who has used it. Rows go with the
account (`ON DELETE CASCADE`). Impersonated (`act`) grants and login itself are not recorded.

**A staff side only for its team** (`src/authz/engine.ts`, `src/authz/store.ts`). For such a
service, at platform scope, for anyone who is neither on the team nor the owner:

- the manifest's `staffDefaults` give nothing (a 2earl admin or support role is not a role there);
- platform-scope rows in `authz_assignments` are skipped, and `assignRole` refuses new ones
  (`team_only`). `/admin/team` does not offer those roles; it lists the apps run by their own team
  with a link to each team instead;
- a scope only the staff side can hold (`staffScopes`: every permission behind it belongs to
  platform roles alone, e.g. `emanet:control`) is refused at sign-in like a team-only scope.

Customer roles (organization scope) are untouched.

**Only its team** (`src/team-only.ts`). Nobody else can sign in to it or give an app its
permissions:

| Where | What happens for someone off the team |
|---|---|
| `/authorize`, after sign-in | Its scopes are taken out of the request. If nothing of the request's service is left, the page "This app is only for its team" is shown (403) and `consent.denied` with `reason: team_only` is recorded; with `prompt=none`, `access_denied` |
| Token endpoint, every exchange and refresh | The grant is revoked and `invalid_grant` returned (`grant.refused`, `reason: team_only`): someone taken off the team loses access within one access token's life |

The rule follows the service to the MCP gateway. A gateway permission is named
`mcp:<service>.<permission>`, so a scope whose second part is a team-only service's ID is that
service's: at `https://mcp.2earl.com/books` an outsider is refused; at `/mcp` the Books scopes are
dropped and the rest goes on.

What each team member may do is the service's own manifest (`teamDefaults`), read live by the
service through `Authorization.permissionsOf`, so the service does not depend on the sign-in check
alone. A service with no team yet is open, on the closed side, to the owner only; the services
list says so.

Service accounts are not people on a team: a team-only service gives them nothing.

### 4.59 A product's own name on the way in (2026-12-22)

Asked for by the owner on 2026-12-22: people who use Emanet should read as little about 2earl as
possible, sign-in included. Nothing changes for the other apps.

- **Who gets it.** `src/app-brand.ts` lists products with their own name and the exact client IDs
  of their apps (Emanet: Kurumsal, Saha, Merkez). The client on the request decides: `client_id`
  on `/authorize` and `/oidc/logout`, or inside `/login`'s `return_to`. `__Host-flow-app` keeps it
  for 30 minutes, for the pages without a `return_to` (code, second factor); a request that names
  another client drops it. An unknown client never gets a name: the page keeps 2earl's.
- **What changes.** The name and the mark in the header, the title, the sentences, and the emails
  sent on the way (subject, text and sender name). `brandText` rewrites the finished page after
  translation, like `rebrand` (§4.48), with Turkish suffixes. Where the product's name would be
  untrue (signing out ends every app's session), the sentence speaks of "your account".
- **What stays 2earl's.** The address `login.2earl.com`, the sending address, the terms, privacy
  policy and imprint (2earl is who processes the account), the signed-in account pages, which are
  the same for every app, and `/account/security/totp`, because authenticator apps list the
  account as 2earl.

## 5. Protocol surface

### 5.1 Endpoints

| Path | Owner | Purpose |
|---|---|---|
| `/.well-known/oauth-authorization-server` | library | RFC 8414 metadata |
| `/authorize` | app + library | Authorization endpoint (GET) |
| `/oauth/token` | library | Token endpoint: `authorization_code`, `refresh_token` |
| `/oauth/token` (revocation, as advertised) | library | RFC 7009 |
| `/.well-known/oauth-authorization-server` | library | RFC 8414 metadata |
| `/account/apps/disconnect` | app | Revoke one app's grant (same-origin POST) |
| `/login`, `/callback/google`, `/logout` | app | Google sign-in, session |
| `/consent` | app + library | Consent form POST |
| `/account`, `/account/apps`, `/account/delete`, `/account/export` | app | Self-service |
| `/account/security`, `/mfa/challenge` | app | Second factor enrolment and challenge (§4.7) |
| `/admin/*` | app | Owner-only |
| `https://2earl.com/privacy`, `/terms`, `/imprint` | `2earl/website` | Legal pages for all 2earl services; login pages link to them |

There is **no registration endpoint** (`clientRegistrationEndpoint` unset).

### 5.2 Library configuration (v1)

| Option | Value | Reason |
|---|---|---|
| `issuer` | `https://login.2earl.com` | Canonical; exact match by clients |
| `resources` | registry (§5.3) | Audience binding (RFC 8707) |
| `clientIdMetadataDocumentEnabled` | `true` | MCP 2026-07-28 default registration |
| compatibility flag | `global_fetch_strictly_public` | Required for CIMD; SSRF protection on metadata fetches |
| `clientRegistrationEndpoint` | unset | DCR off |
| `accessTokenTTL` | **900 s** | Bounds a stolen token and the gap in client-deletion revocation |
| `refreshTokenTTL` | 30 days | Grant lifetime at issue |
| `refreshTokenIdleTTL` | 7 days | Unused grants expire |
| absolute grant cap | 90 days | Enforced in `tokenExchangeCallback`: `authTime` stored in props |
| `scopesSupported` | §5.4 | |
| `allowPrivateUseRedirectUris` | `false` | Enable per client later if native apps need it |

### 5.3 Resource registry

| Resource (audience) | Server | Required scopes |
|---|---|---|
| `https://mcp.2earl.com/mcp` | MCP gateway | `mcp:tools.read` |

### 5.4 Scopes (the current set is `src/services.ts`)

| Scope | Meaning | Grantable to |
|---|---|---|
| `mcp:tools.read` | List tools and resources on the gateway | any client |
| `mcp:<service>.<permission>` | Use one service behind the gateway, e.g. `mcp:promptshare.read`, `.write`, `.state` | any client |
| `promptshare:account` | Sign in to Prompt Share's website (its own resource, `https://promptshare.cc`) | Prompt Share's website |
| `emanet:partner` | Sign in to Emanet Kurumsal for one's organization (`https://kurumsal.emanet.dev`) | Emanet Kurumsal |
| `emanet:field` | Sign in to Emanet Saha as a field agent (`https://saha.emanet.dev`) | Emanet Saha |
| `emanet:control` | Sign in to Emanet Merkez as 2earl staff (`https://merkez.emanet.dev`) | Emanet Merkez |
| `kyc:console` | Sign in to the 2earl KYC console (`https://kyc.2earl.com`) | KYC console only (first-party, §4.32) |
| `kyc:<area>.<verb>` | Use the KYC API for one's organization: `kyc:sessions.write`, `.read`, `kyc:identity.read`, `kyc:evidence.read`, `kyc:data.delete`, `kyc:config.write`, `kyc:usage.read` | KYC customers' API clients |
| `admin` | Administer the identity service | owner's first-party sessions only; never to OAuth clients |

Scopes are opaque strings to `login`; their enforcement lives in the resource server.

---

## 6. Data model

### 6.1 D1 (jurisdiction `eu`, fixed at creation)

```
users            id (random UUID PK), status (active|suspended), created_at, updated_at,
                 display_name, primary_email          (hard delete: no deleted_at)
                 managed_by NULL (organization, §4.18), managed_since NULL,
                 deactivated_at NULL (by the organization), delete_after NULL (SCIM DELETE)
identities       id PK, user_id FK, provider ('google'|'email'), subject (Google's stable ID, or
                 the address in lower case for 'email'),
                 email, email_verified, created_at, last_login_at
                 UNIQUE(provider, subject)
sessions         id_hash PK (HMAC-SHA-256 of cookie value, SESSION_PEPPER), user_id FK,
                 aal ('aal1'|'aal2'), aal2_at NULL, created_at, last_seen_at, expires_at,
                 ip_prefix, user_agent_hash,
                 device NULL ("Firefox on Windows"), method NULL ('google'|'email'|'passkey'|'saml')
passkey_challenges id_hash PK (HMAC of __Host-passkey_tx), challenge, user_id NULL (reauth
                 only), expires_at                                   (§4.10; ≤ 5 minutes)
oidc_subjects    sub PK (random), user_id FK, sector, created_at, UNIQUE(user_id, sector)
                                                                     (§4.11; with the account)
resource_servers id PK ('rs_…'), name, resource, secret_hash (SHA-256), created_at,
                 last_used_at                                        (§4.12; no personal data)
device_codes     id_hash PK (HMAC of device_code), user_code UNIQUE, state UNIQUE, client_id,
                 scope, resource NULL, status, code NULL, interval, last_polled_at,
                 created_at, expires_at                              (§4.13; ≤ 10 minutes)
login_tx         id_hash PK, state, nonce, pkce_verifier, return_to, created_at, expires_at,
                 purpose ('sign_in'|'delete_account'), user_id NULL (deletion only)
mfa_factors      id PK, user_id FK, kind ('webauthn'|'totp'), label, created_at, last_used_at,
                 webauthn_credential_id UNIQUE NULL, webauthn_public_key NULL,
                 webauthn_sign_count NULL, webauthn_transports NULL (JSON),
                 totp_secret_enc NULL (AES-GCM, MFA_ENCRYPTION_KEY),
                 totp_last_step NULL (blocks code reuse)
recovery_codes   id PK, user_id FK, code_hash, used_at NULL
mfa_pending      (session_hash FK sessions, purpose) PK, value, expires_at
                 purpose: webauthn_register | webauthn_authenticate | totp_enrol | recovery_codes
users            + mfa_failed_attempts, mfa_locked_until (migration 0004)
users            + locale: the account's language, NULL until known (migration 0028, §4.31)
allowlist        id PK, kind ('google_sub'|'email'), value, added_by, created_at
trusted_clients  client_id PK, note, created_at
email_codes      id_hash PK (HMAC of the cookie), email, code_hash, link_hash, purpose
                 ('sign_in'|'delete_account'|'link_email'), user_id NULL, return_to, attempts,
                 ip_prefix, created_at, expires_at, used_at          (§4.9; kept 2 days)
settings         key PK, value, updated_at                           ('signup': open|invite)
audit_events     id PK, at, actor_user_id NULL, event, client_id NULL, ip_prefix, detail (JSON)
organizations    id PK ('org_…'), name, status (active|suspended), created_at, updated_at  (§4.14)
org_members      (org_id FK, user_id FK) PK, role (owner|admin|member), joined_at
org_invitations  id PK ('inv_…'), token_hash UNIQUE (HMAC), org_id FK, email, role
                 (admin|member), invited_by FK NULL, created_at, expires_at  (≤ 7 days)
org_deletion_notices (service, org_id) PK, created_at, attempts, last_attempt_at, last_error
org_domains      (org_id FK, domain) PK, challenge, verified_at NULL, created_at,
                 managed_at NULL (§4.18); UNIQUE(domain) WHERE verified (§4.16)
org_policies     org_id PK FK, require_factor, passkeys_only, session_hours NULL, methods,
                 ip_ranges, updated_at                               (§4.19)
scim_tokens      id PK ('st_…'), org_id FK, token_hash UNIQUE (SHA-256), created_at, last_used_at
scim_users       id PK ('scu_…'), org_id FK, user_name, external_id, display_name, given_name,
                 family_name, active, user_id FK NULL (SET NULL), created_at, updated_at,
                 UNIQUE(org_id, user_name)
scim_groups      id PK ('scg_…'), org_id FK, display_name (UNIQUE per org, NOCASE), external_id,
                 role NULL|'admin', created_at, updated_at           (§4.21)
scim_group_members (group_id FK, scim_user_id FK) PK
org_app_access   (org_id FK, client_id, group_id ('' = everyone)) PK, created_at  (§4.22)
org_api_keys     id PK ('oak_…'), org_id FK, name, key_hash UNIQUE (SHA-256), access
                 (read|write), created_by, created_at, last_used_at  (§4.24)
org_audit_streams org_id PK FK, url, secret_enc (AES-GCM), enabled, cursor_at, cursor_id,
                 failures, next_attempt_at, last_status, last_delivered_at, created_at,
                 updated_at                                          (§4.23)
org_saml         org_id PK FK, idp_entity_id, sso_url, certificate (public),
                 certificate_next, certificate_expires_at, certificate_next_expires_at,
                 expiry_notice, metadata_url, metadata_checked_at, metadata_error,
                 enabled, created_at, updated_at                     (§4.17, §4.25, §4.26)
org_oidc         org_id PK FK, issuer, client_id, client_secret_enc (AES-GCM),
                 secret_expires_at, expiry_notice, enabled, created_at,
                 updated_at                                          (§4.20, §4.25)
oidc_states      state_hash PK (HMAC of state), org_id FK, browser_hash, nonce, verifier
                 (PKCE), return_to, expires_at                       (≤ 10 minutes)
saml_states      state_hash PK (HMAC of RelayState), org_id FK, browser_hash (HMAC of cookie),
                 return_to, response NULL, expires_at                (≤ 10 minutes)
saml_cache       key PK (org, sign-in, request or assertion ID), value, expires_at
pushed_requests  id_hash PK (HMAC of the request_uri's random part), client_id, params,
                 created_at, expires_at                              (§4.15; ≤ 10 minutes)
dpop_proofs      id_hash PK (SHA-256 of key thumbprint and jti), expires_at  (§4.15; 2 minutes)
staff            user_id PK FK, role (admin | support), granted_by, granted_at  (§4.29)
authz_roles      id PK ('rol_…'), org_id FK, service, name (UNIQUE per org+service, NOCASE),
                 description, created_by, created_at, updated_at       (§4.32)
authz_role_permissions (role_id FK, permission) PK
authz_assignments id PK ('asg_…'), scope_kind (platform|org), org_id FK NULL, resource ('' or
                 '<type>:<id>'), principal_kind (user|group|service_account), principal_id,
                 role, service, condition, expires_at NULL, granted_by, granted_at, reason;
                 triggers remove a principal's rows when the account, group, staff role or
                 membership goes                                     (§4.32)
service_accounts id PK ('sa_…'), org_id FK, name, status, client_id UNIQUE (library client),
                 resource, scopes, secret_hash NULL, jwks NULL, created_by, created_at,
                 last_used_at                                        (§4.33)
client_assertion_jti id_hash PK, expires_at                          (§4.33; minutes)
service_account_cleanup id PK, client_id, created_at                 (§4.33; outbox)
org_setup_invitations
                 id PK (osi_…), email, org_name, invited_by, created_at, sent_at, expires_at,
                 used_at, org_id FK                                  (§4.30; 14 days)
```

- `identities` is what allows email/phone and other social logins to be added later. Each is
  another provider row.
- **No automatic account linking by email.** Linking a second identity requires being signed in to
  both.
- IP addresses are stored only as a truncated prefix (/24 IPv4, /48 IPv6).

### 6.2 KV `OAUTH_KV` (library-owned)

- Holds clients, grants, codes and tokens in the library's schema. Tokens, codes and secrets are
  stored **only as hashes**, and `props` are **encrypted with a key only the token holder can
  unwrap** (library documentation).
- The namespace is created in the **EU jurisdiction** (D12). `props` still contain only
  `{ uid, authTime }`: no email, no name. Minimal props limit what any single store holds.

### 6.3 Deletion

Account deletion (`src/account.ts`):
1. revokes all of the user's grants with their tokens (`listUserGrants` → `revokeGrant`), first, so
   no app keeps access if a later step fails;
2. in one D1 batch (a transaction): re-keys the user's audit events to a random correlation ID
   (`deleted:<uuid>`), deletes pending sign-in transactions, the invitation (allowlist entry),
   sessions, identities and the user row, and writes `user.deleted` (detail: number of grants);
   Organizations it alone owns pass to the next person in line or, with nobody else in them, are
   deleted, in the same batch (§4.14);
3. sweeps grants again, for one created while step 2 ran (a consent submitted in another tab);
4. clears the session cookie and the library's `__Host-oauth-approvals` cookie.

Audit events about the deleted account stay linkable to each other, not to a person, and expire
with the 90-day retention.

**Backstop:** `tokenExchangeCallback` checks on every code exchange and refresh that the user
exists and is `active`. If not, it revokes the grant, writes `grant.refused` and returns
`invalid_grant`. This also cuts off a suspended user's apps within one access-token lifetime
(15 min).

Library maintenance (`purgeExpiredData()`) runs on a daily Cron Trigger.

---

## 7. Sessions and web security

- **Session cookie:** `__Host-session`
  - random 256-bit value; HttpOnly, Secure, SameSite=Lax, Path=/
  - 12 h idle, 7 days absolute
  - only the hash is stored
  - logout and account deletion revoke it server-side
- **CSRF**
  - Consent: the library's bound single-use handle.
  - Other POSTs (account, admin): a per-session synchronizer token, plus `Origin` header check;
    a `Sec-Fetch-Site` other than `same-origin` is rejected.
- **Response headers on every response:**
  - `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`
  - Stylesheet, font (Readex Pro, OFL, Latin subset, self-hosted) and the 2earl mark (icon) are
    Workers static assets in `public/`, referenced with content fingerprints (`?v=`), with their own headers in `public/_headers`. No third-party
    requests. The only JavaScript is `/passkey.js` (WebAuthn needs the browser API), served from
    this origin and allowed only on the sign-in page and the second-factor pages (`MFA_CSP`:
    `script-src 'self'; connect-src 'self'`).
  - Every HTML response also gets a fresh `'nonce-…'` in `script-src` (2026-12-08). Our pages
    have no inline script; the nonce is for the inline script Cloudflare's bot detection
    (JavaScript Detections, on with Bot Fight Mode) injects into every page, which Cloudflare
    tags with the nonce it finds in our CSP header. A policy without `script-src` gets
    `script-src 'nonce-…' <origin>/cdn-cgi/challenge-platform/` and `connect-src` for that path
    only (`withScriptNonce`, `src/security-headers.ts`). Never `'unsafe-inline'`.
    The nonce also lets Cloudflare Web Analytics' script run, which Cloudflare adds outside the
    EEA, the United Kingdom and Switzerland (DATA_PROTECTION.md §1).
    - Exception: the **consent page** omits `form-action`. Some browsers apply `form-action` to
      the redirect that follows a form submission, and approving consent redirects to the
      client's (arbitrary) redirect URI. That redirect target is already restricted by exact
      redirect-URI matching.
    - Exception: the **app sign-out screen** (`GET /oidc/logout`, §4.11) omits it too: every
      choice ends with a redirect back to the app on its own origin, restricted to the origins
      of its registered redirect URIs. With `form-action 'self'` Chrome blocked that redirect
      and the screen seemed to do nothing (fixed 2026-12-07).
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`
  - `Referrer-Policy: same-origin` (codes and state never leak via Referer to other sites).
    Not `no-referrer`: under that policy browsers send `Origin: null` on same-site form posts,
    which breaks the Origin check below.
  - `X-Content-Type-Options: nosniff`
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Cache-Control: no-store` on all authenticated and OAuth responses
- **Output encoding:** all client-supplied strings (`client_name`, URIs) are HTML-escaped. Logos
  from CIMD documents are **not** rendered in v1.
- **Logging:** never log tokens, codes, cookies, `Authorization` headers or full query strings
  of `/authorize` and `/callback/*`.

---

## 8. Abuse controls

- Workers Rate Limiting bindings, keyed by IP prefix:
  - `AUTH_RATE_LIMITER` (20/min): `/login`, `/callback/google`, account deletion, second factor,
    `/admin`;
  - `TOKEN_RATE_LIMITER` (1,000/min): `POST /oauth/token`. High on purpose: an AI assistant's
    servers (Claude: Anthropic's `160.79.104.0/21`) refresh for all their users from a few
    addresses, every 15 minutes per user. Guessing isn't possible there (codes need their PKCE
    verifier; refresh tokens are long and random), so the limit only bounds load.
- Zone rate-limit rule (Free plan, one rule, per address): `/authorize`, `/callback/google`,
  `/login`; 30 per 10 s. Not `/oauth/token`, for the reason above.
- Cloudflare WAF custom rules (Terraform):
  - block non-HTTPS;
  - restrict methods per path;
  - challenge on high-risk bot score for `/login` only (never on `/oauth/token`, which machines
    call).
- CIMD fetch limits come from the library: 5 KB, 10 s, HTTPS-only, no private addresses.
- While a CIMD document's host is down (timeout, network error, 404, 408, 429, 5xx), the last
  validated copy, kept in `OAUTH_KV` under `cimd:<sha256(url)>`, is validated again and used, for
  at most 6 hours after the last good fetch (`CIMD_FALLBACK_SECONDS`; the library's default is 24).
  401, 403, other 4xx and documents that fail validation never fall back. A client owner who
  withdraws a document should answer 410, which deletes the copy; a 404 leaves it usable for up to
  6 hours.

---

## 9. Infrastructure

### 9.1 Ownership split

| Managed by | Resources |
|---|---|
| **Terraform** (`infra/`, HCP workspace `2earl-login-prod`) | Zone settings (TLS ≥ 1.2, TLS 1.3, strict SSL, always HTTPS, 0-RTT off, HSTS), DNSSEC, D1 database and KV namespace (both jurisdiction `eu`, `prevent_destroy`), WAF custom rule, rate-limit rule, Worker custom domain |
| **Wrangler** (GitHub deploy) | Worker script, Worker secrets, D1 migrations, Cron Trigger |

No resource is managed by both. The zone itself is **read** through a data source, never
managed, so no Terraform change can delete it. The custom domain creates the `login` DNS record
and certificate, so there is no separate DNS resource. The Worker script must exist before the
custom domain is applied; the first deploy created it.

Zone-wide effects to be aware of: HSTS with `includeSubDomains` (1 year) and strict SSL apply to
every hostname in 2earl.com, not only `login`. The edge rules are written for the Free plan; the
fine-grained limits are in the Worker (§8).

### 9.2 HCP Terraform

- VCS-driven from this repo; working directory `infra`; trigger pattern `infra/**`.
- Execution mode Remote; **manual apply**.
- Speculative plans run only for PRs from branches in this repo. HCP does not run them for forks.
- `CLOUDFLARE_API_TOKEN` is a sensitive environment variable in the workspace.

### 9.3 Worker secrets and variables

| Name | Kind | Set by |
|---|---|---|
| `GOOGLE_CLIENT_ID` | var | `wrangler.jsonc` (public by design: it appears in every sign-in URL) |
| `LOGIN_LOCKED` | var | `wrangler.jsonc`, `"true"` until phase 5 |
| `GOOGLE_CLIENT_SECRET` | secret | deploy (`wrangler secret bulk` from the GitHub `production` environment); listed in `secrets.required`, so a deploy without it fails |
| `OWNER_GOOGLE_SUB` | secret | owner, once |
| `CONSENT_REMEMBER_SECRET` | secret | owner, generated locally |
| `SESSION_PEPPER` | secret | owner, generated locally (HMAC for session/tx ID hashing); deployed like `GOOGLE_CLIENT_SECRET` |
| `MFA_ENCRYPTION_KEY` | secret | owner, generated locally (encrypts TOTP secrets; phase 5) |
| `MFA_REQUIRED` | var | `wrangler.jsonc`, default `"false"` (§4.7) |

### 9.4 Logs, error pages and the uptime check

- **Workers Logs** on (`observability` in `wrangler.jsonc`), 7 days. Cloudflare's per-request
  invocation logs stay **off**: they record full URLs, with authorization codes and state.
- The Worker writes its own JSON lines (`src/request-log.ts`): every response 400 and above
  except 404, and every exception, with the **route pattern** (`/orgs/:org/saml`, never the path
  or query), method, status, duration, Ray ID, Cloudflare colo and country, and the /24 or /48
  network prefix. Exceptions add the error's name and its message with addresses and long tokens
  removed.
- An exception gives browsers a page ("Something went wrong on our side") with the Ray ID as
  reference, and API clients `{"error":"server_error","reference":…}`. One that escapes the app
  is caught in the Worker's `fetch` the same way, instead of Cloudflare's error 1101.
- `/healthz` reads D1 and KV: `503` with which one failed.
- **Uptime** (`.github/workflows/uptime.yml`): every 10 minutes from GitHub's runners,
  `/healthz`, `/login` and the OpenID configuration, with one retry. A failed run is the alert
  (GitHub emails whoever last changed the schedule); its summary has the status and Ray ID.

---

## 10. CI/CD

| Workflow | Trigger | Does |
|---|---|---|
| `ci.yml` | PR, push to `main` | job `verify`: install (frozen lockfile), typecheck (including `wrangler types --check`), lint + format, tests on the Workers runtime, browser tests (Playwright Chromium against `wrangler dev` with `e2e/worker/index.ts`: the real app with Google's token endpoint and keys replaced; the whole owner journey including a virtual passkey), bundle (dry-run deploy), `pnpm audit`. **Required check** on `main`. |
| CodeQL | PR, push, weekly | GitHub default setup (no workflow file). On private repositories only with the Code Security add-on (OPERATIONS §8) |
| `deploy.yml` | push to `main` (except `docs/`, `infra/`, Markdown), manual | environment `production` (**owner approval**) → tests → `wrangler d1 migrations apply DB --remote` → `wrangler deploy` → smoke test of `/healthz` (the metadata endpoint once it exists). Migrations must stay compatible with the code already live. |
| `uptime.yml` | every 10 minutes, manual | checks the live service from outside (§9.4); a failed run is the alert |
| Dependabot | weekly | npm and GitHub Actions updates, grouped, 1-day cooldown (matches pnpm `minimumReleaseAge`) |

- Default `GITHUB_TOKEN` permissions are read-only; jobs request only what they need.
- All actions are pinned by SHA (enforced by repo setting) and limited to the allow-list.
- No `pull_request_target`; outside contributors' workflows need approval.
- Checkout never persists credentials.
- pnpm runs install scripts only for `esbuild` and `workerd`, and never installs a version
  published less than 24 hours ago (`minimumReleaseAge`).
- Terraform is not run from GitHub Actions (HCP is VCS-driven). `TF_API_TOKEN` was removed from
  GitHub on 2026-11-08.

### Protocol tests (must pass before unlock)

- PKCE: missing, `plain` or wrong verifier → rejected.
- Redirect URI: exact match; extra path, query or port → rejected. Loopback port flexibility
  only for loopback.
- `resource` missing, unknown, or different at the token endpoint → rejected. Token audience =
  requested resource.
- `iss` present on success and error redirects; metadata `issuer` exact.
- Authorization code single use; reuse revokes the grant.
- Refresh rotation; revoked grant → refresh and access both fail.
- CIMD: `client_id` mismatch, oversize, non-HTTPS, private IP, `javascript:` redirect → rejected.
- Consent handle: replay, cross-browser, missing → rejected; page not frameable.
- Google callback: bad `state`, bad `nonce`, wrong `aud`, `email_verified=false` → rejected.
- Locked mode: non-allowlisted user cannot obtain a code.
- MFA (phase 5): enrolled user is challenged with the flag off; unenrolled user cannot consent with
  the flag on; TOTP code reuse and recovery-code reuse rejected; WebAuthn origin and RP ID checked.

---

## 11. Open questions

1. ~~Sign-up policy after unlock.~~ Resolved 2026-11-10 (§4.9): anyone may create an account with
   Google or an email code; no privileged scopes; owner-only `admin`. The sign-up switch and the
   allowlist stay as the kill switch.
2. **Gateway hostname** — `mcp.2earl.com`?
3. **Legal pages** — postal address still to come (DATA_PROTECTION.md §8). Name and contact email
   are set as environment variables, not in the repo.

Resolved:
- Cloudflare account ID is set as the `production` environment variable `CLOUDFLARE_ACCOUNT_ID`.
- Admin second factor is mandatory (D11).

---

## 12. Phases

| Phase | Deliverable |
|---|---|
| 1 | Design, threat model, data protection (PR #1, merged) |
| 2 | Scaffold, `ci.yml`, `deploy.yml`, Dependabot, CodeQL; required checks; rotate credentials exposed during setup |
| 3 | `infra/`: zone settings, DNSSEC, D1 (EU), KV (EU), custom domain, WAF, rate limits |
| 4 | MVP deployed **locked**: Google sign-in, authorization, token, CIMD, consent, revocation, account deletion, legal pages |
| 5 | Protocol test suite complete, audit log, purge cron, **second factor behind `MFA_REQUIRED`** (§4.7); optional OpenID conformance tests for the Google client side → **unlock** |
| 6 | `GATEWAY_INTEGRATION.md`: handoff to the gateway session |
| 7 | **Open sign-up** (§4.9): email codes, sign-in methods, welcome page, security notices by email, sign-up switch |
| 8a | **Passkey sign-in and signed-in devices** (§4.10) |
| 8b | **OpenID Connect provider** (§4.11) |
| 8c | **Introspection and step-up** (§4.12) |
| 8d | **Device authorization grant** (§4.13) and the **2earl CLI** (`2earl/cli`) |
| 9a | **Organizations and roles** (§4.14) |
| 9b | **SCIM 2.0** provisioning into organizations, with verified domains (§4.16) |
| 9c | **SAML 2.0**: organizations sign in through their own identity provider (§4.17) |
| 9d | **DPoP and PAR** (§4.15) |
| 10a | **Accounts an organization manages** (§4.18): managed domains, deactivation, required SSO |
| 10b | **Security rules for managed accounts** (§4.19): second factor, passkeys, session length, ways in, networks |
| 10c | **Single sign-on with OpenID Connect** (§4.20): Entra ID, Google Workspace, Okta |
| 10d | **Groups from the directory, and roles** (§4.21) |
| 10e | **Which apps managed accounts may use** (§4.22) |
| 10f | **The organization's audit log**: download and stream (§4.23) |
| 10g | **The organization API**: keys, members, domains, audit log (§4.24) |
| 10h | **Single sign-on that keeps working** (§4.25): dashboard sign-in link, certificate rollover, expiry warnings, SSO first, sign out everywhere |
| 10i | **SAML from the provider's metadata URL**, read again daily (§4.26) |
| 10j | **Security alerts for owners** (§4.27) |
| 10k | **The auditor role** (§4.28) |
| 11 | **2earl staff roles** (§4.29) and **organizations set up by invitation** (§4.30) |
| 12 | **Languages**: Turkish, and a catalog per language (§4.31) |
| 13a | **Permissions, roles and assignments** (§4.32) and the **authorization API** (§4.34) |
| 13b | Custom roles, groups as assignees, staff roles per service; the organization API for them |
| 13c | **Service accounts** and client credentials (§4.33); which client may ask for which scope; an organization on a person's token |
| 13d | The apps move onto it: KYC registered, Emanet Kurumsal and Merkez |
| 13e | Governance: conditions, time-bound access and requests, support access, AuthZEN over HTTP, access reviews, decision records |

## 13. Standards roadmap: what login implements, and what it deliberately doesn't

login is the identity service and authorization server for 2earl. Every protocol endpoint is
permanent attack surface on the one service that guards every account, and one person runs it. A
standard is added when something uses it, not to tick a list.

**In place** (phases 4–9d):

| Standard | What it does here |
|---|---|
| OAuth 2.1 (draft), RFC 9700 (Security BCP) | Authorization code + PKCE (S256 only), no implicit or password grant |
| RFC 7636 | PKCE |
| RFC 8414 | Authorization server metadata |
| RFC 7009 | Token revocation |
| RFC 8707, RFC 9728 | Resource indicators: tokens bound to one audience; protected-resource metadata |
| RFC 9207 | `iss` in the authorization response (mix-up defence) |
| draft-ietf-oauth-client-id-metadata-document | Client registration by URL (MCP 2026-07-28) |
| Rotating refresh tokens, 90-day grant cap | RFC 9700 §4.14 |
| WebAuthn Level 3, passkeys | Second factor; sign-in on its own with user verification (§4.10); autofill (conditional mediation) |
| RFC 6238 (TOTP) | Second-factor fallback |
| NIST SP 800-63B AAL | `aal1`/`aal2` sessions; `acr_values=urn:2earl:aal2` for apps that need a recent second factor |
| OpenID Connect (as a client of Google) | Google sign-in: PKCE, nonce, `iss`/`aud` checks |
| OpenID Connect Core 1.0 and Discovery 1.0, as a provider | "Sign in with 2earl" (§4.11): ES256 ID tokens, `nonce`, `auth_time`, `acr`/`amr`, `at_hash`, `/userinfo`, `prompt` and `max_age` |
| OIDC Core §8.1 pairwise subjects | Each site gets its own random ID for a person |
| OIDC RP-Initiated Logout 1.0 | An app can ask to end the 2earl session too; the person confirms |
| RFC 7662 Token introspection | Resource servers without a Service Binding check tokens with their own credentials, only for their own resource (§4.12) |
| RFC 9470 Step-up authentication challenge | `acr_values` and `max_age` for every request; tokens record `auth_time`, `acr`, `amr` (§4.12) |
| RFC 8628 Device authorization grant | Sign in on a device without a browser by approving a short code elsewhere (§4.13); the 2earl CLI (`2earl/cli`) uses it |
| Organizations and roles | Teams of accounts with owner, admin and member roles; services read them live over a Service Binding, sites through the `organizations` scope (§4.14) |
| SCIM 2.0 (RFC 7643, 7644) | An organization's directory adds and removes members at its verified domains; never creates accounts (§4.16) |
| SAML 2.0 Web Browser SSO (as service provider) | An organization's members sign in through its IdP, for addresses at its verified domains; SP-initiated only; signed assertions checked by node-saml (§4.17) |
| RFC 9449 DPoP | Refresh tokens bound to the client's key whenever it sends a proof; access tokens bound for resources that check proofs (UserInfo now; the gateway when it opts in) (§4.15) |
| RFC 9126 PAR | The authorization request goes to login first; the browser carries only a reference (§4.15) |

**Advisor's note (2026-11-12).** Everything the owner planned on 2026-11-12 is in place. Each of
these adds permanent attack surface to the service that guards every account, before any of them
has a user. SAML (§4.17) carries the most risk: XML signature handling has a long record of
signature-wrapping bypasses. It is delegated to node-saml and xml-crypto, which need prompt
updates (Dependabot), and it is on only for organizations that turn it on.

**Deliberately not implemented** (revisit when the listed condition is true):

| Standard | Why not now | Revisit when |
|---|---|---|
| Passwords | Phishable, reused, and the biggest source of account takeover; email codes and passkeys cover everyone | Never planned |
| SMS codes | SIM swap; NIST SP 800-63B restricts them | Never planned |
| Implicit and password grants | Removed in OAuth 2.1 | Never |
| RFC 9396 Rich Authorization Requests | Scopes per service already cover the permissions in use | A service needs per-object consent (e.g. "this one session") |
| RFC 7591 Dynamic client registration | Replaced by client metadata documents, which can't be abused to fill the database | Never, unless MCP requires it again |
| Client credentials grant | ~~Services talk over Service Bindings~~ **Planned (phase 13c, §4.33):** KYC's tenant API needs customers' backends to hold a token | Condition met 2026-11-28 |
| RFC 9101 JAR | Signed request objects; PAR (9d) already keeps the request off the browser | A FAPI-grade client |
| Microsoft, GitHub, Apple and other social sign-in | The owner decided on 2026-11-12: Google, email codes and passkeys are the ways in | The owner decides otherwise |
| SAML single logout, encrypted assertions, signed AuthnRequests, IdP-initiated sign-in | TLS protects the POST; IdP-initiated responses can't be tied to a request login made. "Require SSO" now exists for managed accounts (§4.18) | An organization needs one of them |
| SCIM bulk operations | Directories send one change at a time anyway | A directory needs bulk |
| DPoP server nonces (RFC 9449 §8) and `dpop_jkt` | Proofs already expire in 60 seconds and work once; PKCE binds the code | A client or resource needs them |
| FedCM | Browser-mediated sign-in for third-party sites; only useful once sites embed "Sign in with 2earl" | A site asks for it |
| Applications registered by customers (their own APIs and roles in login) | The library's resource list is fixed at start-up | A customer wants login to protect an API that isn't a 2earl service |
| RFC 8693 Token exchange | Services call each other over Service Bindings | A service must act for a person outside Service Bindings |
| Relation tuples (Zanzibar style), a policy language (Cedar, Rego) | Scoped roles cover every app; another engine is a second attack surface | Access inherited through folders or hierarchies that per-resource assignments can't express |
| Shared Signals (CAEP, RISC) | Pushes session and credential events to relying parties; there is one relying party, our own gateway, which already checks every token | Several independent relying parties |

## References

- MCP Authorization, revision 2026-07-28
- OAuth 2.1 (draft-ietf-oauth-v2-1), RFC 9700 (OAuth 2.0 Security BCP)
- OpenID Connect Core 1.0, Discovery 1.0, RP-Initiated Logout 1.0; RFC 8176 (`amr` values)
- RFC 8414, RFC 8707, RFC 9207, RFC 9728, RFC 7009, RFC 7636, RFC 8252
- draft-ietf-oauth-client-id-metadata-document-00
- `@cloudflare/workers-oauth-provider` 1.2.4 documentation
