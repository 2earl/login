# The organization API

This page is published at <https://login.2earl.com/docs/api>, generated from `docs/API.md`.

For an organization's own scripts: HR syncs, offboarding tools, log collectors. Owners create keys
on the organization's **Settings** page. A key is shown once; 2earl keeps only its SHA-256.

- **Base URL:** `https://login.2earl.com/api/v1`
- **Authentication:** `Authorization: Bearer 2earl_…`
- **Access:** a *read* key reads; a *read and write* key also changes members.
- **Format:** JSON. Lists are `{ "data": [...] }`. Errors are `{ "error": "code", "message": "…" }`
  with a 4xx status.
- **Limits:** up to 5 keys per organization; requests are rate-limited per network address
  (`429`).
- **Owners:** the API never acts on them. Change owners in 2earl.
- **Changes are pushed** by the audit stream (Activity → Stream), not by polling.

An [OpenAPI 3.1 document](https://login.2earl.com/docs/openapi.json) describes this API and the
platform API below.

## Read

### `GET /organization`

`{ "id", "name", "status", "members", "services": [{ "service", "status" }], "created_at" }`

### `GET /members`

```json
{
  "data": [
    {
      "id": "6b1c…",
      "email": "ada@example.com",
      "name": "Ada Lovelace",
      "role": "owner",
      "managed": true,
      "deactivated": false,
      "role_from_directory": false,
      "joined_at": "2026-11-14T08:10:00.000Z"
    }
  ]
}
```

### `GET /domains`

```json
{ "data": [{ "domain": "example.com", "verified": true, "managed": true }] }
```

### `GET /audit`

The organization's audit log, **oldest first**, from the last 90 days: everything that names the
organization, and everything the accounts it manages did.

| Query | Meaning |
|---|---|
| `since` | ISO 8601 time: events at or after it |
| `cursor` | `next_cursor` from the previous page: events after it |
| `limit` | 1 to 100 (default 100) |

```json
{
  "data": [
    {
      "id": "…",
      "time": "2026-11-14T08:12:31.000Z",
      "event": "login.succeeded",
      "actor": { "id": "6b1c…", "email": "ada@example.com" },
      "target": null,
      "client_id": null,
      "ip_prefix": "203.0.113.0/24",
      "detail": { "method": "oidc" }
    }
  ],
  "next_cursor": "1794643951.Zx8…"
}
```

To follow the log, store `next_cursor` and ask again with it; with no new events the same cursor
comes back. Events of the last few seconds appear on the next call.

## Write (read-and-write keys)

| Request | Body | Does |
|---|---|---|
| `POST /members/{id}/role` | `{ "role": "admin" }`, `"auditor"` or `"member"` | Changes the role. `409 directory` when the directory decides it (a group marked admin or auditor) |
| `POST /members/{id}/deactivate` | none | A managed account can't sign in; sessions and app access end. `409 not_managed` otherwise |
| `POST /members/{id}/reactivate` | none | Lifts the organization's deactivation |
| `POST /members/{id}/sign-out` | none | Signs a managed account out everywhere: sessions and app access end, the account stays active. `409 not_managed` otherwise |
| `POST /members/{id}/remove` | none | Removes a member the organization doesn't manage. `409 managed` for managed accounts: deactivate them |
| `POST /members/{id}/delete` | none | Deletes an account the organization manages, with its data in every service. `409 not_managed` otherwise; `202` when it finishes later |
| `GET /invitations` | none | Open invitations: `{ "data": [{ "id", "email", "role", "created_at", "expires_at" }] }` |
| `POST /invitations` | `{ "email": "…", "role": "member" }` (`admin`, `auditor`) | Invites the address; the email comes from the organization. `201`; `409 member`, `invited` or `full` |
| `POST /invitations/{id}/revoke` | none | Withdraws an invitation |

Every change is in the organization's activity, with `"via": "api"` and the key's ID.

## Roles in 2earl's apps

What people may do in Emanet and other 2earl apps beyond their organization role (the
**Roles in apps** page). A key gives and takes roles, but never privileged ones and never
login's own (owners, admins); it doesn't create roles: owners do that on the page.

### `GET /roles`

Each app's built-in roles and the organization's own.

```json
{
  "data": [
    {
      "id": "emanet:viewer",
      "service": "emanet",
      "name": "Viewer",
      "kind": "built_in",
      "privileged": false,
      "permissions": ["emanet:cases.read"]
    }
  ]
}
```

### `GET /assignments`

Roles given, and to whom: `{ "data": [{ "id", "service", "role", "principal": { "type", "id" },
"expires_at", "granted_at", "reason" }] }`. `type` is `user`, `group` (a directory group) or
`service_account`.

### `POST /assignments` (read-and-write keys)

```json
{ "role": "emanet:viewer", "principal": { "type": "user", "id": "6b1c…" }, "days": 30, "reason": "Pilot" }
```

`days` (1 to 365), `reason` and `condition` are optional. `condition` limits when the role counts:
`{ "aal2Within": 900, "managedOnly": true, "networks": ["192.0.2.0/24"], "hours": { "tz":
"Europe/Istanbul", "from": "08:00", "to": "18:00", "days": [1, 2, 3, 4, 5] } }`, any of them
(days: 0 is Sunday). Answers `201` with the assignment; `409 duplicate`
if they already have it; `403 forbidden` for a role a key can't give; `400 unknown_principal`
for someone who isn't a member, a group or a service account of the organization.

### `POST /assignments/{id}/revoke` (read-and-write keys)

Takes the role back; it ends at the person's next request.

## Directory sync (SCIM 2.0)

Microsoft Entra ID, Okta and other directories provision people and groups into the organization.
Owners create a token on **Domains & SSO**, after verifying a domain.

- **Base URL:** `https://login.2earl.com/scim/v2`
- **Authentication:** `Authorization: Bearer scim_…`
- **Resources:** `Users` and `Groups`: create, read, list, replace, patch, delete. `PATCH` takes
  the shapes Entra ID and Okta send, operation names in any case.
- **Filters:** `userName eq`, `externalId eq` (users); `displayName eq`, `externalId eq`
  (groups). `excludedAttributes=members` on groups.
- **Discovery:** `ServiceProviderConfig`, `ResourceTypes`, `Schemas`.
- **Not supported:** bulk, sorting, ETags, soft delete.

At a domain the organization manages, provisioning creates the 2earl account; `active: false`
deactivates it; `DELETE` deactivates it at once and deletes it 30 days later unless it is
reactivated first. Groups can be marked admins or auditors on **Domains & SSO**: their members get that role.

## The platform API

For 2earl's own scripts: what staff do on `/admin`. The owner makes keys on **Admin → Platform
API**, each with a staff role.

- **Base URL:** `https://login.2earl.com/api/v1/admin`
- **Authentication:** `Authorization: Bearer 2earl_pk_…`
- **Roles:** a *support* key reads everything below and signs people out; an *admin* key also
  changes users, temporary users, sign-up, organizations, services and deletions. No key acts on
  the owner or on staff, or changes settings or staff.
- **Lists:** `{ "data": [...], "next_cursor": "…" }`; pass `cursor` (and `limit`, 1 to 200) for
  the next page.
- **Retries:** a `POST` with an `Idempotency-Key` header answers a repeat within a day with the
  first answer (`Idempotent-Replayed: true`).
- **Audit:** every change is in the security log with `"via": "platform_api"` and the key's ID.

| Request | Does |
|---|---|
| `GET /users?q=&status=` | Accounts, by creation |
| `GET /users/{id}` | One account, with staff role, password state and organizations |
| `POST /users/{id}/sign-out` · `suspend` · `reactivate` · `reset-second-factor` · `delete` | As on its page |
| `GET /temporary-users` · `POST /temporary-users` | List; make one (`label`, `purpose`, `days`, `organization`, `second_factor_exempt`, `captcha_exempt`): answers its address and password once |
| `POST /temporary-users/{id}/password` · `extend` (`days`) · `delete` | A new password (answered once), a new expiry, delete |
| `GET /signup` · `POST /signup` (`mode`) | Sign-up mode and invitations; open or close sign-up |
| `POST /signup/invitations` (`email`) · `POST /signup/invitations/{id}/remove` | Invite an address to sign up; withdraw |
| `GET /organizations` · `GET /organizations/{id}` | Organizations, with their services |
| `POST /organizations/{id}/suspend` · `reactivate` · `delete` · `restore` | As on their page; `delete` keeps the grace period |
| `GET /services` · `POST /services/{id}/enable` · `disable` | The service catalog, with the account events each hears and its backlog |
| `POST /services/{id}/events/retry` | Send a service's given-up account events again |
| `GET /mail` | Mail delivery over the last week: sent, failed, last error, per day |
| `GET /settings` | Every setting: value, default, bounds |
| `GET /deletions?state=&kind=` · `POST /deletions/{id}/retry` | The deletion ledger |
| `GET /audit?since=&cursor=` | The security log, oldest first |

## Account events (for services)

A registered service can hear what happens to accounts, memberships and organizations. Staff choose the groups on **Admin → Services**: `user` (`user.created`, `user.suspended`, `user.reactivated`), `membership` (`membership.added`, `membership.role_changed`, `membership.removed`) and `organization` (`organization.created`, `.updated`, `.suspended`, `.reactivated`, `.deletion_scheduled`, `.restored`, `.service_enabled`, `.service_disabled`). Membership and organization events reach a service only for organizations that use it; it learns of a new customer from `organization.service_enabled`.

Events go to the service's `accountEvent(event)` binding, or else as a `POST` to its webhook, signed like deletion notices (`X-2earl-Signature: t=<unix time>,v1=<HMAC-SHA256 of "<t>.<body>">` with the webhook secret):

```json
{
  "event": "membership.added",
  "service": "billing",
  "id": "5f0c…",
  "type": "membership.added",
  "time": "2026-12-05T10:12:31.000Z",
  "data": { "organization": "org_…", "user": "6b1c…", "role": "admin" }
}
```

Events carry IDs only. Answer `2xx` to take one; anything else is tried again, less often each time, and given up after two weeks. Order isn't guaranteed: use `time` and `id` to ignore stale or repeated events.
