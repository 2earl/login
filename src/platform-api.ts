import type { Hono } from 'hono';
import type { Deps } from './app';
import { revokeAllGrants } from './account';
import { untrustAllStatement } from './known-devices';
import { audit, type AuditEvent } from './audit';
import { logoutEverywhere } from './backchannel-logout';
import { ITEMS, TEXT_ITEMS, setting, settingText, settingValue, type SettingKey } from './config';
import { randomToken, sha256Hex } from './crypto';
import {
  deleteUser,
  listDeletions,
  restoreOrganization,
  retryDeletion,
  scheduleOrganizationDeletion,
} from './deletion';
import { normaliseEmail } from './directory';
import { clientIp, type AppContext, type AppEnv } from './http';
import { authorizationServer } from './oauth';
import { cursorOf, parseCursor } from './paging';
import { passwordState } from './passwords';
import { listServices, setServiceEnabled } from './service-registry';
import { eventBacklog, retryDeadEvents } from './account-events';
import { mailHealth } from './mail-health';
import { setSignupMode, signupMode } from './settings';
import { staffCan, staffRoleOf, type GrantableStaffRole } from './staff';
import {
  PURPOSES,
  createTemporaryUser,
  extendTemporaryUser,
  isTemporary,
  listTemporaryUsers,
  resetTemporaryPassword,
  type TemporaryPurpose,
} from './temporary-users';

/**
 * The platform API (DESIGN §4.49): what staff do on /admin, for scripts. `/api/v1/admin/*`,
 * `Authorization: Bearer 2earl_pk_…`. The owner makes keys on /admin/api-keys, each with a staff
 * role (admin or support): a key can do what that role can on the pages, never act on the owner
 * or on staff, and never change settings or staff (only the owner, on the pages). Every change is
 * in the security log with `via: "platform_api"` and the key's ID.
 *
 * JSON in and out; lists are `{ data, next_cursor }`; errors `{ error, message }`. A POST with an
 * `Idempotency-Key` header answers a repeat with the first answer, for a day.
 */

export interface PlatformKey {
  id: string;
  name: string;
  role: GrantableStaffRole;
  createdAt: number;
  expiresAt: number | null;
  lastUsedAt: number | null;
}

export async function listPlatformKeys(db: D1Database): Promise<PlatformKey[]> {
  const { results } = await db
    .prepare(
      'SELECT id, name, role, created_at, expires_at, last_used_at FROM platform_api_keys ORDER BY created_at',
    )
    .all<{
      id: string;
      name: string;
      role: GrantableStaffRole;
      created_at: number;
      expires_at: number | null;
      last_used_at: number | null;
    }>();
  return results.map((r) => ({
    id: r.id,
    name: r.name,
    role: r.role,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    lastUsedAt: r.last_used_at,
  }));
}

export const MAX_PLATFORM_KEYS = 10;

/** A new key, shown once. Null when there are already the most allowed. */
export async function createPlatformKey(
  db: D1Database,
  now: number,
  input: { name: string; role: GrantableStaffRole; days: number | null; createdBy: string },
): Promise<{ id: string; key: string } | null> {
  const id = `pak_${randomToken(9)}`;
  const key = `2earl_pk_${randomToken(32)}`;
  const result = await db
    .prepare(
      `INSERT INTO platform_api_keys (id, name, role, key_hash, created_by, created_at, expires_at)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
       WHERE (SELECT COUNT(*) FROM platform_api_keys) < ?8`,
    )
    .bind(
      id,
      input.name.trim().slice(0, 80) || 'API key',
      input.role,
      await sha256Hex(key),
      input.createdBy,
      now,
      input.days ? now + input.days * 86_400 : null,
      MAX_PLATFORM_KEYS,
    )
    .run();
  return result.meta.changes > 0 ? { id, key } : null;
}

export async function revokePlatformKey(db: D1Database, id: string): Promise<boolean> {
  const result = await db.prepare('DELETE FROM platform_api_keys WHERE id = ?').bind(id).run();
  return result.meta.changes > 0;
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });

const problem = (status: number, error: string, message: string) =>
  json({ error, message }, status);

const iso = (t: number | null | undefined) =>
  typeof t === 'number' ? new Date(t * 1000).toISOString() : null;

const limitOf = (raw: string | undefined) => {
  const n = Number(raw ?? 100);
  return Number.isInteger(n) && n >= 1 && n <= 200 ? n : 100;
};

interface Caller {
  keyId: string;
  role: GrantableStaffRole;
}

export function registerPlatformApiRoutes(app: Hono<AppEnv>, deps: Deps): void {
  async function authenticate(c: AppContext): Promise<Caller | Response> {
    const { success } = await c.env.TOKEN_RATE_LIMITER.limit({
      key: `platformapi:${clientIp(c) ?? 'unknown'}`,
    });
    if (!success) return problem(429, 'rate_limited', 'Too many requests.');
    const key = c.req
      .header('Authorization')
      ?.match(/^Bearer\s+(2earl_pk_[A-Za-z0-9_-]{20,})$/)?.[1];
    if (!key) return problem(401, 'unauthorized', 'A platform API key is required.');
    const now = deps.now();
    const row = await c.env.DB.prepare(
      'SELECT id, role, expires_at FROM platform_api_keys WHERE key_hash = ?',
    )
      .bind(await sha256Hex(key))
      .first<{ id: string; role: GrantableStaffRole; expires_at: number | null }>();
    if (!row || (row.expires_at !== null && row.expires_at <= now)) {
      return problem(401, 'unauthorized', 'The key is unknown, expired or was revoked.');
    }
    await c.env.DB.prepare('UPDATE platform_api_keys SET last_used_at = ? WHERE id = ?')
      .bind(now, row.id)
      .run();
    return { keyId: row.id, role: row.role };
  }

  const record = async (
    c: AppContext,
    caller: Caller,
    event: AuditEvent,
    detail: Record<string, unknown>,
  ) =>
    audit(c.env.DB, deps.now(), event, {
      ipPrefix: clientIp(c),
      detail: { ...detail, via: 'platform_api', key: caller.keyId },
    });

  /**
   * A route: authenticated, allowed for the key's role, and for a POST with an Idempotency-Key,
   * answered from the first time when repeated.
   */
  const route =
    (
      allowed: (role: GrantableStaffRole) => boolean,
      handler: (c: AppContext, caller: Caller) => Promise<Response>,
    ) =>
    async (c: AppContext) => {
      const caller = await authenticate(c);
      if (caller instanceof Response) return caller;
      if (!allowed(caller.role)) {
        return problem(403, 'forbidden', 'This key’s role can’t do that.');
      }
      const idem = c.req.method === 'POST' ? c.req.header('Idempotency-Key') : undefined;
      if (idem && /^[\x21-\x7e]{1,100}$/.test(idem)) {
        const seen = await c.env.DB.prepare(
          'SELECT status, body FROM api_idempotency WHERE key_id = ? AND idem_key = ? AND created_at > ?',
        )
          .bind(caller.keyId, idem, deps.now() - 86_400)
          .first<{ status: number; body: string }>();
        if (seen) {
          return new Response(seen.body, {
            status: seen.status,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              'Idempotent-Replayed': 'true',
            },
          });
        }
      }
      const response = await handler(c, caller);
      if (idem && /^[\x21-\x7e]{1,100}$/.test(idem) && response.status < 500) {
        const body = await response.clone().text();
        await c.env.DB.batch([
          c.env.DB.prepare('DELETE FROM api_idempotency WHERE created_at <= ?').bind(
            deps.now() - 86_400,
          ),
          c.env.DB.prepare(
            `INSERT INTO api_idempotency (key_id, idem_key, status, body, created_at)
             VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
          ).bind(caller.keyId, idem, response.status, body, deps.now()),
        ]);
      }
      return response;
    };

  const body = async (c: AppContext): Promise<Record<string, unknown>> => {
    const type = c.req.header('Content-Type') ?? '';
    if (!type.startsWith('application/json')) return {};
    const parsed = await c.req.json<unknown>().catch(() => null);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  };

  // ---- Users ----------------------------------------------------------------------------------

  interface UserRow {
    id: string;
    status: string;
    display_name: string | null;
    primary_email: string | null;
    created_at: number;
    managed_by: string | null;
    factors: number;
    methods: string | null;
    temporary: number;
  }

  const USER_SELECT = `SELECT u.id, u.status, u.display_name, u.primary_email, u.created_at,
       u.managed_by,
       (SELECT COUNT(*) FROM mfa_factors f WHERE f.user_id = u.id) AS factors,
       (SELECT GROUP_CONCAT(provider) FROM identities i WHERE i.user_id = u.id) AS methods,
       EXISTS (SELECT 1 FROM temporary_users t WHERE t.user_id = u.id) AS temporary
     FROM users u`;

  const userJson = (u: UserRow) => ({
    id: u.id,
    email: u.primary_email,
    name: u.display_name,
    status: u.status,
    managed_by: u.managed_by,
    second_factor: u.factors > 0,
    sign_in_methods: (u.methods ?? '').split(',').filter(Boolean).sort(),
    temporary: u.temporary === 1,
    created_at: iso(u.created_at),
  });

  app.get(
    '/api/v1/admin/users',
    route(staffCan.view, async (c) => {
      const q = (c.req.query('q') ?? '').trim().slice(0, 254);
      const status = c.req.query('status');
      const cursor = parseCursor(c.req.query('cursor'));
      const limit = limitOf(c.req.query('limit'));
      const like = `%${q.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;
      const { results } = await c.env.DB.prepare(
        `${USER_SELECT}
         WHERE (?1 = '' OR u.primary_email LIKE ?2 ESCAPE '\\' OR u.display_name LIKE ?2 ESCAPE '\\'
                OR u.id = ?1)
           AND (?3 IS NULL OR u.status = ?3)
           AND (?4 IS NULL OR u.created_at > ?4 OR (u.created_at = ?4 AND u.id > ?5))
         ORDER BY u.created_at, u.id LIMIT ?6`,
      )
        .bind(
          q,
          like,
          status === 'active' || status === 'suspended' ? status : null,
          cursor?.at ?? null,
          cursor?.id ?? '',
          limit + 1,
        )
        .all<UserRow>();
      const page = results.slice(0, limit);
      const last = page.at(-1);
      return json({
        data: page.map(userJson),
        next_cursor: results.length > limit && last ? cursorOf(last.created_at, last.id) : null,
      });
    }),
  );

  app.get(
    '/api/v1/admin/users/:id',
    route(staffCan.view, async (c) => {
      const row = await c.env.DB.prepare(`${USER_SELECT} WHERE u.id = ?`)
        .bind(c.req.param('id'))
        .first<UserRow>();
      if (!row) return problem(404, 'not_found', 'No such user.');
      const pw = await passwordState(c.env.DB, row.id);
      const { results: orgs } = await c.env.DB.prepare(
        `SELECT o.id, o.name, m.role FROM org_members m JOIN organizations o ON o.id = m.org_id
         WHERE m.user_id = ? ORDER BY o.name`,
      )
        .bind(row.id)
        .all<{ id: string; name: string; role: string }>();
      return json({
        ...userJson(row),
        staff: await staffRoleOf(c.env, row.id),
        password: { set: pw.set, locked: pw.lockedUntil !== null && pw.lockedUntil > deps.now() },
        organizations: orgs,
      });
    }),
  );

  /** The user a change is about, unless it is the owner or staff. */
  async function target(c: AppContext): Promise<string | Response> {
    const id = c.req.param('id') ?? '';
    const exists = await c.env.DB.prepare('SELECT 1 AS ok FROM users WHERE id = ?')
      .bind(id)
      .first();
    if (!exists) return problem(404, 'not_found', 'No such user.');
    if ((await staffRoleOf(c.env, id)) !== null) {
      return problem(403, 'staff', 'Staff accounts are changed by the owner, on the pages.');
    }
    return id;
  }

  const oauth = (c: AppContext) => authorizationServer(c.env).getOAuthApi(c.env);

  app.post(
    '/api/v1/admin/users/:id/sign-out',
    route(staffCan.signOutUsers, async (c, caller) => {
      const id = await target(c);
      if (id instanceof Response) return id;
      const now = deps.now();
      await c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id).run();
      await logoutEverywhere(c.env, deps.fetch, now, id);
      const grants = await revokeAllGrants(oauth(c), id);
      await record(c, caller, 'admin.user_signed_out', { target: id, grants });
      return json({ id, signed_out: true, grants_revoked: grants });
    }),
  );

  app.post(
    '/api/v1/admin/users/:id/suspend',
    route(staffCan.manageUsers, async (c, caller) => {
      const id = await target(c);
      if (id instanceof Response) return id;
      const now = deps.now();
      await c.env.DB.batch([
        c.env.DB.prepare(
          `UPDATE users SET status = 'suspended', deactivated_at = NULL, delete_after = NULL,
             updated_at = ? WHERE id = ?`,
        ).bind(now, id),
        c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id),
      ]);
      await logoutEverywhere(c.env, deps.fetch, now, id);
      const grants = await revokeAllGrants(oauth(c), id);
      await record(c, caller, 'admin.user_suspended', { target: id, grants });
      return json({ id, status: 'suspended' });
    }),
  );

  app.post(
    '/api/v1/admin/users/:id/reactivate',
    route(staffCan.manageUsers, async (c, caller) => {
      const id = await target(c);
      if (id instanceof Response) return id;
      await c.env.DB.prepare(
        `UPDATE users SET status = 'active', deactivated_at = NULL, delete_after = NULL,
           updated_at = ? WHERE id = ?`,
      )
        .bind(deps.now(), id)
        .run();
      await record(c, caller, 'admin.user_reactivated', { target: id });
      return json({ id, status: 'active' });
    }),
  );

  app.post(
    '/api/v1/admin/users/:id/reset-second-factor',
    route(staffCan.manageUsers, async (c, caller) => {
      const id = await target(c);
      if (id instanceof Response) return id;
      await c.env.DB.batch([
        c.env.DB.prepare('DELETE FROM mfa_factors WHERE user_id = ?').bind(id),
        c.env.DB.prepare('DELETE FROM recovery_codes WHERE user_id = ?').bind(id),
        c.env.DB.prepare(
          'UPDATE users SET mfa_failed_attempts = 0, mfa_locked_until = NULL WHERE id = ?',
        ).bind(id),
        c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id),
        untrustAllStatement(c.env.DB, id),
      ]);
      await record(c, caller, 'admin.mfa_reset', { target: id });
      return json({ id, second_factor: false });
    }),
  );

  app.post(
    '/api/v1/admin/users/:id/delete',
    route(staffCan.manageUsers, async (c, caller) => {
      const id = await target(c);
      if (id instanceof Response) return id;
      const result = await deleteUser(c.env, deps.now(), {
        userId: id,
        reason: 'api',
        actor: null,
        ipPrefix: clientIp(c),
      });
      if (!result.ok) {
        return json(
          {
            error: 'deletion_pending',
            message: 'Access was taken away; the deletion is retried.',
            deletion: result.deletionId,
          },
          202,
        );
      }
      await record(c, caller, 'admin.user_deleted', {});
      return json({ deleted: true });
    }),
  );

  // ---- Temporary users ------------------------------------------------------------------------

  const tempJson = (t: Awaited<ReturnType<typeof listTemporaryUsers>>[number]) => ({
    id: t.userId,
    email: t.email,
    label: t.label,
    purpose: t.purpose,
    status: t.status,
    second_factor_exempt: t.mfaExempt,
    captcha_exempt: t.captchaExempt,
    organizations: t.orgs,
    created_at: iso(t.createdAt),
    expires_at: iso(t.expiresAt),
    last_sign_in_at: iso(t.lastLoginAt),
  });

  app.get(
    '/api/v1/admin/temporary-users',
    route(staffCan.view, async (c) =>
      json({ data: (await listTemporaryUsers(c.env.DB)).map(tempJson), next_cursor: null }),
    ),
  );

  app.post(
    '/api/v1/admin/temporary-users',
    route(staffCan.manageUsers, async (c, caller) => {
      const b = await body(c);
      const purpose = typeof b.purpose === 'string' ? (b.purpose as TemporaryPurpose) : 'review';
      const made = await createTemporaryUser(c.env, deps.now(), {
        label: typeof b.label === 'string' ? b.label : '',
        purpose: PURPOSES.includes(purpose) ? purpose : 'other',
        days: typeof b.days === 'number' ? b.days : setting('temp_users.default_days') / 86_400,
        mfaExempt: b.second_factor_exempt !== false,
        captchaExempt: b.captcha_exempt === true,
        orgId: typeof b.organization === 'string' ? b.organization : null,
        createdBy: null,
      });
      if (!made.ok) return problem(400, made.reason, 'The temporary user couldn’t be made.');
      await record(c, caller, 'admin.temp_user_created', { target: made.userId });
      return json(
        {
          id: made.userId,
          email: made.email,
          password: made.password,
          expires_at: iso(made.expiresAt),
        },
        201,
      );
    }),
  );

  const temporaryTarget = async (c: AppContext) => {
    const id = c.req.param('id') ?? '';
    return (await isTemporary(c.env.DB, id))
      ? id
      : problem(404, 'not_found', 'No such temporary user.');
  };

  app.post(
    '/api/v1/admin/temporary-users/:id/password',
    route(staffCan.manageUsers, async (c, caller) => {
      const id = await temporaryTarget(c);
      if (id instanceof Response) return id;
      const password = await resetTemporaryPassword(c.env, deps.now(), id);
      await record(c, caller, 'admin.temp_user_password_reset', { target: id });
      return json({ id, password });
    }),
  );

  app.post(
    '/api/v1/admin/temporary-users/:id/extend',
    route(staffCan.manageUsers, async (c, caller) => {
      const id = await temporaryTarget(c);
      if (id instanceof Response) return id;
      const b = await body(c);
      const expiresAt = await extendTemporaryUser(
        c.env.DB,
        deps.now(),
        id,
        typeof b.days === 'number' ? b.days : 0,
      );
      if (expiresAt === null) return problem(400, 'invalid_days', 'Give `days` within the limit.');
      await record(c, caller, 'admin.temp_user_extended', { target: id });
      return json({ id, expires_at: iso(expiresAt) });
    }),
  );

  app.post(
    '/api/v1/admin/temporary-users/:id/delete',
    route(staffCan.manageUsers, async (c, caller) => {
      const id = await temporaryTarget(c);
      if (id instanceof Response) return id;
      const result = await deleteUser(c.env, deps.now(), {
        userId: id,
        reason: 'api',
        actor: null,
        ipPrefix: clientIp(c),
        notify: false,
      });
      if (!result.ok) return json({ error: 'deletion_pending', deletion: result.deletionId }, 202);
      await record(c, caller, 'admin.temp_user_deleted', {});
      return json({ deleted: true });
    }),
  );

  // ---- Sign-up and invitations ----------------------------------------------------------------

  app.get(
    '/api/v1/admin/signup',
    route(staffCan.view, async (c) => {
      const { results } = await c.env.DB.prepare(
        "SELECT id, value, added_by, created_at FROM allowlist WHERE kind = 'email' ORDER BY created_at",
      ).all<{ id: string; value: string; added_by: string | null; created_at: number }>();
      return json({
        mode: await signupMode(c.env),
        invitations: results.map((r) => ({
          id: r.id,
          email: r.value,
          added_by: r.added_by,
          created_at: iso(r.created_at),
        })),
      });
    }),
  );

  app.post(
    '/api/v1/admin/signup',
    route(staffCan.manageSignUp, async (c, caller) => {
      const b = await body(c);
      if (b.mode !== 'open' && b.mode !== 'invite') {
        return problem(400, 'invalid_mode', '`mode` is "open" or "invite".');
      }
      await setSignupMode(c.env.DB, deps.now(), b.mode);
      await record(c, caller, 'admin.signup_changed', { mode: b.mode });
      return json({ mode: b.mode });
    }),
  );

  app.post(
    '/api/v1/admin/signup/invitations',
    route(staffCan.manageSignUp, async (c, caller) => {
      const b = await body(c);
      const email = typeof b.email === 'string' ? normaliseEmail(b.email) : null;
      if (!email) return problem(400, 'invalid_email', 'Give a valid `email`.');
      const id = crypto.randomUUID();
      const result = await c.env.DB.prepare(
        `INSERT INTO allowlist (id, kind, value, added_by, created_at)
         VALUES (?, 'email', ?, 'api', ?) ON CONFLICT (kind, value) DO NOTHING`,
      )
        .bind(id, email, deps.now())
        .run();
      if (result.meta.changes === 0) return problem(409, 'duplicate', 'Already invited.');
      await record(c, caller, 'admin.invitation_added', {});
      return json({ id, email }, 201);
    }),
  );

  app.post(
    '/api/v1/admin/signup/invitations/:id/remove',
    route(staffCan.manageSignUp, async (c, caller) => {
      const result = await c.env.DB.prepare(
        "DELETE FROM allowlist WHERE id = ? AND kind = 'email' AND added_by <> 'pinned-on-first-sign-in'",
      )
        .bind(c.req.param('id'))
        .run();
      if (result.meta.changes === 0) return problem(404, 'not_found', 'No such invitation.');
      await record(c, caller, 'admin.invitation_removed', {});
      return json({ removed: true });
    }),
  );

  // ---- Organizations --------------------------------------------------------------------------

  interface OrgRow {
    id: string;
    name: string;
    status: string;
    kind: string;
    created_at: number;
    members: number;
    purge_after: number | null;
  }
  const ORG_SELECT = `SELECT o.id, o.name, o.status, o.kind, o.created_at, o.purge_after,
       (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id) AS members
     FROM organizations o`;
  const orgJson = (o: OrgRow) => ({
    id: o.id,
    name: o.name,
    status: o.status,
    kind: o.kind,
    members: o.members,
    deletion_scheduled_for: iso(o.purge_after),
    created_at: iso(o.created_at),
  });

  app.get(
    '/api/v1/admin/organizations',
    route(staffCan.view, async (c) => {
      const cursor = parseCursor(c.req.query('cursor'));
      const limit = limitOf(c.req.query('limit'));
      const { results } = await c.env.DB.prepare(
        `${ORG_SELECT}
         WHERE (?1 IS NULL OR o.created_at > ?1 OR (o.created_at = ?1 AND o.id > ?2))
         ORDER BY o.created_at, o.id LIMIT ?3`,
      )
        .bind(cursor?.at ?? null, cursor?.id ?? '', limit + 1)
        .all<OrgRow>();
      const page = results.slice(0, limit);
      const last = page.at(-1);
      return json({
        data: page.map(orgJson),
        next_cursor: results.length > limit && last ? cursorOf(last.created_at, last.id) : null,
      });
    }),
  );

  app.get(
    '/api/v1/admin/organizations/:id',
    route(staffCan.view, async (c) => {
      const row = await c.env.DB.prepare(`${ORG_SELECT} WHERE o.id = ?`)
        .bind(c.req.param('id'))
        .first<OrgRow>();
      if (!row) return problem(404, 'not_found', 'No such organization.');
      const { results: services } = await c.env.DB.prepare(
        'SELECT service, status FROM org_services WHERE org_id = ? ORDER BY service',
      )
        .bind(row.id)
        .all<{ service: string; status: string }>();
      return json({ ...orgJson(row), services });
    }),
  );

  const orgAction =
    (action: 'suspend' | 'reactivate' | 'delete' | 'restore') =>
    async (c: AppContext, caller: Caller) => {
      const id = c.req.param('id') ?? '';
      const org = await c.env.DB.prepare(
        'SELECT name, delete_requested_at FROM organizations WHERE id = ?',
      )
        .bind(id)
        .first<{ name: string; delete_requested_at: number | null }>();
      if (!org) return problem(404, 'not_found', 'No such organization.');
      const now = deps.now();
      if (org.delete_requested_at !== null && action !== 'restore') {
        return problem(
          409,
          'deleting',
          'The organization is scheduled for deletion: restore it first.',
        );
      }
      if (action === 'restore') {
        if (!(await restoreOrganization(c.env.DB, now, id))) {
          return problem(409, 'not_deleting', 'The organization isn’t scheduled for deletion.');
        }
        await record(c, caller, 'org.restored', { org: id });
        return json({ id, restored: true });
      }
      if (action === 'delete') {
        const scheduled = await scheduleOrganizationDeletion(c.env, now, {
          orgId: id,
          reason: 'api',
          actor: null,
          graceDays: setting('deletion.org_grace_days') / 86_400,
        });
        if (!scheduled.ok) return problem(409, scheduled.reason, 'Not deleted.');
        await record(c, caller, 'admin.org_deleted', { org: id });
        return json({
          id,
          deleted: scheduled.immediate,
          deletion_scheduled_for: scheduled.immediate ? null : iso(scheduled.purgeAfter),
        });
      }
      await c.env.DB.prepare('UPDATE organizations SET status = ?, updated_at = ? WHERE id = ?')
        .bind(action === 'suspend' ? 'suspended' : 'active', now, id)
        .run();
      await record(
        c,
        caller,
        action === 'suspend' ? 'admin.org_suspended' : 'admin.org_reactivated',
        { org: id },
      );
      return json({ id, status: action === 'suspend' ? 'suspended' : 'active' });
    };

  for (const action of ['suspend', 'reactivate', 'delete', 'restore'] as const) {
    app.post(
      `/api/v1/admin/organizations/:id/${action}`,
      route(staffCan.manageOrgs, orgAction(action)),
    );
  }

  // ---- Services, settings, deletions, log -----------------------------------------------------

  app.get(
    '/api/v1/admin/services',
    route(staffCan.view, async (c) => {
      const backlog = await eventBacklog(c.env.DB);
      return json({
        data: (await listServices(c.env.DB, true)).map((s) => ({
          id: s.id,
          name: s.name,
          resource: s.resource,
          enabled: s.enabled,
          scopes: s.scopes,
          organization_events: s.organizationEvents,
          directory: s.directory,
          account_events: s.events,
          account_events_pending: backlog.get(s.id)?.pending ?? 0,
          account_events_dead: backlog.get(s.id)?.dead ?? 0,
        })),
        next_cursor: null,
      });
    }),
  );

  // Mail delivery over the last week (DESIGN §4.55).
  app.get(
    '/api/v1/admin/mail',
    route(staffCan.view, async (c) => {
      const health = await mailHealth(c.env.DB, deps.now());
      return json({
        sent: health.sent,
        failed: health.failed,
        recent_failures: health.recentFailures,
        last_error: health.lastError,
        last_failed_at: iso(health.lastFailedAt),
        days: health.days,
      });
    }),
  );

  // Account events given up after two weeks go again (DESIGN §4.51).
  app.post(
    '/api/v1/admin/services/:id/events/retry',
    route(staffCan.manageApps, async (c, caller) => {
      const id = c.req.param('id') ?? '';
      if (!(await listServices(c.env.DB, true)).some((s) => s.id === id)) {
        return problem(404, 'not_found', 'No such service.');
      }
      await retryDeadEvents(c.env.DB, id, deps.now());
      await record(c, caller, 'admin.notices_retried', { service: id });
      return json({ id, retried: true });
    }),
  );

  for (const action of ['enable', 'disable'] as const) {
    app.post(
      `/api/v1/admin/services/:id/${action}`,
      route(staffCan.manageApps, async (c, caller) => {
        const id = c.req.param('id') ?? '';
        if (!(await setServiceEnabled(c.env.DB, deps.now(), id, action === 'enable'))) {
          return problem(404, 'not_found', 'No such service.');
        }
        await record(c, caller, 'admin.service_updated', {
          service: id,
          enabled: action === 'enable',
        });
        return json({ id, enabled: action === 'enable' });
      }),
    );
  }

  app.get(
    '/api/v1/admin/settings',
    route(staffCan.view, (c) =>
      Promise.resolve(
        json({
          data: [
            ...(Object.keys(ITEMS) as SettingKey[]).map((key) => ({
              key,
              group: ITEMS[key].group,
              unit: ITEMS[key].unit,
              value: settingValue(key),
              default: ITEMS[key].default,
              min: ITEMS[key].min,
              max: ITEMS[key].max,
            })),
            ...(Object.keys(TEXT_ITEMS) as (keyof typeof TEXT_ITEMS)[]).map((key) => ({
              key,
              group: TEXT_ITEMS[key].group,
              unit: TEXT_ITEMS[key].kind,
              value: settingText(key, c.env),
              default: TEXT_ITEMS[key].default,
            })),
          ],
          next_cursor: null,
        }),
      ),
    ),
  );

  app.get(
    '/api/v1/admin/deletions',
    route(staffCan.view, async (c) => {
      const state = c.req.query('state') ?? null;
      const kind = c.req.query('kind') ?? null;
      const rows = await listDeletions(c.env.DB, { state, kind }, limitOf(c.req.query('limit')));
      return json({
        data: rows.map((d) => ({
          id: d.id,
          kind: d.kind,
          subject: d.kind === 'user' ? (d.state === 'done' ? null : d.subjectId) : d.subjectId,
          name: d.subjectLabel,
          reason: d.reason,
          state: d.state,
          step: d.step,
          attempts: d.attempts,
          last_error: d.lastError,
          requested_at: iso(d.requestedAt),
          purge_after: iso(d.purgeAfter),
          finished_at: iso(d.finishedAt),
        })),
        next_cursor: null,
      });
    }),
  );

  app.post(
    '/api/v1/admin/deletions/:id/retry',
    route(staffCan.manageOrgs, async (c, caller) => {
      const id = c.req.param('id') ?? '';
      if (!(await retryDeletion(c.env.DB, id))) {
        return problem(409, 'not_failed', 'Only a deletion that stopped can be tried again.');
      }
      await record(c, caller, 'admin.deletion_retried', { deletion: id });
      return json({ id, retried: true });
    }),
  );

  // The security log, oldest first: everything, as /admin/log shows it.
  app.get(
    '/api/v1/admin/audit',
    route(staffCan.view, async (c) => {
      const cursor = parseCursor(c.req.query('cursor'));
      const sinceRaw = c.req.query('since');
      const since = sinceRaw ? Math.floor(Date.parse(sinceRaw) / 1000) : null;
      if (sinceRaw && !Number.isFinite(since)) {
        return problem(400, 'invalid_since', '`since` is an ISO 8601 time.');
      }
      const limit = limitOf(c.req.query('limit'));
      const { results } = await c.env.DB.prepare(
        `SELECT id, at, event, actor_user_id, client_id, ip_prefix, detail FROM audit_events
         WHERE (?1 IS NULL OR at >= ?1)
           AND (?2 IS NULL OR at > ?2 OR (at = ?2 AND id > ?3))
         ORDER BY at, id LIMIT ?4`,
      )
        .bind(since, cursor?.at ?? null, cursor?.id ?? '', limit + 1)
        .all<{
          id: string;
          at: number;
          event: string;
          actor_user_id: string | null;
          client_id: string | null;
          ip_prefix: string | null;
          detail: string | null;
        }>();
      const page = results.slice(0, limit);
      const last = page.at(-1);
      return json({
        data: page.map((e) => ({
          id: e.id,
          time: iso(e.at),
          event: e.event,
          actor: e.actor_user_id,
          client_id: e.client_id,
          ip_prefix: e.ip_prefix,
          detail: e.detail ? (JSON.parse(e.detail) as unknown) : null,
        })),
        next_cursor: last ? cursorOf(last.at, last.id) : (c.req.query('cursor') ?? null),
      });
    }),
  );
}
