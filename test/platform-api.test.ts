import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { OPERATIONS } from '../src/openapi';
import { setOAuthClock } from '../src/oauth';
import { createApiKey } from '../src/org-api';
import { createOrganization } from '../src/orgs';
import { createPlatformKey } from '../src/platform-api';
import { NOW, call, count, freshIp, resetDatabase, testJwks } from './helpers';

/** DESIGN §4.49: the platform API, the organization API's additions, OpenAPI. */

let app: ReturnType<typeof createApp>;
let now: number;
const mailer = { send: () => Promise.resolve({ messageId: 'm' }) };

async function api(
  path: string,
  key: string,
  init: { method?: string; body?: unknown; headers?: Record<string, string> } = {},
) {
  const response = await call(app, path, {
    method: init.method ?? 'GET',
    headers: {
      Authorization: `Bearer ${key}`,
      ...(init.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers ?? {}),
    },
    ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    ip: freshIp(),
    vars: { MAILER: mailer },
  });
  return {
    status: response.status,
    body: await response.json<Record<string, unknown>>(),
    response,
  };
}

async function user(id: string, email: string) {
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO users (id, status, display_name, primary_email, created_at, updated_at)
       VALUES (?, 'active', ?, ?, ?, ?)`,
    ).bind(id, id, email, now, now),
    env.DB.prepare(
      `INSERT INTO identities (id, user_id, provider, subject, email, email_verified, created_at, last_login_at)
       VALUES (?, ?, 'email', ?, ?, 1, ?, ?)`,
    ).bind(`i-${id}`, id, email, email, now, now),
  ]);
}

beforeEach(async () => {
  now = NOW;
  setOAuthClock(() => now);
  await resetDatabase();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM platform_api_keys'),
    env.DB.prepare('DELETE FROM api_idempotency'),
    env.DB.prepare('DELETE FROM staff'),
  ]);
  app = createApp({
    fetch: () => Promise.reject(new Error('x')),
    googleJwks: testJwks,
    now: () => now,
  });
});

describe('the platform API', () => {
  it('needs a valid key, and does only what the key’s role may', async () => {
    expect((await api('/api/v1/admin/users', 'nope')).status).toBe(401);
    const support = await createPlatformKey(env.DB, now, {
      name: 'desk',
      role: 'support',
      days: null,
      createdBy: 'x',
    });
    await user('u1', 'ada@example.com');
    const list = await api('/api/v1/admin/users?q=ada', support?.key ?? '');
    expect(list.status).toBe(200);
    expect(list.body.data).toMatchObject([
      { id: 'u1', email: 'ada@example.com', temporary: false },
    ]);
    // Support may sign people out, not suspend them.
    expect(
      (await api('/api/v1/admin/users/u1/sign-out', support?.key ?? '', { method: 'POST' })).status,
    ).toBe(200);
    expect(
      (await api('/api/v1/admin/users/u1/suspend', support?.key ?? '', { method: 'POST' })).status,
    ).toBe(403);
    expect(
      await count(
        'audit_events',
        "event = 'admin.user_signed_out' AND json_extract(detail, '$.via') = 'platform_api'",
      ),
    ).toBe(1);
  });

  it('never acts on staff, and expires', async () => {
    const admin = await createPlatformKey(env.DB, now, {
      name: 'ops',
      role: 'admin',
      days: 1,
      createdBy: 'x',
    });
    await user('s1', 'staff@example.com');
    await env.DB.prepare(
      "INSERT INTO staff (user_id, role, granted_by, granted_at) VALUES ('s1', 'admin', NULL, 0)",
    ).run();
    expect(
      (await api('/api/v1/admin/users/s1/suspend', admin?.key ?? '', { method: 'POST' })).status,
    ).toBe(403);
    now += 2 * 86_400;
    expect((await api('/api/v1/admin/users', admin?.key ?? '')).status).toBe(401);
  });

  it('makes temporary users, answers a repeat with the same answer, and pages lists', async () => {
    const admin = await createPlatformKey(env.DB, now, {
      name: 'ops',
      role: 'admin',
      days: null,
      createdBy: 'x',
    });
    const key = admin?.key ?? '';
    const make = () =>
      api('/api/v1/admin/temporary-users', key, {
        method: 'POST',
        body: { label: 'Review', purpose: 'review', days: 7 },
        headers: { 'Idempotency-Key': 'once-1' },
      });
    const first = await make();
    expect(first.status).toBe(201);
    expect(first.body.email).toMatch(/^review-[a-z]+-\d{2}@2earl\.com$/);
    const again = await make();
    expect(again.body).toEqual(first.body);
    expect(again.response.headers.get('Idempotent-Replayed')).toBe('true');
    expect(await count('temporary_users')).toBe(1);

    for (let i = 0; i < 3; i++) await user(`p${String(i)}`, `p${String(i)}@example.com`);
    const page1 = await api('/api/v1/admin/users?limit=2', key);
    expect((page1.body.data as unknown[]).length).toBe(2);
    const page2 = await api(
      `/api/v1/admin/users?limit=2&cursor=${String(page1.body.next_cursor)}`,
      key,
    );
    expect((page2.body.data as unknown[]).length).toBe(2);
    expect(page2.body.next_cursor).toBeNull();
  });

  it('deletes and restores organizations like the pages', async () => {
    const admin = await createPlatformKey(env.DB, now, {
      name: 'ops',
      role: 'admin',
      days: null,
      createdBy: 'x',
    });
    await user('o1', 'owner@example.com');
    const orgId = (await createOrganization(env.DB, now, 'o1', 'Acme Bank')) ?? '';
    const deleted = await api(`/api/v1/admin/organizations/${orgId}/delete`, admin?.key ?? '', {
      method: 'POST',
    });
    expect(deleted.body).toMatchObject({ id: orgId, deleted: false });
    expect(
      (
        await api(`/api/v1/admin/organizations/${orgId}/suspend`, admin?.key ?? '', {
          method: 'POST',
        })
      ).status,
    ).toBe(409);
    expect(
      (
        await api(`/api/v1/admin/organizations/${orgId}/restore`, admin?.key ?? '', {
          method: 'POST',
        })
      ).status,
    ).toBe(200);
    expect(await count('organizations', "status = 'active'")).toBe(1);
  });
});

describe('the organization API’s additions', () => {
  it('describes the organization and manages invitations', async () => {
    await user('o1', 'owner@example.com');
    const orgId = (await createOrganization(env.DB, now, 'o1', 'Acme Bank')) ?? '';
    const made = await createApiKey(env.DB, now, orgId, {
      name: 'sync',
      access: 'write',
      createdBy: 'o1',
    });
    const key = made?.key ?? '';
    expect((await api('/api/v1/organization', key)).body).toMatchObject({
      id: orgId,
      name: 'Acme Bank',
    });
    const invited = await api('/api/v1/invitations', key, {
      method: 'POST',
      body: { email: 'new@example.com', role: 'member' },
    });
    expect(invited.status).toBe(201);
    const list = await api('/api/v1/invitations', key);
    expect(list.body.data).toMatchObject([{ email: 'new@example.com', role: 'member' }]);
    const id = String(invited.body.id);
    expect((await api(`/api/v1/invitations/${id}/revoke`, key, { method: 'POST' })).status).toBe(
      200,
    );
    expect(await count('org_invitations')).toBe(0);
  });
});

describe('OpenAPI', () => {
  it('describes every /api/v1 route the app has', async () => {
    const described = new Set(
      OPERATIONS.map((o) => `${o.method.toUpperCase()} ${o.path.replace(/\{(\w+)\}/g, ':$1')}`),
    );
    const registered = app.routes
      .filter((r) => r.path.startsWith('/api/v1/') && r.path !== '/api/v1/*')
      .map((r) => `${r.method} ${r.path}`);
    const missing = [...new Set(registered)].filter((r) => !described.has(r));
    expect(missing).toEqual([]);
    const response = await call(app, '/docs/openapi.json', { ip: freshIp() });
    const doc = await response.json<{ openapi: string; paths: Record<string, unknown> }>();
    expect(doc.openapi).toBe('3.1.0');
    expect(Object.keys(doc.paths)).toContain('/api/v1/admin/users/{id}/delete');
  });
});
