import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { deliverAccountEvents, eventBacklog, retryDeadEvents } from '../src/account-events';
import { audit } from '../src/audit';
import { hmacHex } from '../src/crypto';
import { deleteUser } from '../src/deletion';
import { DEAD_AFTER_SECONDS, rotateWebhookSecret } from '../src/deletion-notices';
import { setOAuthClock } from '../src/oauth';
import { createOrganization } from '../src/orgs';
import { ensureCatalog, listServices, upsertService } from '../src/service-registry';
import { FakeGoogle, NOW, count, makeApp, resetDatabase, signIn } from './helpers';

/** DESIGN §4.51: account events to the services that subscribed to them. */

let userId: string;
let orgId: string;

async function register(id: string, events: ('user' | 'membership' | 'organization')[]) {
  await upsertService(
    env.DB,
    NOW,
    {
      id,
      name: id,
      resource: `https://${id}.example`,
      scopes: { [`${id}:account`]: `Sign in to ${id}` },
      deletionWebhookUrl: `https://${id}.example/hooks/login`,
      events,
    },
    null,
  );
  await ensureCatalog(env.DB);
  return (await rotateWebhookSecret(env, id)) ?? '';
}

function recorder(status = 200) {
  const requests: Request[] = [];
  const fetcher = (input: RequestInfo | URL, init?: RequestInit) => {
    requests.push(new Request(input, init));
    return Promise.resolve(new Response('ok', { status }));
  };
  return { requests, fetcher };
}

beforeEach(async () => {
  setOAuthClock(() => NOW);
  await resetDatabase();
  // Services an earlier test registered would hear this test's sign-in.
  await env.DB.exec("DELETE FROM registered_services WHERE id IN ('billing', 'crm')");
  await ensureCatalog(env.DB);
  const google = new FakeGoogle();
  await signIn(makeApp(google), google);
  userId = (await env.DB.prepare('SELECT id FROM users').first<{ id: string }>())?.id ?? '';
  orgId = (await createOrganization(env.DB, NOW, userId, 'Acme')) ?? '';
});

describe('account events', () => {
  it('reach a subscribed service the organization uses, signed and carrying IDs only', async () => {
    const secret = await register('billing', ['membership', 'organization']);
    await register('crm', ['organization']);
    // Acme uses Billing, not CRM.
    await env.DB.prepare(
      `INSERT INTO org_services (org_id, service, status, enrolled_by, enrolled_at, updated_at)
       VALUES (?, 'billing', 'active', NULL, ?, ?)`,
    )
      .bind(orgId, NOW, NOW)
      .run();

    await audit(env.DB, NOW, 'org.joined', {
      actorUserId: userId,
      detail: { org: orgId, role: 'admin' },
    });
    await audit(env.DB, NOW, 'org.renamed', { actorUserId: userId, detail: { org: orgId } });
    // Not an account event.
    await audit(env.DB, NOW, 'org.invited', { detail: { org: orgId } });

    expect(await count('account_events', "service = 'billing'")).toBe(2);
    expect(await count('account_events', "service = 'crm'")).toBe(0);

    const { requests, fetcher } = recorder();
    const result = await deliverAccountEvents(env, NOW, fetcher);
    expect(result).toEqual({ delivered: 2, failed: 0 });
    expect(await count('account_events')).toBe(0);

    const bodies = await Promise.all(requests.map(async (r) => [r, await r.text()] as const));
    const types = bodies.map(([, body]) => (JSON.parse(body) as { type: string }).type).sort();
    expect(types).toEqual(['membership.added', 'organization.updated']);
    for (const [request, body] of bodies) {
      expect(request.url).toBe('https://billing.example/hooks/login');
      const [t, v1] = (request.headers.get('X-2earl-Signature') ?? '')
        .split(',')
        .map((part) => part.split('=')[1]);
      expect(v1).toBe(await hmacHex(secret, `${String(t)}.${body}`));
      const event = JSON.parse(body) as { data: Record<string, string>; service: string };
      expect(event.service).toBe('billing');
      // IDs and roles only: no names, no addresses.
      expect(body).not.toContain('Acme');
      expect(body).not.toContain('@');
      for (const key of Object.keys(event.data)) {
        expect(['organization', 'user', 'role']).toContain(key);
      }
    }
    const joined = bodies.find(([, body]) => body.includes('membership.added'))?.[1] ?? '';
    expect(JSON.parse(joined)).toMatchObject({
      type: 'membership.added',
      data: { organization: orgId, user: userId, role: 'admin' },
    });
  });

  it('about accounts go to every service subscribed to them', async () => {
    await register('billing', ['user']);
    await register('crm', ['organization']);
    await audit(env.DB, NOW, 'admin.user_suspended', { detail: { target: userId } });
    expect(await count('account_events', "service = 'billing'")).toBe(1);
    expect(await count('account_events', "service = 'crm'")).toBe(0);
    const row = await env.DB.prepare('SELECT payload FROM account_events').first<{
      payload: string;
    }>();
    expect(JSON.parse(row?.payload ?? '{}')).toMatchObject({
      type: 'user.suspended',
      data: { user: userId, by: 'staff' },
    });
  });

  it('tell a service it was turned on for an organization it did not serve before', async () => {
    await register('crm', ['organization']);
    await audit(env.DB, NOW, 'admin.org_app_enrolled', {
      detail: { org: orgId, service: 'crm' },
    });
    expect(
      await count('account_events', "service = 'crm' AND event = 'organization.service_enabled'"),
    ).toBe(1);
  });

  it('back off, are given up after two weeks, and can be sent again', async () => {
    await register('billing', ['user']);
    await audit(env.DB, NOW, 'admin.user_suspended', { detail: { target: userId } });
    const { fetcher } = recorder(503);

    expect(await deliverAccountEvents(env, NOW, fetcher)).toEqual({ delivered: 0, failed: 1 });
    const waiting = await env.DB.prepare(
      'SELECT attempts, next_attempt_at, last_error, state FROM account_events',
    ).first<{ attempts: number; next_attempt_at: number; last_error: string; state: string }>();
    expect(waiting).toMatchObject({
      attempts: 1,
      last_error: 'webhook_http_503',
      state: 'pending',
    });
    expect(waiting?.next_attempt_at).toBeGreaterThan(NOW);
    // Not due yet: not tried.
    expect(await deliverAccountEvents(env, NOW, fetcher)).toEqual({ delivered: 0, failed: 0 });

    const later = NOW + DEAD_AFTER_SECONDS;
    await deliverAccountEvents(env, later, fetcher);
    expect(await count('account_events', "state = 'dead'")).toBe(1);
    expect((await eventBacklog(env.DB)).get('billing')).toEqual({
      pending: 0,
      dead: 1,
      lastError: 'webhook_http_503',
    });

    await retryDeadEvents(env.DB, 'billing', later);
    expect(await count('account_events', "state = 'pending'")).toBe(1);
    expect(await deliverAccountEvents(env, later, recorder().fetcher)).toEqual({
      delivered: 1,
      failed: 0,
    });
  });

  it('naming an account are dropped when the account is deleted', async () => {
    await register('billing', ['user']);
    await audit(env.DB, NOW, 'admin.user_suspended', { detail: { target: userId } });
    expect(await count('account_events')).toBe(1);
    const result = await deleteUser(env, NOW, {
      userId,
      reason: 'staff',
      actor: 'staff-member',
      ipPrefix: null,
      notify: false,
    });
    expect(result.ok).toBe(true);
    expect(await count('account_events', "event = 'user.suspended'")).toBe(0);
  });

  it('subscriptions are kept when a service is saved without them', async () => {
    await register('billing', ['user', 'organization']);
    await upsertService(
      env.DB,
      NOW,
      {
        id: 'billing',
        name: 'Billing',
        resource: 'https://billing.example',
        scopes: { 'billing:account': 'Sign in to billing' },
      },
      null,
    );
    const billing = (await listServices(env.DB, true)).find((s) => s.id === 'billing');
    expect(billing?.events).toEqual(['user', 'organization']);
  });
});
