import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { setOAuthClock } from '../src/oauth';
import { deliverStreams, saveStream, sendTest, streamUrl } from '../src/org-audit';
import { policyFor } from '../src/org-policy';
import { totpCode, totpStep } from '../src/totp';
import { FakeGoogle, NOW, ORIGIN, call, freshIp, resetDatabase, signIn, testJwks } from './helpers';

const FORM = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Origin: ORIGIN,
  'Sec-Fetch-Site': 'same-origin',
};

let app: ReturnType<typeof createApp>;
let google: FakeGoogle;
let ownerSession: string;
let orgId: string;

beforeEach(async () => {
  setOAuthClock(() => NOW);
  await resetDatabase();
  google = new FakeGoogle();
  app = createApp({ fetch: google.fetch, googleJwks: testJwks, now: () => NOW });
  ownerSession = (await signIn(app, google)).session ?? '';
  const created = await call(app, '/orgs', {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams({ name: 'Acme Corp' }),
    cookies: { '__Host-session': ownerSession },
    ip: freshIp(),
  });
  orgId = /\/orgs\/([^?/]+)/.exec(created.headers.get('Location') ?? '')?.[1] ?? '';
  // Enrol TOTP for owner so ownerChange + changeCheck pass.
  const totpPage = await (
    await call(app, '/account/security/totp', {
      cookies: { '__Host-session': ownerSession },
      ip: freshIp(),
    })
  ).text();
  const secret = (/<code class="secret">([A-Z2-7 ]+)<\/code>/.exec(totpPage)?.[1] ?? '').replace(
    / /g,
    '',
  );
  await call(app, '/account/security/totp', {
    method: 'POST',
    headers: FORM,
    body: new URLSearchParams({ code: await totpCode(secret, totpStep(NOW)) }),
    cookies: { '__Host-session': ownerSession },
    ip: freshIp(),
  });
});

describe('org-created @2earl.com login accounts', () => {
  it('creates a managed @2earl.com account, reveals password once, allows sign-in, and applies org security rules without SSO/domain', async () => {
    const res = await call(app, `/orgs/${orgId}/accounts/create`, {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        username: 'ali.yilmaz',
        display_name: 'Ali Yılmaz',
        role: 'member',
        require_change: '1',
      }),
      cookies: { '__Host-session': ownerSession },
      ip: freshIp(),
    });
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('ali.yilmaz@2earl.com');
    const password = /<code id="org-new-pass"[^>]*>([^<]+)<\/code>/.exec(html)?.[1] ?? '';
    expect(password.length).toBeGreaterThanOrEqual(20);

    // Reserved and duplicate usernames are rejected.
    const dup = await call(app, `/orgs/${orgId}/accounts/create`, {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({ username: 'ali.yilmaz', role: 'member' }),
      cookies: { '__Host-session': ownerSession },
      ip: freshIp(),
    });
    expect(dup.status).toBe(409);

    const reserved = await call(app, `/orgs/${orgId}/accounts/create`, {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({ username: 'admin', role: 'member' }),
      cookies: { '__Host-session': ownerSession },
      ip: freshIp(),
    });
    expect(reserved.status).toBe(400);

    // Owner configures Security rules WITHOUT any custom domain or SSO.
    const dirHtml = await (
      await call(app, `/orgs/${orgId}/directory`, {
        cookies: { '__Host-session': ownerSession },
        ip: freshIp(),
      })
    ).text();
    expect(dirHtml).not.toContain('<fieldset class="locked" disabled>');

    const savePolicyRes = await call(app, `/orgs/${orgId}/policy`, {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        require_factor: '1',
        methods: 'password',
        session_hours: '8',
      }),
      cookies: { '__Host-session': ownerSession },
      ip: freshIp(),
    });
    expect(savePolicyRes.status).toBe(303);

    const userRow = await env.DB.prepare(
      "SELECT id, managed_by FROM users WHERE primary_email = 'ali.yilmaz@2earl.com'",
    ).first<{ id: string; managed_by: string | null }>();
    expect(userRow?.managed_by).toBe(orgId);
    const policy = await policyFor(env.DB, userRow?.id ?? '');
    expect(policy?.requireFactor).toBe(true);
    expect(policy?.sessionHours).toBe(8);

    // User can sign in with {username}@2earl.com and the generated password, and is sent to change password.
    const loginRes = await call(app, '/login/password', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({
        email: 'ali.yilmaz@2earl.com',
        password,
      }),
      ip: freshIp(),
    });
    expect(loginRes.status).toBe(303);
    expect(loginRes.headers.get('Location')).toContain('/account/security/password?must_change=1');
  });

  it('serves a CSV template for bulk invitations', async () => {
    const res = await call(app, `/orgs/${orgId}/invitations/template.csv`, {
      cookies: { '__Host-session': ownerSession },
      ip: freshIp(),
    });
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toContain('text/csv');
    expect(await res.text()).toContain('email,role');
  });
});

describe('audit stream security & flexibility', () => {
  it('blocks private/local URLs (SSRF) and supports encrypted custom auth header + event category filtering', async () => {
    expect(streamUrl('https://127.0.0.1/hook')).toBeNull();
    expect(streamUrl('https://localhost/hook')).toBeNull();
    expect(streamUrl('https://169.254.169.254/latest/meta-data')).toBeNull();
    expect(streamUrl('https://10.0.0.5/siem')).toBeNull();
    expect(streamUrl('https://192.168.1.10/siem')).toBeNull();
    expect(streamUrl('https://[::1]/siem')).toBeNull();
    expect(streamUrl('https://siem.example.com/2earl')).toBe('https://siem.example.com/2earl');

    await saveStream(env, NOW - 100, orgId, {
      url: 'https://siem.example.com/2earl',
      enabled: true,
      rotate: false,
      authHeaderName: 'Authorization',
      authHeaderValue: 'Splunk secret-token-123',
      eventFilter: ['iam'],
    });

    const receivedHeaders: Record<string, string>[] = [];
    const receivedBodies: unknown[] = [];
    const mockFetch: typeof fetch = (_input, init) => {
      receivedHeaders.push((init?.headers as Record<string, string> | undefined) ?? {});
      const rawBody = typeof init?.body === 'string' ? init.body : '{}';
      receivedBodies.push(JSON.parse(rawBody));
      return Promise.resolve(new Response('ok', { status: 200 }));
    };

    const testStatus = await sendTest(env, mockFetch, NOW, orgId);
    expect(testStatus).toBe('200');
    expect(receivedHeaders[0]?.['Authorization']).toBe('Splunk secret-token-123');
    expect(receivedHeaders[0]?.['X-2earl-Org']).toBe(orgId);
    expect(receivedHeaders[0]?.['X-2earl-Timestamp']).toBe(String(NOW));

    // Only `iam.*` events should be delivered when eventFilter = ['iam']; `org.*` events advance cursor without delivery.
    await env.DB.prepare(
      `INSERT INTO audit_events (id, at, event, detail) VALUES ('ev_org', ?, 'org.renamed', ?), ('ev_iam', ?, 'iam.policy_created', ?)`,
    )
      .bind(NOW - 20, JSON.stringify({ org: orgId }), NOW - 10, JSON.stringify({ org: orgId }))
      .run();

    const delivery = await deliverStreams(env, mockFetch, NOW);
    expect(delivery.delivered).toBe(1);
    const lastBatch = receivedBodies[receivedBodies.length - 1] as { events: { event: string }[] };
    expect(lastBatch.events).toHaveLength(1);
    expect(lastBatch.events[0]?.event).toBe('iam.policy_created');
  });
});
