import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { collectMissing } from '../src/i18n';
import { setOAuthClock } from '../src/oauth';
import { totpCode, totpStep } from '../src/totp';
import { enrolInApps } from './enrol';
import { FakeGoogle, NOW, ORIGIN, call, freshIp, resetDatabase, signIn, testJwks } from './helpers';

/** DESIGN §4.31: the admin and organization pages are in Turkish too. */

const FORM = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Origin: ORIGIN,
  'Sec-Fetch-Site': 'same-origin',
};

describe('account, admin and organization pages in Turkish', () => {
  it('have every sentence', async () => {
    setOAuthClock(() => NOW);
    await resetDatabase();
    const google = new FakeGoogle();
    const app = createApp({ fetch: google.fetch, googleJwks: testJwks, now: () => NOW });
    const { session } = await signIn(app, google);
    const cookies = { '__Host-session': session ?? '', '__Host-lang': 'tr' };
    const get = (path: string) => call(app, path, { cookies, ip: freshIp() });
    const post = (path: string, body: Record<string, string>) =>
      call(app, path, {
        method: 'POST',
        headers: FORM,
        body: new URLSearchParams(body),
        cookies,
        ip: freshIp(),
      });
    // A second factor: admin pages need one.
    const setup = await (await get('/account/security/totp')).text();
    const secret = (/<code class="secret">([A-Z2-7 ]+)<\/code>/.exec(setup)?.[1] ?? '').replace(
      / /g,
      '',
    );
    await post('/account/security/totp', { code: await totpCode(secret, totpStep(NOW)) });
    const created = await post('/orgs', { name: 'Acme Bank' });
    const orgId = /\/orgs\/([^?/]+)/.exec(created.headers.get('Location') ?? '')?.[1] ?? '';
    await enrolInApps(orgId);
    await post('/admin/orgs', { action: 'team_create', service: 'kyc' });
    const team =
      (
        await env.DB.prepare("SELECT id FROM organizations WHERE kind = 'internal'").first<{
          id: string;
        }>()
      )?.id ?? '';

    const ownerId =
      (await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>())?.id ?? '';
    // Services the account used, shown on its admin page.
    await env.DB.prepare(
      `INSERT INTO service_people (service_id, user_id, first_at, last_at)
       VALUES ('meyl', ?1, 1000, 1000), ('promptshare', ?1, 1000, 90000)`,
    )
      .bind(ownerId)
      .run();
    const missing = collectMissing();
    // A temporary user (DESIGN §4.47): the answer shows its address and password once.
    const madeTemporary = await post('/admin/temporary', {
      action: 'create',
      label: 'OpenAI review',
      purpose: 'review',
      days: '14',
      mfa_exempt: '1',
    });
    expect(madeTemporary.status).toBe(200);
    expect(await madeTemporary.text()).toMatch(/openai-review-[a-z]+-\d{2}@2earl\.com/);
    for (const path of [
      '/account',
      '/account/security',
      '/account/sessions',
      '/account/apps',
      '/account/data',
      '/account/orgs',
      '/account/guide',
      '/admin/guide',
      '/admin/sign-in',
      '/login/sso',
      '/admin',
      '/admin/users',
      `/admin/users/${ownerId}`,
      '/admin/orgs',
      `/admin/orgs/${orgId}`,
      `/admin/orgs/${team}`,
      '/admin/invitations',
      '/admin/apps',
      '/admin/services',
      '/admin/services/kyc/people',
      '/admin/services/promptshare/people',
      '/admin/settings',
      '/admin/deletions',
      '/admin/temporary',
      '/admin/api-keys',
      '/admin/log',
      '/admin/team',
      `/orgs/${orgId}`,
      `/orgs/${orgId}/access`,
      `/orgs/${team}/access`,
      `/orgs/${orgId}/settings`,
      `/orgs/${orgId}/activity`,
    ]) {
      const response = await get(path);
      expect(response.status, path).toBeLessThan(400);
    }
    // Names and addresses from the test data are the person's own words, not ours.
    const ours = [...missing].filter(
      (m) =>
        !['Acme Bank', 'Acme Bank · 2earl', 'Owner Example', 'OpenAI review'].includes(m) &&
        !/@2earl\.com$/.test(m),
    );
    expect(ours).toEqual([]);
  });
});
