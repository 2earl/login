import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  ITEMS,
  loadConfig,
  resetSetting,
  saveSetting,
  setting,
  settingIsSet,
  settingValue,
  type SettingKey,
} from '../src/config';
import { mfaRequired } from '../src/mfa';
import { createOrganization } from '../src/orgs';
import { createServiceAccount } from '../src/service-accounts';
import { enrolInApps } from './enrol';
import { RES } from './resources';
import {
  FakeGoogle,
  NOW,
  ORIGIN,
  call,
  count,
  envOverride,
  makeApp,
  resetDatabase,
  signIn,
} from './helpers';
import { totpCode, totpStep } from '../src/totp';

beforeEach(async () => {
  await resetDatabase();
  await env.DB.prepare("DELETE FROM settings WHERE key LIKE 'config.%'").run();
  await loadConfig(env.DB);
});

/** DESIGN §4.39: limits and lifetimes are settings with defaults and bounds. */
describe('configuration', () => {
  it('keeps every default within its own bounds, and the defaults the code had', () => {
    for (const [key, item] of Object.entries(ITEMS)) {
      expect(item.default, key).toBeGreaterThanOrEqual(item.min);
      expect(item.default, key).toBeLessThanOrEqual(item.max);
      expect(Number.isInteger(item.default), key).toBe(true);
    }
    // Durations reach code in seconds; counts as they are.
    expect(setting('sessions.idle_hours')).toBe(12 * 60 * 60);
    expect(setting('sessions.absolute_days')).toBe(7 * 24 * 60 * 60);
    expect(setting('signin.email_code_minutes')).toBe(10 * 60);
    expect(setting('mfa.lockout_minutes')).toBe(15 * 60);
    expect(setting('orgs.invitation_days')).toBe(7 * 24 * 60 * 60);
    expect(setting('machines.max_service_accounts')).toBe(20);
    expect(setting('access.max_assignments')).toBe(5000);
  });

  it('saves a value within bounds, refuses others, and goes back to the default', async () => {
    expect(await saveSetting(env.DB, NOW, 'orgs.max_seats', '25')).toEqual({
      ok: true,
      changed: true,
    });
    expect(setting('orgs.max_seats')).toBe(25);
    expect(settingIsSet('orgs.max_seats')).toBe(true);
    // Another isolate sees it once it reads the table.
    await loadConfig(env.DB);
    expect(setting('orgs.max_seats')).toBe(25);
    expect(await saveSetting(env.DB, NOW, 'orgs.max_seats', '25')).toEqual({
      ok: true,
      changed: false,
    });

    for (const bad of ['0', '100001', '-1', '2.5', 'ten', '', '1e3']) {
      expect(await saveSetting(env.DB, NOW, 'orgs.max_seats', bad), bad).toEqual({
        ok: false,
        reason: 'invalid',
      });
    }
    expect(await saveSetting(env.DB, NOW, 'orgs.nope', '1')).toEqual({
      ok: false,
      reason: 'unknown',
    });
    expect(setting('orgs.max_seats')).toBe(25);

    // Saving the default removes the row; so does a reset.
    expect(await saveSetting(env.DB, NOW, 'orgs.max_seats', '1000')).toEqual({
      ok: true,
      changed: true,
    });
    expect(await count('settings', "key = 'config.orgs.max_seats'")).toBe(0);
    await saveSetting(env.DB, NOW, 'orgs.max_seats', '30');
    expect(await resetSetting(env.DB, 'orgs.max_seats')).toBe(true);
    expect(settingValue('orgs.max_seats')).toBe(1000);
  });

  it('ignores a stored value that no longer fits, instead of failing', async () => {
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO settings (key, value, updated_at) VALUES ('config.orgs.max_seats', '999999999', 0)",
      ),
      env.DB.prepare(
        "INSERT INTO settings (key, value, updated_at) VALUES ('config.gone.setting', '5', 0)",
      ),
      env.DB.prepare(
        "INSERT INTO settings (key, value, updated_at) VALUES ('config.orgs.max_domains', 'x', 0)",
      ),
    ]);
    await loadConfig(env.DB);
    expect(setting('orgs.max_seats')).toBe(1000);
    expect(setting('orgs.max_domains')).toBe(10);
  });

  it('applies a changed limit where the code enforces it', async () => {
    const google = new FakeGoogle();
    await signIn(makeApp(google), google);
    const userId =
      (await env.DB.prepare('SELECT id FROM users LIMIT 1').first<{ id: string }>())?.id ?? '';
    const orgId = (await createOrganization(env.DB, NOW, userId, 'Acme Bank')) ?? '';
    await enrolInApps(orgId);
    await saveSetting(env.DB, NOW, 'machines.max_service_accounts', '1');
    const make = (name: string) =>
      createServiceAccount(env, NOW, {
        orgId,
        name,
        resource: RES.KYC_RESOURCE,
        scopes: ['kyc:sessions.read'],
        credential: { kind: 'secret' },
        createdBy: userId,
      });
    expect((await make('first')).ok).toBe(true);
    expect(await make('second')).toEqual({ ok: false, reason: 'too_many' });
    await saveSetting(env.DB, NOW, 'machines.max_service_accounts', '2');
    expect((await make('second')).ok).toBe(true);
  });

  it('lets the owner’s choice for the second factor win over the Worker’s variable', async () => {
    const on = envOverride({ MFA_REQUIRED: 'true' });
    const off = envOverride({ MFA_REQUIRED: 'false' });
    expect([mfaRequired(on), mfaRequired(off)]).toEqual([true, false]);
    await saveSetting(env.DB, NOW, 'mfa.required', '0');
    expect([mfaRequired(on), mfaRequired(off)]).toEqual([false, false]);
    await saveSetting(env.DB, NOW, 'mfa.required', '1');
    expect([mfaRequired(on), mfaRequired(off)]).toEqual([true, true]);
    await resetSetting(env.DB, 'mfa.required');
    expect([mfaRequired(on), mfaRequired(off)]).toEqual([true, false]);
  });
});

describe('/admin/settings', () => {
  const FORM = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Origin: ORIGIN,
    'Sec-Fetch-Site': 'same-origin',
  };

  it('shows every setting to the owner, saves a group all or nothing, and records it', async () => {
    const google = new FakeGoogle();
    const app = makeApp(google);
    const { session } = await signIn(app, google);
    const cookies = { '__Host-session': session ?? '' };
    // The admin area needs a second factor.
    const setup = await (await call(app, '/account/security/totp', { cookies })).text();
    const secret = (/<code class="secret">([A-Z2-7 ]+)<\/code>/.exec(setup)?.[1] ?? '').replace(
      / /g,
      '',
    );
    await call(app, '/account/security/totp', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({ code: await totpCode(secret, totpStep(NOW)) }),
      cookies,
    });

    const page = await call(app, '/admin/settings', { cookies });
    expect(page.status).toBe(200);
    const html = await page.text();
    for (const key of Object.keys(ITEMS)) expect(html, key).toContain(`name="v.${key}"`);

    const group = (values: Partial<Record<SettingKey, string>>) => {
      const body = new URLSearchParams({ action: 'save', group: 'machines' });
      for (const key of Object.keys(ITEMS) as SettingKey[]) {
        if (ITEMS[key].group === 'machines') {
          body.set(`v.${key}`, values[key] ?? String(ITEMS[key].default));
        }
      }
      return call(app, '/admin/settings', { method: 'POST', headers: FORM, body, cookies });
    };

    // One value out of bounds: nothing of the group is saved.
    const refused = await group({
      'machines.max_service_accounts': '40',
      'machines.max_credentials': '9999',
    });
    expect(refused.status).toBe(400);
    expect(setting('machines.max_service_accounts')).toBe(20);

    const saved = await group({ 'machines.max_service_accounts': '40' });
    expect(saved.status).toBe(200);
    expect(setting('machines.max_service_accounts')).toBe(40);
    const event = await env.DB.prepare(
      "SELECT detail FROM audit_events WHERE event = 'admin.setting_changed'",
    ).all<{ detail: string }>();
    expect(event.results.map((r) => JSON.parse(r.detail) as unknown)).toEqual([
      { setting: 'machines.max_service_accounts', from: 20, to: 40 },
    ]);

    const reset = await call(app, '/admin/settings', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({ action: 'reset', group: 'machines' }),
      cookies,
    });
    expect(reset.status).toBe(200);
    expect(setting('machines.max_service_accounts')).toBe(20);
  });
});
