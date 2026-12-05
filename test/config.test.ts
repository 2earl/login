import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  ITEMS,
  TEXT_ITEMS,
  loadConfig,
  resetSetting,
  resetText,
  saveSetting,
  saveText,
  setting,
  settingIsSet,
  settingList,
  settingText,
  settingValue,
  textIsSet,
  validText,
  type SettingKey,
  type TextKey,
} from '../src/config';
import { instance, isOwnHost, mailFrom } from '../src/instance';
import { codeMail, sendMail } from '../src/mail';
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

/** DESIGN §4.44: words and addresses. */
describe('text settings and the instance', () => {
  it('keeps every text default valid for its own item', () => {
    for (const key of Object.keys(TEXT_ITEMS) as TextKey[]) {
      expect(validText(key, TEXT_ITEMS[key].default), key).toBe(TEXT_ITEMS[key].default);
    }
  });

  it('describes 2earl when nothing is set, as the code always did', () => {
    const it = instance(env);
    expect(it.brandName).toBe('2earl');
    expect(it.siteUrl).toBe('https://2earl.com');
    expect(it.links.privacy).toBe('https://2earl.com/privacy');
    expect(it.mail).toEqual({
      fromAddress: 'noreply@2earl.com',
      fromName: '2earl',
      replyTo: 'legal@2earl.com',
    });
    expect(it.ownDomains).toEqual(['2earl.com']);
    expect(isOwnHost('login.2earl.com', it.ownDomains)).toBe(true);
    expect(isOwnHost('evil2earl.com', it.ownDomains)).toBe(false);
  });

  it('validates each kind, and refuses what doesn’t fit', () => {
    expect(validText('brand.name', '  Acme ID ')).toBe('Acme ID');
    expect(validText('brand.name', '')).toBeNull();
    expect(validText('brand.name', 'a\nb')).toBeNull();
    expect(validText('brand.name', 'x'.repeat(41))).toBeNull();
    expect(validText('brand.privacy_url', 'https://acme.example/{locale}/privacy')).toBe(
      'https://acme.example/{locale}/privacy',
    );
    expect(validText('brand.privacy_url', '')).toBe('');
    expect(validText('brand.site_url', '')).toBeNull();
    for (const bad of ['http://acme.example', 'javascript:alert(1)', 'https://u:p@acme.example']) {
      expect(validText('brand.privacy_url', bad), bad).toBeNull();
    }
    expect(validText('mail.reply_to', 'Help@Acme.Example')).toBe('help@acme.example');
    expect(validText('mail.reply_to', 'not an address')).toBeNull();
    expect(validText('brand.own_domains', 'Acme.example\n\nid.acme.example, acme.example')).toBe(
      'acme.example\nid.acme.example',
    );
    expect(validText('brand.own_domains', 'acme')).toBeNull();
  });

  it('lets a Worker variable replace a default, and a saved value win over both', async () => {
    const acme = envOverride({ BRAND_NAME: 'Acme ID', MAIL_FROM: 'id@acme.example' });
    expect(settingText('brand.name', acme)).toBe('Acme ID');
    expect(mailFrom(acme)).toBe('id@acme.example');
    expect(await saveText(env.DB, NOW, 'brand.name', 'Acme Identity', acme)).toEqual({
      ok: true,
      changed: true,
    });
    await loadConfig(env.DB);
    expect(settingText('brand.name', acme)).toBe('Acme Identity');
    expect(textIsSet('brand.name')).toBe(true);
    // Saving what holds without a row removes the row.
    expect(await saveText(env.DB, NOW, 'brand.name', 'Acme ID', acme)).toEqual({
      ok: true,
      changed: true,
    });
    expect(await count('settings', "key = 'config.brand.name'")).toBe(0);
    await saveText(env.DB, NOW, 'brand.own_domains', 'acme.example\nacme.test', acme);
    expect(settingList('brand.own_domains')).toEqual(['acme.example', 'acme.test']);
    expect(await resetText(env.DB, 'brand.own_domains')).toBe(true);
    expect(settingList('brand.own_domains')).toEqual(['2earl.com']);
    expect(await saveText(env.DB, NOW, 'brand.nope', 'x')).toEqual({
      ok: false,
      reason: 'unknown',
    });
  });

  it('fills {locale} in links, or drops it', async () => {
    await saveText(env.DB, NOW, 'brand.terms_url', 'https://acme.example/{locale}/terms');
    expect(instance(env, 'tr').links.terms).toBe('https://acme.example/tr/terms');
    expect(instance(env).links.terms).toBe('https://acme.example/terms');
  });

  it('ignores a stored text value that no longer fits', async () => {
    await env.DB.prepare(
      "INSERT INTO settings (key, value, updated_at) VALUES ('config.mail.reply_to', 'nope', 0)",
    ).run();
    await loadConfig(env.DB);
    expect(settingText('mail.reply_to')).toBe('legal@2earl.com');
  });

  it('sends mail from the configured name, with replies to the configured address', async () => {
    const sent: { from: unknown; replyTo: unknown }[] = [];
    const mailer = {
      send: (m: { from: unknown; replyTo: unknown }) => {
        sent.push(m);
        return Promise.resolve();
      },
    };
    await saveText(env.DB, NOW, 'mail.from_name', 'Acme ID');
    await saveText(env.DB, NOW, 'mail.reply_to', 'help@acme.example');
    const mailEnv = { ...env, MAILER: mailer } as unknown as Env;
    expect(
      await sendMail(mailEnv, 'ada@example.com', codeMail('sign_in', '123456', 'https://x')),
    ).toBe(true);
    expect(sent[0]?.from).toEqual({ email: 'noreply@2earl.com', name: 'Acme ID' });
    expect(sent[0]?.replyTo).toBe('help@acme.example');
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
    for (const key of Object.keys(TEXT_ITEMS)) expect(html, key).toContain(`name="t.${key}"`);

    // Words and addresses, all or nothing too.
    const brand = (values: Partial<Record<TextKey, string>>) => {
      const body = new URLSearchParams({ action: 'save', group: 'brand' });
      for (const key of Object.keys(TEXT_ITEMS) as TextKey[]) {
        if (TEXT_ITEMS[key].group === 'brand') {
          body.set(`t.${key}`, values[key] ?? settingText(key));
        }
      }
      return call(app, '/admin/settings', { method: 'POST', headers: FORM, body, cookies });
    };
    const badLink = await brand({ 'brand.name': 'Acme ID', 'brand.terms_url': 'http://x.example' });
    expect(badLink.status).toBe(400);
    expect(settingText('brand.name')).toBe('2earl');
    const named = await brand({ 'brand.name': 'Acme ID', 'brand.imprint_url': '' });
    expect(named.status).toBe(200);
    expect(settingText('brand.name')).toBe('Acme ID');
    expect(instance(env).links.imprint).toBe('');
    await call(app, '/admin/settings', {
      method: 'POST',
      headers: FORM,
      body: new URLSearchParams({ action: 'reset', group: 'brand' }),
      cookies,
    });
    expect(settingText('brand.name')).toBe('2earl');
    await env.DB.prepare("DELETE FROM audit_events WHERE event = 'admin.setting_changed'").run();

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
