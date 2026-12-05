import { env, exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { loadConfig } from '../src/config';
import { rebrand, rebranded } from '../src/instance';
import { codeMail, sendMail } from '../src/mail';
import { setOAuthClock } from '../src/oauth';
import { upsertService } from '../src/service-registry';
import { isOwnerUser, ownerUserId } from '../src/staff';
import { NOW, call, envOverride, freshIp, resetDatabase, testJwks } from './helpers';

/** DESIGN §4.48: nothing about 2earl is written into what another company's instance shows. */

const ACME = {
  BRAND_NAME: 'Acme ID',
  SITE_URL: 'https://acme.example',
  ISSUER: 'https://id.acme.example',
  OWN_DOMAINS: 'acme.example',
  MAIL_FROM_NAME: 'Acme ID',
  MAIL_REPLY_TO: 'help@acme.example',
};

/** What may still say 2earl on another instance: protocol identifiers integrations rely on. */
const ALLOWED = [
  /2earl_/g,
  /X-2earl-[A-Za-z]+/g,
  /urn:2earl:aal[12]/g,
  /_2earl-challenge/g,
  /2earl-verification=/g,
  /2earl-login-export/g,
  // Names of services in the catalog (the instance's own data).
  /2earl (KYC|MCP gateway|HR)/g,
];

function leftovers(text: string): string[] {
  let rest = text;
  for (const pattern of ALLOWED) rest = rest.replace(pattern, '');
  return [...rest.matchAll(/.{0,30}2earl.{0,30}/g)].map((m) => m[0]);
}

beforeEach(async () => {
  setOAuthClock(() => NOW);
  await resetDatabase();
  await env.DB.prepare(
    "DELETE FROM settings WHERE key LIKE 'config.%' OR key = 'owner.user_id'",
  ).run();
  await loadConfig(env.DB);
});

describe('rebranding', () => {
  it('changes nothing for 2earl itself', () => {
    expect(rebranded(env)).toBe(false);
    const text = 'Your 2earl account at https://login.2earl.com, see https://2earl.com/privacy.';
    expect(rebrand(text, env)).toBe(text);
  });

  it('renames the brand, the site, the legal pages and the issuer, never identifiers', () => {
    const acme = envOverride(ACME);
    expect(rebranded(acme)).toBe(true);
    expect(
      rebrand(
        'Your 2earl account at https://login.2earl.com/account. Write to us on 2earl.com; read https://2earl.com/privacy. Keys start 2earl_ and are signed with X-2earl-Signature, acr urn:2earl:aal2.',
        acme,
      ),
    ).toBe(
      'Your Acme ID account at https://id.acme.example/account. Write to us on acme.example; read https://acme.example/privacy. Keys start 2earl_ and are signed with X-2earl-Signature, acr urn:2earl:aal2.',
    );
  });

  it('serves pages without 2earl on another instance', async () => {
    const app = createApp({
      fetch: () => Promise.reject(new Error('x')),
      googleJwks: testJwks,
      now: () => NOW,
    });
    for (const path of [
      '/login',
      '/signup',
      '/login/password',
      '/login/password/forgot',
      '/login/sso',
    ]) {
      for (const lang of ['en', 'tr']) {
        const response = await call(app, `${path}?lang=${lang}`, { ip: freshIp(), vars: ACME });
        const html = await response.text();
        expect(leftovers(html), `${path} ${lang}`).toEqual([]);
        expect(html).toContain('Acme ID');
      }
    }
  });

  it('sends email without 2earl on another instance', async () => {
    const sent: { subject: string; text: string; html: string; from: { name: string } }[] = [];
    const mailEnv = envOverride({
      ...ACME,
      MAILER: {
        send: (m: (typeof sent)[number]) => {
          sent.push(m);
          return Promise.resolve();
        },
      },
    });
    await sendMail(
      mailEnv,
      'ada@example.com',
      codeMail('sign_in', '123456', 'https://id.acme.example/login/email/link?token=x'),
    );
    const mail = sent[0];
    expect(mail?.from.name).toBe('Acme ID');
    expect(leftovers(`${mail?.subject ?? ''}\n${mail?.text ?? ''}\n${mail?.html ?? ''}`)).toEqual(
      [],
    );
  });
});

describe('the owner without Google', () => {
  it('is pinned to the first account with a verified OWNER_EMAIL, then by account only', async () => {
    const owned = envOverride({ OWNER_GOOGLE_SUB: '-', OWNER_EMAIL: 'Boss@Acme.example' });
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO users (id, status, primary_email, created_at, updated_at)
         VALUES ('u-boss', 'active', 'boss@acme.example', 0, 0)`,
      ),
      env.DB.prepare(
        `INSERT INTO identities (id, user_id, provider, subject, email, email_verified, created_at, last_login_at)
         VALUES ('i-boss', 'u-boss', 'email', 'boss@acme.example', 'boss@acme.example', 1, 0, 0)`,
      ),
    ]);
    expect(await ownerUserId(owned)).toBe('u-boss');
    expect(await isOwnerUser(owned, 'u-boss')).toBe(true);
    // Pinned: the address no longer decides.
    await env.DB.prepare(
      "UPDATE identities SET email = 'gone@acme.example', subject = 'gone@acme.example'",
    ).run();
    expect(await isOwnerUser(owned, 'u-boss')).toBe(true);
    // 2earl's own instance: the Google account decides, as before.
    expect(await isOwnerUser(env, 'u-boss')).toBe(false);
  });
});

describe('the people directory', () => {
  it('answers a service only what its catalog entry allows', async () => {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO users (id, status, display_name, primary_email, created_at, updated_at)
         VALUES ('u1', 'active', 'Ada', 'ada@example.com', 0, 0)`,
      ),
      env.DB.prepare(
        `INSERT INTO identities (id, user_id, provider, subject, email, email_verified, created_at, last_login_at)
         VALUES ('i1', 'u1', 'email', 'ada@example.com', 'ada@example.com', 1, 0, 0)`,
      ),
    ]);
    await upsertService(
      env.DB,
      NOW,
      {
        id: 'billing',
        name: 'Billing',
        resource: 'https://billing.example',
        scopes: { 'billing:account': 'Sign in to Billing' },
        directory: { findByEmail: true },
      },
      null,
    );
    const billing = exports.Directory({ props: { service: 'billing' } });
    expect(await billing.findByEmail('ADA@example.com')).toMatchObject({ userId: 'u1' });
    const failure = (call: Promise<unknown>) =>
      call.then(
        () => 'resolved',
        (error: unknown) => (error instanceof Error ? error.message : 'non-error'),
      );
    expect(await failure(billing.search('ada'))).toMatch(/may not use/);
    const nobody = exports.Directory({ props: {} });
    expect(await failure(nobody.findByEmail('ada@example.com'))).toMatch(/props/);
    // KYC keeps what it had.
    const kyc = exports.Directory({ props: { service: 'kyc' } });
    expect(await kyc.search('ada')).toHaveLength(1);
  });
});
