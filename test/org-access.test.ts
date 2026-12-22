import { enrolInApps } from './enrol';
import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { makeStaff } from './staff-helpers';
import { check } from '../src/authz/engine';
import { mayDefineRole, mayGrant } from '../src/authz/grant';
import { createApp } from '../src/app';
import { setOAuthClock } from '../src/oauth';
import { totpCode, totpStep } from '../src/totp';
import {
  FakeGoogle,
  NOW,
  ORIGIN,
  call,
  count,
  freshIp,
  resetDatabase,
  signIn,
  testJwks,
} from './helpers';

/** Phase 13b (DESIGN §4.32): roles in 2earl's apps, given in the organization. */

const FORM = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Origin: ORIGIN,
  'Sec-Fetch-Site': 'same-origin',
};

interface Person {
  id: string;
  session: string;
}

let google: FakeGoogle;
let app: ReturnType<typeof createApp>;
let ada: Person; // owner
let bob: Person; // admin
let cy: Person; // member
let dee: Person; // auditor
let orgId: string;

async function person(key: string): Promise<Person> {
  await env.DB.prepare(
    "INSERT INTO allowlist (id, kind, value, added_by, created_at) VALUES (?, 'email', ?, 'test', 0) ON CONFLICT DO NOTHING",
  )
    .bind(`al-${key}`, `${key}@example.com`)
    .run();
  const { session } = await signIn(app, google, {
    claims: { sub: `sub-${key}`, email: `${key}@example.com`, name: key },
  });
  const row = await env.DB.prepare('SELECT user_id AS id FROM identities WHERE subject = ?')
    .bind(`sub-${key}`)
    .first<{ id: string }>();
  return { id: row?.id ?? '', session: session ?? '' };
}

function post(who: Person, path: string, body: Record<string, string | string[]>, headers = FORM) {
  const form = new URLSearchParams();
  for (const [k, v] of Object.entries(body)) for (const x of [v].flat()) form.append(k, x);
  return call(app, path, {
    method: 'POST',
    headers,
    body: form,
    cookies: { '__Host-session': who.session },
    ip: freshIp(),
  });
}

const page = (who: Person) =>
  call(app, `/orgs/${orgId}/access`, { cookies: { '__Host-session': who.session } });

const can = (who: Person, action: string) =>
  check(env, { subject: { type: 'user', id: who.id }, action, orgId, context: { now: NOW } });

beforeEach(async () => {
  setOAuthClock(() => NOW);
  await resetDatabase();
  google = new FakeGoogle();
  app = createApp({ fetch: google.fetch, googleJwks: testJwks, now: () => NOW });
  ada = await person('ada');
  bob = await person('bob');
  cy = await person('cy');
  dee = await person('dee');
  await makeStaff(ada.session);
  const created = await post(ada, '/orgs', { name: 'Acme Bank' });
  orgId = /\/orgs\/([^?/]+)/.exec(created.headers.get('Location') ?? '')?.[1] ?? '';
  await enrolInApps(orgId);
  for (const [who, role] of [
    [bob, 'admin'],
    [cy, 'member'],
    [dee, 'auditor'],
  ] as const) {
    await env.DB.prepare(
      'INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)',
    )
      .bind(orgId, who.id, role, NOW)
      .run();
  }
});

describe('the roles-in-apps page', () => {
  it('shows owners, admins and auditors everything; members only their own', async () => {
    for (const who of [ada, bob, dee]) expect((await page(who)).status).toBe(200);
    const mine = await (await page(cy)).text();
    expect(mine).toContain('What you may do in 2earl’s apps');
    expect(mine).not.toContain('Given roles');
    const html = await (await page(dee)).text();
    expect(html).toContain('Emanet');
    expect(html).toContain('Partner admin');
    // Auditors read; they get no forms.
    expect(html).not.toContain('>Give role</button>');
    expect(html).not.toContain('>Create group</button>');
  });
});

describe('giving roles', () => {
  it('an owner gives a member a role, and it applies at once; taking it back ends it', async () => {
    expect(await can(cy, 'emanet:integrations.manage')).toBe(false);
    const given = await post(ada, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `user:${cy.id}`,
      role: 'emanet:partner_admin',
      days: '7',
      reason: 'Runs the API pilot',
    });
    expect(given.headers.get('Location')).toBe(`/orgs/${orgId}/access?done=assigned`);
    expect(await can(cy, 'emanet:integrations.manage')).toBe(true);
    const row = await env.DB.prepare('SELECT id, expires_at, reason FROM authz_assignments').first<{
      id: string;
      expires_at: number;
      reason: string;
    }>();
    expect(row?.expires_at).toBe(NOW + 7 * 86400);
    expect(row?.reason).toBe('Runs the API pilot');
    expect(await count('audit_events', "event = 'authz.assigned'")).toBe(1);

    await post(ada, `/orgs/${orgId}/access/assign`, { action: 'revoke', id: row?.id ?? '' });
    expect(await can(cy, 'emanet:integrations.manage')).toBe(false);
    expect(await count('audit_events', "event = 'authz.unassigned'")).toBe(1);
  });

  it('an admin gives roles too, but never to themselves', async () => {
    const ok = await post(bob, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `user:${cy.id}`,
      role: 'emanet:case_manager',
    });
    expect(ok.status).toBe(303);
    expect(await can(cy, 'emanet:cases.write')).toBe(true);
    const self = await post(bob, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `user:${bob.id}`,
      role: 'emanet:viewer',
    });
    expect(self.status).toBe(403);
    expect(await self.text()).toContain('You can’t give yourself a role');
  });

  it('members and auditors give nothing, whatever they post', async () => {
    for (const who of [cy, dee]) {
      const response = await post(who, `/orgs/${orgId}/access/assign`, {
        action: 'assign',
        principal: `user:${ada.id}`,
        role: 'emanet:viewer',
      });
      expect(response.status).toBe(404);
    }
    expect(await count('authz_assignments')).toBe(0);
  });

  it('never gives login’s own roles, and checks same-origin', async () => {
    const owner = await post(ada, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `user:${cy.id}`,
      role: 'login:admin',
    });
    expect(owner.status).toBe(403);
    const crossSite = await post(
      ada,
      `/orgs/${orgId}/access/assign`,
      { action: 'assign', principal: `user:${cy.id}`, role: 'emanet:viewer' },
      {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'https://evil.example',
        'Sec-Fetch-Site': 'cross-site',
      },
    );
    expect(crossSite.status).toBe(403);
    expect(await count('authz_assignments')).toBe(0);
  });

  it('refuses a role whose permissions the giver doesn’t hold', async () => {
    // The check itself, with an actor who claims to be an admin but is a member in the data.
    expect(
      await mayGrant(env, { userId: cy.id, role: 'admin' }, orgId, {
        role: 'emanet:partner_admin',
        principal: { kind: 'user', id: dee.id },
      }),
    ).toEqual({ ok: false, reason: 'exceeds' });
    expect(
      await mayDefineRole(env, { userId: cy.id, role: 'owner' }, orgId, 'emanet', [
        'emanet:integrations.manage',
      ]),
    ).toEqual({ ok: false, reason: 'exceeds' });
  });
});

describe('the organization’s own roles', () => {
  it('owners create one, admins give it, and deleting it takes it back', async () => {
    const created = await post(ada, `/orgs/${orgId}/access/roles`, {
      action: 'create',
      service: 'emanet',
      name: 'Integrations only',
      permission: ['emanet:integrations.manage', 'emanet:cases.read'],
    });
    expect(created.headers.get('Location')).toBe(`/orgs/${orgId}/access?done=role_created`);
    const role = await env.DB.prepare('SELECT id FROM authz_roles').first<{ id: string }>();
    // Admins don't define roles.
    expect(
      (
        await post(bob, `/orgs/${orgId}/access/roles`, {
          action: 'create',
          service: 'emanet',
          name: 'Mine',
          permission: 'emanet:cases.read',
        })
      ).status,
    ).toBe(404);
    await post(bob, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `user:${dee.id}`,
      role: role?.id ?? '',
    });
    expect(await can(dee, 'emanet:integrations.manage')).toBe(true);
    expect(await (await page(ada)).text()).toContain('Integrations only');

    await post(ada, `/orgs/${orgId}/access/roles`, { action: 'delete', id: role?.id ?? '' });
    expect(await can(dee, 'emanet:integrations.manage')).toBe(false);
    expect(await count('authz_assignments')).toBe(0);
    expect(
      await count('audit_events', "event IN ('authz.role_created', 'authz.role_deleted')"),
    ).toBe(2);
  });

  it('can’t be made for login itself', async () => {
    const response = await post(ada, `/orgs/${orgId}/access/roles`, {
      action: 'create',
      service: 'login',
      name: 'Inviters',
      permission: 'login:members.invite',
    });
    expect(response.status).toBe(403);
    expect(await count('authz_roles')).toBe(0);
  });
});

describe('groups the organization makes', () => {
  it('give roles to their members, while they are members', async () => {
    const created = await post(ada, `/orgs/${orgId}/access/groups`, {
      action: 'create',
      name: 'Integrations team',
    });
    expect(created.headers.get('Location')).toBe(`/orgs/${orgId}/access?done=group_created`);
    const group = await env.DB.prepare('SELECT id FROM org_groups').first<{ id: string }>();
    const id = group?.id ?? '';
    await post(bob, `/orgs/${orgId}/access/groups`, { action: 'add', id, user: dee.id });
    await post(bob, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `group:${id}`,
      role: 'emanet:partner_admin',
    });
    expect(await can(dee, 'emanet:integrations.manage')).toBe(true);
    expect(await (await page(ada)).text()).toContain('Integrations team');

    // Out of the group: the role is gone. Back in, then out of the organization: gone again.
    await post(bob, `/orgs/${orgId}/access/groups`, { action: 'remove', id, user: dee.id });
    expect(await can(dee, 'emanet:integrations.manage')).toBe(false);
    await post(bob, `/orgs/${orgId}/access/groups`, { action: 'add', id, user: dee.id });
    await env.DB.prepare('DELETE FROM org_members WHERE user_id = ?').bind(dee.id).run();
    expect(await count('org_group_members')).toBe(0);

    // Deleting the group takes its roles back.
    await post(ada, `/orgs/${orgId}/access/groups`, { action: 'delete', id });
    expect(await count('authz_assignments')).toBe(0);
    expect(await count('audit_events', "event LIKE 'authz.group_%'")).toBe(5);
  });

  it('take only members, and only owners and admins change them', async () => {
    await post(ada, `/orgs/${orgId}/access/groups`, { action: 'create', name: 'Ops' });
    const id =
      (await env.DB.prepare('SELECT id FROM org_groups').first<{ id: string }>())?.id ?? '';
    const outsider = await person('eve');
    expect(
      (await post(ada, `/orgs/${orgId}/access/groups`, { action: 'add', id, user: outsider.id }))
        .status,
    ).toBe(400);
    expect(
      (await post(cy, `/orgs/${orgId}/access/groups`, { action: 'add', id, user: cy.id })).status,
    ).toBe(404);
    expect(
      (await post(ada, `/orgs/${orgId}/access/groups`, { action: 'create', name: 'ops' })).status,
    ).toBe(400);
    expect(await count('org_group_members')).toBe(0);
  });
});

describe('conditions on a role', () => {
  it('are set on the form, shown, and refused when they make no sense', async () => {
    const given = await post(ada, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `user:${dee.id}`,
      role: 'emanet:partner_admin',
      cond_aal2: 'on',
      cond_day: ['1', '2', '3', '4', '5'],
      cond_from: '08:00',
      cond_to: '18:00',
      cond_tz: 'Europe/Istanbul',
    });
    expect(given.status).toBe(303);
    const row = await env.DB.prepare('SELECT condition FROM authz_assignments').first<{
      condition: string;
    }>();
    expect(JSON.parse(row?.condition ?? '{}')).toEqual({
      aal2Within: 900,
      hours: { tz: 'Europe/Istanbul', from: '08:00', to: '18:00', days: [1, 2, 3, 4, 5] },
    });
    // Without the second factor in the context, the role doesn't count.
    expect(await can(dee, 'emanet:integrations.manage')).toBe(false);
    expect(await (await page(ada)).text()).toContain(
      'Only when: second factor in the last 15 minutes',
    );
    const bad = await post(ada, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `user:${cy.id}`,
      role: 'emanet:viewer',
      cond_from: '18:00',
      cond_to: '08:00',
    });
    expect(bad.status).toBe(400);
  });
});

describe('asking for a role (phase 13e)', () => {
  it('a member asks, an admin approves, and the role lasts the hours asked for', async () => {
    const mine = await (await page(cy)).text();
    expect(mine).toContain('Ask for a role');
    expect(mine).not.toContain('Given roles');
    const asked = await post(cy, `/orgs/${orgId}/access/requests`, {
      action: 'ask',
      role: 'emanet:partner_admin',
      hours: '4',
      reason: 'Set up the webhook for the pilot',
    });
    expect(asked.headers.get('Location')).toBe(`/orgs/${orgId}/access?done=asked`);
    const id =
      (await env.DB.prepare('SELECT id FROM access_requests').first<{ id: string }>())?.id ?? '';
    expect(await (await page(bob)).text()).toContain('Set up the webhook for the pilot');
    // Not by the member, nor by an auditor.
    expect(
      (await post(cy, `/orgs/${orgId}/access/requests`, { action: 'approve', id })).status,
    ).toBe(404);
    expect(
      (await post(dee, `/orgs/${orgId}/access/requests`, { action: 'approve', id })).status,
    ).toBe(404);

    const approved = await post(bob, `/orgs/${orgId}/access/requests`, { action: 'approve', id });
    expect(approved.headers.get('Location')).toBe(`/orgs/${orgId}/access?done=approved`);
    expect(await can(cy, 'emanet:integrations.manage')).toBe(true);
    const row = await env.DB.prepare('SELECT expires_at FROM authz_assignments').first<{
      expires_at: number;
    }>();
    expect(row?.expires_at).toBe(NOW + 4 * 3600);
    // Decided once.
    expect((await post(bob, `/orgs/${orgId}/access/requests`, { action: 'deny', id })).status).toBe(
      400,
    );
  });

  it('can be denied or withdrawn, and never asks for privileged or login roles', async () => {
    await post(cy, `/orgs/${orgId}/access/requests`, {
      action: 'ask',
      role: 'emanet:viewer',
      hours: '1',
      reason: 'Look at a case',
    });
    const id =
      (await env.DB.prepare('SELECT id FROM access_requests').first<{ id: string }>())?.id ?? '';
    await post(cy, `/orgs/${orgId}/access/requests`, { action: 'withdraw', id });
    expect(
      (await env.DB.prepare('SELECT status FROM access_requests').first<{ status: string }>())
        ?.status,
    ).toBe('withdrawn');
    for (const role of ['login:admin', 'emanet:staff_admin']) {
      const r = await post(cy, `/orgs/${orgId}/access/requests`, {
        action: 'ask',
        role,
        hours: '1',
        reason: 'Please',
      });
      expect(r.status).toBe(400);
    }
  });
});

describe('help from 2earl (phase 13e)', () => {
  it('lets staff read, for the hours an owner chose, and records each look', async () => {
    const sam = await person('sam');
    await makeStaff(sam.session, 'support');
    const staffCan = (action: string) =>
      check(env, { subject: { type: 'user', id: sam.id }, action, orgId, context: { now: NOW } });
    expect(await staffCan('emanet:cases.read')).toBe(false);
    // Admins can't let 2earl in; owners can.
    expect(
      (
        await post(bob, `/orgs/${orgId}/access/support`, {
          action: 'grant',
          service: 'emanet',
          hours: '24',
          reason: 'Import help',
        })
      ).status,
    ).toBe(404);
    const granted = await post(ada, `/orgs/${orgId}/access/support`, {
      action: 'grant',
      service: 'emanet',
      hours: '24',
      reason: 'Import help',
    });
    expect(granted.headers.get('Location')).toBe(`/orgs/${orgId}/access?done=support_granted`);
    expect(await staffCan('emanet:cases.read')).toBe(true);
    expect(await staffCan('emanet:cases.write')).toBe(false);
    expect(await staffCan('emanet:cases.read')).toBe(true);
    expect(await count('audit_events', "event = 'admin.support_access_used'")).toBe(1);
    // Someone who isn't staff gets nothing from it.
    expect(
      await check(env, {
        subject: { type: 'user', id: (await person('zed')).id },
        action: 'emanet:cases.read',
        orgId,
        context: { now: NOW },
      }),
    ).toBe(false);
    const grant =
      (await env.DB.prepare('SELECT id FROM support_access').first<{ id: string }>())?.id ?? '';
    // The open support grant is visible to 2earl staff on /admin/temporary and /admin/orgs/:id
    // with a one-click link to create a temporary support user for the organization.
    const totpPage = await (
      await call(app, '/account/security/totp', {
        cookies: { '__Host-session': sam.session },
        ip: freshIp(),
      })
    ).text();
    const secret = (/<code class="secret">([A-Z2-7 ]+)<\/code>/.exec(totpPage)?.[1] ?? '').replace(
      / /g,
      '',
    );
    await post(sam, '/account/security/totp', { code: await totpCode(secret, totpStep(NOW)) });
    const adminTemp = await (
      await call(app, '/admin/temporary', {
        cookies: { '__Host-session': sam.session },
        ip: freshIp(),
      })
    ).text();
    expect(adminTemp).toContain('Open help requests');
    expect(adminTemp).toContain('Import help');
    expect(adminTemp).toContain(grant);
    const adminOrg = await (
      await call(app, `/admin/orgs/${orgId}`, {
        cookies: { '__Host-session': sam.session },
        ip: freshIp(),
      })
    ).text();
    expect(adminOrg).toContain('Open help requests');
    expect(adminOrg).toContain(grant);
    // A 2earl admin (with write access) also gets the one-click prefill link to create a temporary
    // support user for the organization.
    const adm = await person('adm');
    await makeStaff(adm.session, 'admin');
    const admTotp = await (
      await call(app, '/account/security/totp', {
        cookies: { '__Host-session': adm.session },
        ip: freshIp(),
      })
    ).text();
    const admSecret = (
      /<code class="secret">([A-Z2-7 ]+)<\/code>/.exec(admTotp)?.[1] ?? ''
    ).replace(/ /g, '');
    await post(adm, '/account/security/totp', {
      code: await totpCode(admSecret, totpStep(NOW)),
    });
    const adminPrefill = await (
      await call(app, `/admin/temporary?org=${orgId}&purpose=support&label=Support%3A+Acme`, {
        cookies: { '__Host-session': adm.session },
        ip: freshIp(),
      })
    ).text();
    expect(adminPrefill).toContain('Make temporary user');
    expect(adminPrefill).toContain('Support: Acme');
    expect(adminPrefill).toContain('id="temp-create" class="panel temp-create" open>');
    await post(ada, `/orgs/${orgId}/access/support`, { action: 'end', id: grant });
    expect(await staffCan('emanet:cases.read')).toBe(false);
  });
});

describe('access reviews and why (phase 13e)', () => {
  it('an owner starts one, admins decide, finishing takes back what was marked remove', async () => {
    for (const [who, role] of [
      [cy, 'emanet:partner_admin'],
      [dee, 'emanet:case_manager'],
    ] as const) {
      await post(ada, `/orgs/${orgId}/access/assign`, {
        action: 'assign',
        principal: `user:${who.id}`,
        role,
      });
    }
    expect((await post(bob, `/orgs/${orgId}/access/review`, { action: 'start' })).status).toBe(404);
    const started = await post(ada, `/orgs/${orgId}/access/review`, { action: 'start' });
    expect(started.headers.get('Location')).toBe(`/orgs/${orgId}/access/review?done=started`);
    const review =
      (await env.DB.prepare('SELECT id FROM access_reviews').first<{ id: string }>())?.id ?? '';
    const items = (
      await env.DB.prepare('SELECT assignment_id, principal FROM access_review_items').all<{
        assignment_id: string;
        principal: string;
      }>()
    ).results;
    expect(items).toHaveLength(2);
    const cyItem = items.find((i) => i.principal === `user:${cy.id}`)?.assignment_id ?? '';
    const deeItem = items.find((i) => i.principal === `user:${dee.id}`)?.assignment_id ?? '';
    await post(bob, `/orgs/${orgId}/access/review`, { action: 'remove', review, item: cyItem });
    await post(bob, `/orgs/${orgId}/access/review`, { action: 'keep', review, item: deeItem });
    const csv = await (
      await call(app, `/orgs/${orgId}/access/review.csv`, {
        cookies: { '__Host-session': dee.session },
      })
    ).text();
    expect(csv).toContain('remove');
    expect(csv).toContain('keep');
    await post(ada, `/orgs/${orgId}/access/review`, { action: 'finish', review });
    expect(await can(cy, 'emanet:integrations.manage')).toBe(false);
    expect(await count('authz_assignments')).toBe(1);
    expect(
      await count('audit_events', "event IN ('authz.review_started', 'authz.review_finished')"),
    ).toBe(2);
  });

  it('shows where a permission comes from', async () => {
    await post(ada, `/orgs/${orgId}/access/assign`, {
      action: 'assign',
      principal: `user:${cy.id}`,
      role: 'emanet:partner_admin',
      cond_aal2: 'on',
    });
    const html = await (
      await call(app, `/orgs/${orgId}/access/review?user=${cy.id}&service=emanet`, {
        cookies: { '__Host-session': dee.session },
      })
    ).text();
    expect(html).toContain('Case manager');
    expect(html).toContain('as member');
    expect(html).toContain('Partner admin');
    expect(html).toContain('(not now)');
    expect(
      (
        await call(app, `/orgs/${orgId}/access/review`, {
          cookies: { '__Host-session': cy.session },
        })
      ).status,
    ).toBe(404);
  });
});

describe('permission scoping security', () => {
  it('never shows or accepts platform/Merkez permissions on a customer org access page', async () => {
    const html = await (
      await call(app, `/orgs/${orgId}/access`, {
        cookies: { '__Host-session': ada.session },
      })
    ).text();
    // Org-scoped Emanet permissions are shown to the org owner.
    expect(html).toContain('emanet:cases.read');
    expect(html).toContain('emanet:cases.write');
    expect(html).toContain('emanet:integrations.manage');
    // Platform/Merkez permissions must never appear on a customer org's role creator.
    expect(html).not.toContain('emanet:control.review');
    expect(html).not.toContain('emanet:control.partners');
    expect(html).not.toContain('emanet:control.money');
    expect(html).not.toContain('emanet:control.settings');
    expect(html).not.toContain('emanet:control.privacy');

    // Direct POST attempting to define a custom role with a platform permission is refused.
    const forged = await post(ada, `/orgs/${orgId}/access/roles`, {
      action: 'create',
      service: 'emanet',
      name: 'Fake Merkez',
      permission: 'emanet:control.money',
    });
    expect(forged.status).toBe(403);
    expect(await count('authz_roles', 'org_id = ?', orgId)).toBe(0);

    // mayDefineRole rejects platform-only permissions even if checked directly.
    expect(
      await mayDefineRole(env, { userId: ada.id, role: 'owner' }, orgId, 'emanet', [
        'emanet:control.review',
      ]),
    ).toEqual({ ok: false, reason: 'privileged' });
  });
});
