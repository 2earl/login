import { RES } from './resources';
import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { setAuthzenEnabled } from '../src/authz/authzen';
import { createResourceServer } from '../src/introspection';
import { FakeGoogle, NOW, call, makeApp } from './helpers';
import { member, org, resetAuthz, user } from './authz-fixtures';

/** Phase 13e (DESIGN §4.34): OpenID AuthZEN Authorization API 1.0 over HTTP. */

let app: ReturnType<typeof makeApp>;
let basic: string;

beforeEach(async () => {
  await resetAuthz();
  await env.DB.prepare('DELETE FROM resource_servers').run();
  await setAuthzenEnabled(env.DB, NOW, true);
  app = makeApp(new FakeGoogle());
  const rs = await createResourceServer(
    env.DB,
    NOW,
    'Kurumsal backend',
    RES.EMANET_KURUMSAL_RESOURCE,
  );
  basic = `Basic ${btoa(`${rs.id}:${rs.secret}`)}`;
  await org('org_one');
  await user('ada');
  await member('org_one', 'ada', 'member');
});

const ask = (path: string, body: unknown, auth: string | null = basic) =>
  call(app, `/access/v1/${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(auth ? { Authorization: auth } : {}) },
    body: JSON.stringify(body),
  });

const ada = { type: 'user', id: 'ada' };
const theOrg = { type: 'organization', id: 'org_one' };

describe('AuthZEN over HTTP', () => {
  it('publishes its metadata, only while on', async () => {
    const meta = await (
      await call(app, '/.well-known/authzen-configuration')
    ).json<Record<string, string>>();
    expect(meta.policy_decision_point).toBe(env.ISSUER);
    expect(meta.access_evaluation_endpoint).toBe(`${env.ISSUER}/access/v1/evaluation`);
    await setAuthzenEnabled(env.DB, NOW, false);
    expect((await call(app, '/.well-known/authzen-configuration')).status).toBe(404);
    expect(
      (
        await ask('evaluation', {
          subject: ada,
          action: { name: 'emanet:cases.read' },
          resource: theOrg,
        })
      ).status,
    ).toBe(404);
  });

  it('answers decisions for the caller’s own service', async () => {
    const yes = await ask('evaluation', {
      subject: ada,
      action: { name: 'emanet:cases.write' },
      resource: theOrg,
    });
    expect(await yes.json()).toEqual({ decision: true });
    const no = await ask('evaluation', {
      subject: ada,
      action: { name: 'emanet:integrations.manage' },
      resource: theOrg,
    });
    expect(await no.json()).toEqual({ decision: false });
    const object = await ask('evaluation', {
      subject: ada,
      action: { name: 'emanet:cases.read' },
      resource: { type: 'case', id: '42', properties: { organization: 'org_one' } },
    });
    expect(await object.json()).toEqual({ decision: true });
  });

  it('needs credentials, and refuses other services’ permissions and malformed requests', async () => {
    expect((await ask('evaluation', {}, null)).status).toBe(401);
    expect((await ask('evaluation', {}, `Basic ${btoa('rs_x:nope')}`)).status).toBe(401);
    for (const body of [
      { subject: ada, action: { name: 'login:members.read' }, resource: theOrg },
      { subject: ada, action: { name: 'emanet:cases.delete' }, resource: theOrg },
      {
        subject: { type: 'robot', id: 'x' },
        action: { name: 'emanet:cases.read' },
        resource: theOrg,
      },
      { subject: ada, action: { name: 'emanet:cases.read' }, resource: { type: 'case', id: '1' } },
    ]) {
      expect((await ask('evaluation', body)).status, JSON.stringify(body)).toBe(400);
    }
  });

  it('answers batches in order, with defaults and semantics', async () => {
    const response = await ask('evaluations', {
      subject: ada,
      resource: theOrg,
      evaluations: [
        { action: { name: 'emanet:cases.read' } },
        { action: { name: 'emanet:integrations.manage' } },
        { action: { name: 'login:members.read' } },
      ],
    });
    expect(await response.json()).toEqual({
      evaluations: [
        { decision: true },
        { decision: false },
        { decision: false, context: { error: 'action.name must be a permission of your service' } },
      ],
    });
    const first = await ask('evaluations', {
      subject: ada,
      resource: theOrg,
      options: { evaluations_semantic: 'deny_on_first_deny' },
      evaluations: [
        { action: { name: 'emanet:integrations.manage' } },
        { action: { name: 'emanet:cases.read' } },
      ],
    });
    expect((await first.json<{ evaluations: unknown[] }>()).evaluations).toHaveLength(1);
  });

  it('searches who holds a permission in an organization', async () => {
    const response = await ask('search/subject', {
      subject: { type: 'user' },
      action: { name: 'emanet:cases.write' },
      resource: theOrg,
    });
    expect(await response.json()).toEqual({
      page: { next_token: '', count: 1, total: 1 },
      results: [{ type: 'user', id: 'ada' }],
    });
  });
});
