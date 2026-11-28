import { env, exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { conditionHolds, describeCondition, parseCondition } from '../src/authz/conditions';
import { effective } from '../src/authz/engine';
import { assignRole } from '../src/authz/store';
import { T0, member, org, resetAuthz, user } from './authz-fixtures';

/** Phase 13e (DESIGN §4.32): roles that count only under conditions. */

// 2026-11-25 is a Wednesday; 10:00 in Istanbul is 07:00 UTC.
const WED_10_ISTANBUL = Date.UTC(2026, 10, 25, 7, 0) / 1000;
const SUN_10_ISTANBUL = Date.UTC(2026, 10, 29, 7, 0) / 1000;

describe('parsing', () => {
  it('accepts each kind, and nothing unknown or malformed', () => {
    expect(parseCondition({ aal2Within: 900 })).toEqual({ aal2Within: 900 });
    expect(parseCondition({ managedOnly: true, networks: ['10.0.0.0/8'] })).toEqual({
      managedOnly: true,
      networks: ['10.0.0.0/8'],
    });
    expect(
      parseCondition({
        hours: { tz: 'Europe/Istanbul', from: '08:00', to: '18:00', days: [5, 1, 1] },
      }),
    ).toEqual({ hours: { tz: 'Europe/Istanbul', from: '08:00', to: '18:00', days: [1, 5] } });
    for (const bad of [
      {},
      { aal2Within: 10 },
      { managedOnly: false },
      { networks: ['not a range'] },
      { hours: { tz: 'Mars/Olympus', from: '08:00', to: '18:00', days: [1] } },
      { hours: { tz: 'UTC', from: '18:00', to: '08:00', days: [1] } },
      { hours: { tz: 'UTC', from: '08:00', to: '18:00', days: [] } },
      { anything: 1 },
      null,
      [],
    ]) {
      expect(parseCondition(bad), JSON.stringify(bad)).toBeNull();
    }
  });

  it('reads in words', () => {
    expect(
      describeCondition({
        aal2Within: 900,
        hours: { tz: 'UTC', from: '08:00', to: '18:00', days: [1, 2] },
      }),
    ).toBe('second factor in the last 15 minutes; Mon, Tue 08:00–18:00 (UTC)');
  });
});

describe('holding', () => {
  it('needs what it names: missing context never holds', () => {
    const now = WED_10_ISTANBUL;
    expect(conditionHolds({ aal2Within: 900 }, { now, aal2At: now - 60 })).toBe(true);
    expect(conditionHolds({ aal2Within: 900 }, { now, aal2At: now - 1000 })).toBe(false);
    expect(conditionHolds({ aal2Within: 900 }, { now })).toBe(false);
    expect(conditionHolds({ networks: ['192.0.2.0/24'] }, { now, ip: '192.0.2.7' })).toBe(true);
    expect(conditionHolds({ networks: ['192.0.2.0/24'] }, { now, ip: '198.51.100.1' })).toBe(false);
    expect(conditionHolds({ networks: ['192.0.2.0/24'] }, { now })).toBe(false);
    expect(conditionHolds({ managedOnly: true }, { now, managed: true })).toBe(true);
    expect(conditionHolds({ managedOnly: true }, { now })).toBe(false);
    const workdays = {
      hours: { tz: 'Europe/Istanbul', from: '08:00', to: '18:00', days: [1, 2, 3, 4, 5] },
    };
    expect(conditionHolds(workdays, { now })).toBe(true);
    expect(conditionHolds(workdays, { now: SUN_10_ISTANBUL })).toBe(false);
    expect(conditionHolds(workdays, { now: now + 9 * 3600 })).toBe(false);
  });
});

describe('in decisions', () => {
  beforeEach(async () => {
    await resetAuthz();
    await org('org_one');
    await user('ada');
    await member('org_one', 'ada', 'auditor');
    await assignRole(env, T0, {
      orgId: 'org_one',
      principal: { kind: 'user', id: 'ada' },
      role: 'emanet:partner_admin',
      grantedBy: 'ada',
      condition: { aal2Within: 900 },
    });
  });

  it('counts the role only while the condition holds', async () => {
    const now = T0 + 100;
    const perms = async (context: { aal2At?: number | null }) =>
      [
        ...(
          await effective(env, {
            subject: { type: 'user', id: 'ada' },
            service: 'emanet',
            orgId: 'org_one',
            context: { now, ...context },
          })
        ).permissions,
      ].sort();
    expect(await perms({})).toEqual(['emanet:cases.read']);
    expect(await perms({ aal2At: now - 60 })).toHaveLength(3);
    expect(await perms({ aal2At: now - 3600 })).toEqual(['emanet:cases.read']);
  });

  it('takes the context from the calling app through the entrypoint', async () => {
    const emanet = exports.Authorization({ props: { service: 'emanet' } });
    const now = Math.floor(Date.now() / 1000);
    const query = {
      subject: { type: 'user' as const, id: 'ada' },
      action: 'emanet:integrations.manage',
      orgId: 'org_one',
    };
    expect(await emanet.check(query)).toEqual({ decision: false });
    expect(await emanet.check({ ...query, context: { aal2At: now - 30 } })).toEqual({
      decision: true,
    });
  });
});
