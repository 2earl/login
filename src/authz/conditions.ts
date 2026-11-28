import { inRange } from '../org-policy';

/**
 * Conditions on a role assignment (DESIGN §4.32, phase 13e): the role counts only when they all
 * hold for the request. Evaluated from what the calling app passes (`context`); a condition that
 * needs something the app didn't pass doesn't hold, so an app that passes nothing gets only
 * unconditioned roles.
 *
 * - `aal2Within`: the person verified a second factor at most this many seconds ago;
 * - `managedOnly`: the account is one the organization manages (DESIGN §4.18);
 * - `networks`: the request comes from one of these address ranges (CIDR);
 * - `hours`: on these weekdays, between these times, in this time zone.
 */
export interface Condition {
  aal2Within?: number;
  managedOnly?: true;
  networks?: string[];
  hours?: { tz: string; from: string; to: string; days: number[] };
}

/** What the calling app tells login about the request. */
export interface ConditionContext {
  now: number;
  aal2At?: number | null;
  ip?: string | null;
  /** Filled by the engine: whether the account is managed by the organization asked about. */
  managed?: boolean;
}

const TIME = /^([01]\d|2[0-3]):[0-5]\d$/;
export const ZONES = [
  'Europe/Istanbul',
  'Europe/Berlin',
  'Europe/London',
  'UTC',
  'America/New_York',
] as const;

/** A condition as stored, or null if it isn't a valid one. */
export function parseCondition(raw: unknown): Condition | null {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const c = raw as Record<string, unknown>;
  const out: Condition = {};
  for (const key of Object.keys(c)) {
    if (!['aal2Within', 'managedOnly', 'networks', 'hours'].includes(key)) return null;
  }
  if (c.aal2Within !== undefined) {
    if (
      !Number.isInteger(c.aal2Within) ||
      (c.aal2Within as number) < 60 ||
      (c.aal2Within as number) > 86400
    )
      return null;
    out.aal2Within = c.aal2Within as number;
  }
  if (c.managedOnly !== undefined) {
    if (c.managedOnly !== true) return null;
    out.managedOnly = true;
  }
  if (c.networks !== undefined) {
    if (!Array.isArray(c.networks) || c.networks.length === 0 || c.networks.length > 20)
      return null;
    for (const n of c.networks) {
      if (typeof n !== 'string' || !/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(n)) return null;
    }
    out.networks = c.networks as string[];
  }
  if (c.hours !== undefined) {
    const h = c.hours as Record<string, unknown> | null;
    if (
      !h ||
      typeof h.tz !== 'string' ||
      !(ZONES as readonly string[]).includes(h.tz) ||
      typeof h.from !== 'string' ||
      typeof h.to !== 'string' ||
      !TIME.test(h.from) ||
      !TIME.test(h.to) ||
      h.from >= h.to ||
      !Array.isArray(h.days) ||
      h.days.length === 0 ||
      !h.days.every((d) => Number.isInteger(d) && (d as number) >= 0 && (d as number) <= 6)
    ) {
      return null;
    }
    out.hours = { tz: h.tz, from: h.from, to: h.to, days: [...new Set(h.days as number[])].sort() };
  }
  return Object.keys(out).length > 0 ? out : null;
}

/** The weekday (0 = Sunday) and "HH:MM" of a moment in a time zone. */
function localTime(now: number, tz: string): { day: number; time: string } {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: tz,
    weekday: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(new Date(now * 1000));
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? '';
  const day = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(get('weekday'));
  return { day, time: `${get('hour')}:${get('minute')}` };
}

/** Whether every part of the condition holds. Missing context never satisfies a part. */
export function conditionHolds(condition: Condition, context: ConditionContext): boolean {
  if (condition.aal2Within !== undefined) {
    const at = context.aal2At;
    if (typeof at !== 'number' || context.now - at > condition.aal2Within || at > context.now + 60)
      return false;
  }
  if (condition.managedOnly && context.managed !== true) return false;
  if (condition.networks) {
    const ip = context.ip;
    if (typeof ip !== 'string' || !condition.networks.some((range) => inRange(ip, range)))
      return false;
  }
  if (condition.hours) {
    const { day, time } = localTime(context.now, condition.hours.tz);
    if (!condition.hours.days.includes(day)) return false;
    if (time < condition.hours.from || time >= condition.hours.to) return false;
  }
  return true;
}

/** The condition in words, for pages and the activity. */
export function describeCondition(condition: Condition): string {
  const DAY = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const parts: string[] = [];
  if (condition.aal2Within)
    parts.push(
      `second factor in the last ${String(Math.round(condition.aal2Within / 60))} minutes`,
    );
  if (condition.managedOnly) parts.push('managed accounts only');
  if (condition.networks) parts.push(`from ${condition.networks.join(', ')}`);
  if (condition.hours)
    parts.push(
      `${condition.hours.days.map((d) => DAY[d]).join(', ')} ${condition.hours.from}–${condition.hours.to} (${condition.hours.tz})`,
    );
  return parts.join('; ');
}
