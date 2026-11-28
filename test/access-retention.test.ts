import { env, exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { ACCESS_HISTORY_SECONDS, oldAccessHistoryStatements } from '../src/authz/requests';
import { REVIEW_RETENTION_SECONDS, oldReviewsStatement } from '../src/authz/reviews';
import { DAILY_CRON } from '../src/index';
import { T0, member, org, resetAuthz, user } from './authz-fixtures';

/** How long requests, support grants and reviews are kept (DESIGN §4.32, DATA_PROTECTION §2). */

const DAY = 24 * 60 * 60;
const NOW = T0 + 400 * DAY;
const OLD = NOW - ACCESS_HISTORY_SECONDS - DAY;
const RECENT = NOW - ACCESS_HISTORY_SECONDS + DAY;

async function request(id: string, status: string, createdAt: number, decidedAt: number | null) {
  await env.DB.prepare(
    `INSERT INTO access_requests (id, org_id, requester, role, service, hours, reason, status,
       decided_at, created_at, expires_at)
     VALUES (?, 'org_a', 'usr_a', 'emanet:viewer', 'emanet', 1, 'look into a case', ?, ?, ?, ?)`,
  )
    .bind(id, status, decidedAt, createdAt, createdAt + 7 * DAY)
    .run();
}

async function support(id: string, expiresAt: number, endedAt: number | null) {
  await env.DB.prepare(
    `INSERT INTO support_access (id, org_id, service, granted_by, reason, created_at, expires_at, ended_at)
     VALUES (?, 'org_a', 'emanet', 'usr_a', 'help with an import', ?, ?, ?)`,
  )
    .bind(id, expiresAt - 3600, expiresAt, endedAt)
    .run();
}

async function review(id: string, startedAt: number, finishedAt: number | null) {
  await env.DB.prepare(
    `INSERT INTO access_reviews (id, org_id, started_by, started_at, finished_at)
     VALUES (?, 'org_a', 'usr_a', ?, ?)`,
  )
    .bind(id, startedAt, finishedAt)
    .run();
  await env.DB.prepare(
    `INSERT INTO access_review_items (review_id, assignment_id, principal, role, service)
     VALUES (?, 'asg_x', 'usr_a', 'emanet:viewer', 'emanet')`,
  )
    .bind(id)
    .run();
}

async function ids(table: string): Promise<string[]> {
  const rows = await env.DB.prepare(`SELECT id FROM ${table} ORDER BY id`).all<{ id: string }>();
  return rows.results.map((r) => r.id);
}

describe('access history retention', () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM access_review_items'),
      env.DB.prepare('DELETE FROM access_reviews'),
      env.DB.prepare('DELETE FROM access_requests'),
      env.DB.prepare('DELETE FROM support_access'),
    ]);
    await resetAuthz();
    await user('usr_a');
    await org('org_a');
    await member('org_a', 'usr_a', 'owner');
  });

  it('deletes requests 90 days after they were decided, withdrawn or lapsed', async () => {
    // Decided long ago.
    await request('arq_1', 'denied', OLD - DAY, OLD);
    // Asked long ago, decided recently: kept.
    await request('arq_2', 'approved', OLD - 30 * DAY, RECENT);
    // Withdrawn (no decision time), asked long ago.
    await request('arq_3', 'withdrawn', OLD, null);
    // Never decided: lapsed 7 days after asking; that was long ago.
    await request('arq_4', 'open', OLD - 7 * DAY, null);
    // Never decided, lapsed recently: kept.
    await request('arq_5', 'open', RECENT - 7 * DAY, null);
    await env.DB.batch(oldAccessHistoryStatements(env.DB, NOW));
    expect(await ids('access_requests')).toEqual(['arq_2', 'arq_5']);
  });

  it('deletes support grants 90 days after they ended or ran out', async () => {
    await support('sup_1', OLD, null);
    // Ended early, long ago, though it would have run out recently.
    await support('sup_2', RECENT, OLD);
    await support('sup_3', RECENT, null);
    await env.DB.batch(oldAccessHistoryStatements(env.DB, NOW));
    expect(await ids('support_access')).toEqual(['sup_3']);
  });

  it('deletes reviews a year after they finished, with their items', async () => {
    const yearAgo = NOW - REVIEW_RETENTION_SECONDS;
    await review('arv_1', yearAgo - 10 * DAY, yearAgo - DAY);
    // Started over a year ago, finished within it: kept.
    await review('arv_2', yearAgo - 10 * DAY, yearAgo + DAY);
    // Left open for over a year.
    await review('arv_3', yearAgo - DAY, null);
    await oldReviewsStatement(env.DB, NOW).run();
    expect(await ids('access_reviews')).toEqual(['arv_2']);
    const items = await env.DB.prepare('SELECT review_id FROM access_review_items').all();
    expect(items.results).toEqual([{ review_id: 'arv_2' }]);
  });

  it('runs on the daily cron', async () => {
    const now = Math.floor(Date.now() / 1000);
    await request(
      'arq_old',
      'denied',
      now - ACCESS_HISTORY_SECONDS - 2 * DAY,
      now - ACCESS_HISTORY_SECONDS - DAY,
    );
    await request('arq_new', 'denied', now - DAY, now - DAY);
    await exports.default.scheduled({
      cron: DAILY_CRON,
      scheduledTime: Date.now(),
      noRetry: () => undefined,
    });
    expect(await ids('access_requests')).toEqual(['arq_new']);
  });
});
