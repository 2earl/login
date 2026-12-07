import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { hmacHex } from '../src/crypto';
import {
  deleteServiceEverywhere,
  deleteUser,
  listDeletions,
  resumeDeletions,
  scheduleOrganizationDeletion,
} from '../src/deletion';
import {
  DEAD_AFTER_SECONDS,
  deliverDeletionNotices,
  nextAttempt,
  rotateWebhookSecret,
} from '../src/deletion-notices';
import { setOAuthClock } from '../src/oauth';
import { createOrganization } from '../src/orgs';
import { createServiceAccount } from '../src/service-accounts';
import { ensureCatalog, upsertService } from '../src/service-registry';
import { enrolInApps } from './enrol';
import { RES } from './resources';
import { FakeGoogle, NOW, count, envOverride, makeApp, resetDatabase, signIn } from './helpers';

/** DESIGN §4.45: one deletion pipeline for every entity. */

const NO_BINDINGS = {
  MCP_GATEWAY_EVENTS: undefined,
  PROMPTSHARE_EVENTS: undefined,
  EMANET_EVENTS: undefined,
  KYC_EVENTS: undefined,
  HR_EVENTS: undefined,
  BOOKS_EVENTS: undefined,
  MEYL_EVENTS: undefined,
};

let userId: string;

beforeEach(async () => {
  setOAuthClock(() => NOW);
  await resetDatabase();
  const google = new FakeGoogle();
  await signIn(makeApp(google), google);
  userId = (await env.DB.prepare('SELECT id FROM users').first<{ id: string }>())?.id ?? '';
});

/** Every text value in every table, to look for an ID that should be gone. */
async function rowsNaming(id: string): Promise<string[]> {
  const { results: tables } = await env.DB.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name <> 'd1_migrations'",
  ).all<{ name: string }>();
  const found: string[] = [];
  for (const { name } of tables) {
    const { results: columns } = await env.DB.prepare(`PRAGMA table_info("${name}")`).all<{
      name: string;
    }>();
    for (const column of columns) {
      const hit = await env.DB.prepare(
        `SELECT COUNT(*) AS n FROM "${name}" WHERE CAST("${column.name}" AS TEXT) LIKE ?`,
      )
        .bind(`%${id}%`)
        .first<{ n: number }>();
      if ((hit?.n ?? 0) > 0) found.push(`${name}.${column.name}`);
    }
  }
  return found;
}

describe('deleting an account', () => {
  it('leaves nothing anywhere that names it, and writes the ledger without it', async () => {
    const orgId = (await createOrganization(env.DB, NOW, userId, 'Acme Bank')) ?? '';
    await enrolInApps(orgId);
    // What the account made or was named in, without foreign keys.
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO iam_policies (id, org_id, name, effect, actions, resources, created_by,
           created_at, updated_at)
         VALUES ('p1', ?, 'Deny', 'deny', '["kyc:*"]', '["*"]', ?, ?, ?)`,
      ).bind(orgId, userId, NOW, NOW),
      env.DB.prepare(
        `INSERT INTO iam_policy_attachments (id, policy_id, org_id, principal_type, principal_id,
           created_by, created_at)
         VALUES ('a1', 'p1', ?, 'user', ?, ?, ?)`,
      ).bind(orgId, userId, userId, NOW),
      env.DB.prepare(
        `INSERT INTO audit_events (id, at, event, actor_user_id, detail)
         VALUES ('e1', ?, 'admin.user_suspended', 'someone-else', ?)`,
      ).bind(NOW, JSON.stringify({ target: userId })),
    ]);
    expect((await rowsNaming(userId)).length).toBeGreaterThan(0);

    const result = await deleteUser(env, NOW, {
      userId,
      reason: 'staff',
      actor: 'staff-member',
      ipPrefix: null,
      notify: false,
    });
    expect(result.ok).toBe(true);
    expect(await rowsNaming(userId)).toEqual([]);
    const [ledger] = await listDeletions(env.DB);
    expect(ledger).toMatchObject({ kind: 'user', state: 'done', reason: 'staff' });
    expect(ledger?.subjectId).toMatch(/^deleted:/);
  });

  it('takes access away first, and finishes on the next run if a step fails', async () => {
    await env.DB.prepare(
      `CREATE TRIGGER block_user_delete BEFORE DELETE ON users
       BEGIN SELECT RAISE(ABORT, 'blocked'); END`,
    ).run();
    const failed = await deleteUser(env, NOW, {
      userId,
      reason: 'self',
      actor: userId,
      ipPrefix: null,
      notify: false,
    });
    expect(failed.ok).toBe(false);
    // The account can't be used, but is still there.
    expect(await count('users', "id = ? AND status = 'suspended'", userId)).toBe(1);
    expect(await count('sessions', 'user_id = ?', userId)).toBe(0);
    expect(await count('deletions', "state = 'failed' AND step = 'rows' AND attempts = 1")).toBe(1);
    // The data is all still there, because the rows step is one transaction.
    expect(await count('identities', 'user_id = ?', userId)).toBe(1);

    await env.DB.prepare('DROP TRIGGER block_user_delete').run();
    expect(await resumeDeletions(env, NOW + 900)).toBe(1);
    expect(await count('users')).toBe(0);
    expect(await count('deletions', "state = 'done'")).toBe(1);
  });
});

describe('deleting an organization', () => {
  it('ends access at once, purges after the grace period, and can be restored before', async () => {
    const orgId = (await createOrganization(env.DB, NOW, userId, 'Acme Bank')) ?? '';
    await enrolInApps(orgId);
    const made = await createServiceAccount(env, NOW, {
      orgId,
      name: 'backend',
      resource: RES.KYC_RESOURCE,
      scopes: ['kyc:sessions.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    expect(made.ok).toBe(true);

    const scheduled = await scheduleOrganizationDeletion(env, NOW, {
      orgId,
      reason: 'owner',
      actor: userId,
      graceDays: 30,
    });
    expect(scheduled).toMatchObject({ ok: true, purgeAfter: NOW + 30 * 86_400 });
    expect(await count('organizations', "status = 'suspended'")).toBe(1);
    expect(
      await scheduleOrganizationDeletion(env, NOW, {
        orgId,
        reason: 'owner',
        actor: userId,
        graceDays: 30,
      }),
    ).toEqual({ ok: false, reason: 'already' });

    await resumeDeletions(env, NOW + 29 * 86_400);
    expect(await count('organizations')).toBe(1);
    await resumeDeletions(env, NOW + 30 * 86_400);
    expect(await count('organizations')).toBe(0);
    expect(await count('service_accounts')).toBe(0);
    // The person stays.
    expect(await count('users')).toBe(1);
  });
});

describe('removing a service everywhere', () => {
  it('turns it off for every organization, deletes its service accounts, then removes it', async () => {
    const orgId = (await createOrganization(env.DB, NOW, userId, 'Acme Bank')) ?? '';
    await enrolInApps(orgId);
    await createServiceAccount(env, NOW, {
      orgId,
      name: 'backend',
      resource: RES.KYC_RESOURCE,
      scopes: ['kyc:sessions.read'],
      credential: { kind: 'secret' },
      createdBy: userId,
    });
    // Put KYC back afterwards: the catalog isn't reset between tests.
    const { results: saved } = await env.DB.prepare(
      "SELECT * FROM registered_services WHERE id = 'kyc'",
    ).all();
    const result = await deleteServiceEverywhere(env, NOW, 'kyc', userId);
    expect(result).toMatchObject({ ok: true, serviceAccounts: 1 });
    expect(await count('registered_services', "id = 'kyc'")).toBe(0);
    expect(await count('org_services', "service = 'kyc'")).toBe(0);
    expect(await count('service_accounts')).toBe(0);
    expect(await count('deletions', "kind = 'service' AND state = 'done'")).toBe(1);
    const row = saved[0] ?? {};
    const columns = Object.keys(row);
    await env.DB.prepare(
      `INSERT INTO registered_services (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')})`,
    )
      .bind(...columns.map((c) => row[c]))
      .run();
    await ensureCatalog(env.DB);
  });
});

describe('notices to services', () => {
  it('back off, never hold up the others, and are given up after two weeks', async () => {
    expect(nextAttempt(NOW, 1)).toBe(NOW + 60);
    expect(nextAttempt(NOW, 4)).toBe(NOW + 480);
    expect(nextAttempt(NOW, 30)).toBe(NOW + 6 * 3600);

    // 150 notices for a service that keeps failing, already backed off, and 200 for one with
    // no way to take them: neither stops a due notice for a service that works.
    const stmts = [];
    for (let i = 0; i < 150; i++) {
      stmts.push(
        env.DB.prepare(
          `INSERT INTO deletion_notices (service, user_id, created_at, attempts, next_attempt_at)
           VALUES ('kyc', ?, ?, 3, ?)`,
        ).bind(`u${String(i)}`, NOW - 100, NOW + 3600),
      );
    }
    for (let i = 0; i < 200; i++) {
      stmts.push(
        env.DB.prepare(
          `INSERT INTO deletion_notices (service, user_id, created_at, next_attempt_at)
           VALUES ('emanet', ?, ?, 0)`,
        ).bind(`w${String(i)}`, NOW - 200),
      );
    }
    stmts.push(
      env.DB.prepare(
        `INSERT INTO deletion_notices (service, user_id, created_at, next_attempt_at)
         VALUES ('mcp', 'late', ?, ?)`,
      ).bind(NOW, NOW),
    );
    await env.DB.batch(stmts);
    const delivered: string[] = [];
    const result = await deliverDeletionNotices(
      envOverride({
        ...NO_BINDINGS,
        MCP_GATEWAY_EVENTS: {
          deleteUser: (id: string) => {
            delivered.push(id);
            return Promise.resolve();
          },
          exportUser: () => Promise.resolve(null),
        },
        KYC_EVENTS: {
          deleteUser: () => Promise.reject(new TypeError('down')),
          exportUser: () => Promise.resolve(null),
        },
      }),
      NOW,
    );
    expect(delivered).toEqual(['late']);
    expect(result.waiting).toBe(200);

    // A notice that has failed for two weeks is given up, and stays listed.
    await env.DB.prepare(
      `UPDATE deletion_notices SET next_attempt_at = 0, created_at = ? WHERE service = 'kyc'`,
    )
      .bind(NOW - DEAD_AFTER_SECONDS)
      .run();
    await deliverDeletionNotices(
      envOverride({
        ...NO_BINDINGS,
        KYC_EVENTS: {
          deleteUser: () => Promise.reject(new TypeError('down')),
          exportUser: () => Promise.resolve(null),
        },
      }),
      NOW,
    );
    expect(await count('deletion_notices', "service = 'kyc' AND state = 'dead'")).toBe(100);
  });

  it('are signed for a webhook, and not sent to one without a secret', async () => {
    await upsertService(
      env.DB,
      NOW,
      {
        id: 'billing',
        name: 'Billing',
        resource: 'https://billing.example',
        scopes: { 'billing:account': 'Sign in to Billing' },
        deletionWebhookUrl: 'https://billing.example/hooks/login',
      },
      null,
    );
    await ensureCatalog(env.DB);
    await env.DB.prepare(
      `INSERT INTO deletion_notices (service, user_id, created_at, next_attempt_at)
       VALUES ('billing', 'gone', ?, 0)`,
    )
      .bind(NOW)
      .run();
    const requests: Request[] = [];
    const fetcher = (input: RequestInfo | URL, init?: RequestInit) => {
      requests.push(new Request(input, init));
      return Promise.resolve(new Response('ok'));
    };

    // No secret yet: nothing goes out, and the notice waits.
    const unsigned = await deliverDeletionNotices(envOverride(NO_BINDINGS), NOW, fetcher);
    expect(unsigned.failed).toBe(1);
    expect(requests).toHaveLength(0);
    expect(
      await env.DB.prepare(
        "SELECT last_error FROM deletion_notices WHERE service = 'billing'",
      ).first('last_error'),
    ).toBe('webhook_no_secret');

    const secret = (await rotateWebhookSecret(env, 'billing')) ?? '';
    expect(secret).toMatch(/^whsec_/);
    await env.DB.prepare(
      "UPDATE deletion_notices SET next_attempt_at = 0 WHERE service = 'billing'",
    ).run();
    const signed = await deliverDeletionNotices(envOverride(NO_BINDINGS), NOW, fetcher);
    expect(signed.delivered).toBe(1);
    const request = requests[0];
    const body = (await request?.text()) ?? '';
    expect(JSON.parse(body)).toMatchObject({ event: 'user.deleted', userId: 'gone' });
    const header = request?.headers.get('X-2earl-Signature') ?? '';
    const [t, v1] = header.split(',').map((part) => part.split('=')[1]);
    expect(Number(t)).toBe(NOW);
    expect(v1).toBe(await hmacHex(secret, `${String(t)}.${body}`));
    expect(await count('deletion_notices', "service = 'billing'")).toBe(0);
  });
});
