import { WorkerEntrypoint } from 'cloudflare:workers';
import { createRemoteJWKSet } from 'jose';
import { createApp } from './app';
import { serverErrorPage } from './pages';
import { rayId, redact } from './request-log';
import { refreshSamlMetadata } from './saml-metadata';
import { warnExpiringSso } from './sso-upkeep';
import { GOOGLE_JWKS_URL } from './google';
import { authorizationServer, type GrantProps } from './oauth';
import { deliverDeletionNotices } from './deletion-notices';
import { deleteUser, resumeDeletions } from './deletion';
import { expiredTemporaryUsers } from './temporary-users';
import { pruneDevices } from './known-devices';
import { deliverAccountEvents } from './account-events';
import { pruneMailStats } from './mail-health';
import { audit } from './audit';
import { dueDeletions } from './managed';
import { deliverStreams } from './org-audit';
import { resolveServiceForResource } from './service-registry';
import { expiredAssignmentsStatement } from './authz/store';
import { oldAccessHistoryStatements } from './authz/requests';
import { oldReviewsStatement } from './authz/reviews';
import { cleanUpServiceAccounts } from './service-accounts';
import { verifyStsJwt } from './sts-jwt';
import { boundKey, challenge, checkAccessToken } from './token-check';
import { ready } from './runtime';
import { setInstanceEnv } from './instance';
import { accountLocale, saveAccountLocale } from './preferences';

export { PromptshareDirectory } from './directory';
export { KycDirectory } from './kyc-directory';
export { Directory } from './people-directory';
export { OrganizationDirectory } from './org-directory';
export { StaffDirectory } from './staff-directory';
export { OrganizationProvisioning } from './org-provisioning';
export { Authorization } from './authz/entrypoint';
export { ServiceAccounts } from './service-accounts-entrypoint';

const app = createApp({
  fetch: (input, init) => fetch(input, init),
  googleJwks: createRemoteJWKSet(new URL(GOOGLE_JWKS_URL)),
  now: () => Math.floor(Date.now() / 1000),
});

const AUDIT_RETENTION_SECONDS = 90 * 24 * 60 * 60;
const PURGE_CURSOR_KEY = 'purge-cursor';
/** The daily clean-up trigger; must match wrangler.jsonc. */
export const DAILY_CRON = '17 3 * * *';

/**
 * The login Worker. Public HTTP goes to `fetch`. `validateToken` is an RPC method for the MCP
 * gateway's Service Binding only: it is never reachable from the Internet (DESIGN §4.4).
 */
export default class LoginWorker extends WorkerEntrypoint<Env> {
  override async fetch(request: Request): Promise<Response> {
    try {
      return await app.fetch(request, this.env, this.ctx);
    } catch (error) {
      // Outside the app's own handler (it catches its routes' errors): logged, and a page
      // instead of Cloudflare's "Worker threw exception".
      const err = error instanceof Error ? error : new Error(String(error));
      console.error(
        JSON.stringify({
          event: 'fatal',
          name: err.name,
          message: redact(err.message),
          ray: rayId(request),
        }),
      );
      return new Response(serverErrorPage(rayId(request)), {
        status: 500,
        headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
      });
    }
  }

  /**
   * Validates an access token for one resource. The gateway passes its own canonical resource;
   * a token issued for any other audience is rejected by the library.
   */
  async validateToken(resource: string, token: string) {
    // A resource this server doesn't issue tokens for is a misconfigured gateway, not a bad token:
    // fail closed with an error (the gateway answers 503) rather than null (a 401 the client would
    // answer by signing in again, forever). Checked here, so the error is an ordinary RPC exception.
    if (!(await resolveServiceForResource(this.env, resource))) {
      throw new Error('resource must name one registered protected resource');
    }
    const now = Math.floor(Date.now() / 1000);
    const validated =
      (await authorizationServer(this.env).validateToken<GrantProps>(resource, token, this.env)) ??
      (await verifyStsJwt(this.env, now, resource, token));
    // A DPoP-bound token is never accepted as a bearer token: validateRequest checks its proof.
    if (!validated || boundKey(validated.props)) return null;
    if (validated.props.stsExpiresAt !== undefined && now >= validated.props.stsExpiresAt) {
      return null;
    }
    return {
      ...(validated as {
        props: GrantProps;
        audience: string;
        expiresAt: number;
        scope: string[];
        userId: string;
        clientId: string;
      }),
      expiresAt: Math.min(validated.expiresAt, validated.props.stsExpiresAt ?? validated.expiresAt),
    };
  }

  /**
   * Validates the access token of one request to a resource (DESIGN §4.15): `Authorization` with
   * `Bearer` or `DPoP`, and the `DPoP` proof header. For resources that check DPoP proofs
   * (`dpop: true` in src/services.ts). The answer names the error and the `WWW-Authenticate` value
   * to send, so the resource needs no DPoP code of its own.
   */
  async validateRequest(
    resource: string,
    request: { authorization: string | null; dpop: string | null; method: string; url: string },
  ) {
    if (!(await resolveServiceForResource(this.env, resource))) {
      throw new Error('resource must name one registered protected resource');
    }
    const checked = await checkAccessToken(
      this.env,
      Math.floor(Date.now() / 1000),
      resource,
      request,
    );
    return checked.ok
      ? { ok: true as const, token: checked.token }
      : {
          ok: false as const,
          error: checked.error,
          description: checked.description,
          wwwAuthenticate: challenge(checked.error),
        };
  }

  /**
   * The account's language (DESIGN §4.31), for 2earl's apps: they show their pages in it, so a
   * language chosen in any app (or here) is every app's. `userId` is the account ID that
   * `validateToken` answers. Null when the account has none or isn't active.
   */
  async accountLocale(userId: string): Promise<string | null> {
    if (typeof userId !== 'string' || !userId) return null;
    return accountLocale(this.env.DB, userId);
  }

  /**
   * Saves the account's language when someone chooses one in an app; every other app and login
   * show it from their next page. False for a language login doesn't offer or an unknown account.
   */
  async setAccountLocale(userId: string, locale: string): Promise<boolean> {
    if (typeof userId !== 'string' || !userId || typeof locale !== 'string') return false;
    return saveAccountLocale(this.env.DB, Math.floor(Date.now() / 1000), userId, locale);
  }

  /**
   * Cron triggers (wrangler.jsonc). Every 15 minutes: deliver account-deletion notices to the
   * services. Daily: clean-up. Each part runs even if another fails.
   */
  override async scheduled(controller: ScheduledController): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    // The service catalog, for everything below that reads it (DESIGN §4.38).
    setInstanceEnv(this.env);
    await ready(this.env.DB);
    // Every minute: organizations' audit streams (DESIGN §4.23).
    const streams = await deliverStreams(this.env, fetch, now).catch((error: unknown) => {
      console.error('audit streams failed', error instanceof Error ? error.name : 'unknown');
      return null;
    });
    if (streams && streams.failed > 0) console.warn('audit streams failing', streams.failed);
    // Every 15 minutes: deletion notices to services.
    const minute = new Date(controller.scheduledTime).getUTCMinutes();
    if (controller.cron === DAILY_CRON || minute % 15 === 0) {
      const notices = await deliverDeletionNotices(this.env, now).catch((error: unknown) => {
        console.error('deletion notices failed', error instanceof Error ? error.name : 'unknown');
        return null;
      });
      if (notices && (notices.failed > 0 || notices.waiting > 0)) {
        console.warn('deletion notices pending', notices.failed, notices.waiting);
      }
      // Account events services subscribed to (DESIGN §4.51).
      await deliverAccountEvents(this.env, now).catch((error: unknown) => {
        console.error('account events failed', error instanceof Error ? error.name : 'unknown');
      });
      // Deletions that failed or were interrupted, and organizations whose grace period is over
      // (DESIGN §4.45).
      await resumeDeletions(this.env, now).catch((error: unknown) => {
        console.error('deletions failed', error instanceof Error ? error.name : 'unknown');
      });
      // Tokens and library clients of deleted service accounts (DESIGN §4.33).
      await cleanUpServiceAccounts(this.env).catch((error: unknown) => {
        console.error(
          'service account clean-up failed',
          error instanceof Error ? error.name : 'unknown',
        );
      });
    }
    if (controller.cron !== DAILY_CRON) return;

    const results = await Promise.allSettled([
      this.env.DB.batch([
        this.env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM login_tx WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM passkey_challenges WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM device_codes WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM org_invitations WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM pushed_requests WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM dpop_proofs WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM saml_states WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM saml_cache WHERE expires_at <= ?').bind(now),
        this.env.DB.prepare('DELETE FROM audit_events WHERE at < ?').bind(
          now - AUDIT_RETENTION_SECONDS,
        ),
        // Role assignments whose time is up (DESIGN §4.32); the engine already ignores them.
        expiredAssignmentsStatement(this.env.DB, now),
        // Requests and support grants 90 days after they end; reviews a year after (§4.32).
        ...oldAccessHistoryStatements(this.env.DB, now),
        oldReviewsStatement(this.env.DB, now),
        this.env.DB.prepare('DELETE FROM client_assertion_jti WHERE expires_at <= ?').bind(now),
      ]),
      (async () => {
        const cursor = (await this.env.OAUTH_KV.get(PURGE_CURSOR_KEY)) ?? undefined;
        const result = await authorizationServer(this.env).purgeExpiredData(this.env, {
          batchSize: 100,
          ...(cursor ? { cursor } : {}),
        });
        if (result.cursor) await this.env.OAUTH_KV.put(PURGE_CURSOR_KEY, result.cursor);
        else await this.env.OAUTH_KV.delete(PURGE_CURSOR_KEY);
      })(),
      deleteDueManagedAccounts(this.env, now),
      deleteExpiredTemporaryUsers(this.env, now),
      pruneDevices(this.env.DB, now),
      pruneMailStats(this.env.DB, now),
      // New signing certificates from the providers' metadata URLs (DESIGN §4.26), then the
      // owners hear ahead of time about what still expires (§4.25).
      (async () => {
        await refreshSamlMetadata(this.env, fetch, now);
        await warnExpiringSso(this.env, now);
      })(),
    ]);
    for (const result of results) {
      if (result.status === 'rejected') {
        console.error(
          'scheduled clean-up failed',
          result.reason instanceof Error ? result.reason.name : 'unknown',
        );
      }
    }
  }
}

/** Temporary users whose time is up (DESIGN §4.47): deleted like any account, services told. */
async function deleteExpiredTemporaryUsers(env: Env, now: number): Promise<void> {
  for (const userId of await expiredTemporaryUsers(env.DB, now)) {
    const result = await deleteUser(env, now, {
      userId,
      reason: 'temporary_expired',
      actor: null,
      ipPrefix: null,
      notify: false,
    });
    if (result.ok) await audit(env.DB, now, 'user.temporary_expired', {});
  }
}

/**
 * Managed accounts a directory removed 30 days ago and nobody reactivated (DESIGN §4.18): deleted
 * like any account, and every service is told.
 */
async function deleteDueManagedAccounts(env: Env, now: number): Promise<void> {
  for (const userId of await dueDeletions(env.DB, now)) {
    const org = await env.DB.prepare('SELECT managed_by FROM users WHERE id = ?')
      .bind(userId)
      .first<{ managed_by: string | null }>();
    const result = await deleteUser(env, now, {
      userId,
      reason: 'directory',
      actor: org?.managed_by ?? null,
      ipPrefix: null,
    });
    if (result.ok) {
      await audit(env.DB, now, 'org.account_deletion_due', {
        detail: { org: org?.managed_by ?? null },
      });
    }
  }
}
