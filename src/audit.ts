/**
 * Security audit trail (DESIGN §6.1). Never pass tokens, codes, cookies, full URLs or email
 * addresses in `detail`. Writing an audit event never fails the request.
 */
import { enqueueFromAudit } from './account-events';
export type AuditEvent =
  | 'login.started'
  | 'login.succeeded'
  | 'login.denied'
  | 'login.failed'
  | 'login.code_sent'
  | 'login.code_failed'
  | 'login.code_refused'
  | 'identity.added'
  | 'identity.removed'
  | 'allowlist.pinned'
  | 'user.created'
  | 'logout'
  | 'device.approved'
  | 'agent.registered'
  | 'session.ended'
  | 'consent.approved'
  | 'consent.denied'
  | 'consent.reused'
  | 'grant.revoked'
  | 'grant.refused'
  | 'account.exported'
  | 'account.deletion_started'
  | 'account.deletion_stopped'
  | 'user.deleted'
  | 'password.set'
  | 'password.changed'
  | 'password.removed'
  | 'password.reset'
  | 'admin.password_unlocked'
  | 'admin.password_change_required'
  | 'org.deletion_scheduled'
  | 'org.restored'
  | 'org.purged'
  | 'admin.deletion_retried'
  | 'admin.notices_retried'
  | 'admin.webhook_secret_rotated'
  | 'admin.service_removed_everywhere'
  | 'user.deletion_delivered'
  | 'mfa.enrolled'
  | 'mfa.removed'
  | 'mfa.verified'
  | 'mfa.failed'
  | 'mfa.locked'
  | 'mfa.recovery_codes_created'
  | 'mfa.recovery_code_used'
  | 'admin.invitation_added'
  | 'admin.test_account_created'
  | 'admin.test_account_password_reset'
  | 'admin.test_account_deleted'
  | 'admin.temp_user_created'
  | 'admin.temp_user_password_reset'
  | 'admin.temp_user_extended'
  | 'admin.temp_user_deleted'
  | 'user.temporary_expired'
  | 'mfa.device_remembered'
  | 'device.forgotten'
  | 'admin.api_key_created'
  | 'admin.api_key_revoked'
  | 'admin.invitation_removed'
  | 'admin.user_suspended'
  | 'admin.user_reactivated'
  | 'admin.user_deleted'
  | 'admin.mfa_reset'
  | 'admin.client_trusted'
  | 'admin.client_untrusted'
  | 'admin.client_registered'
  | 'admin.client_deleted'
  | 'admin.resource_server_created'
  | 'admin.resource_server_deleted'
  | 'admin.signup_changed'
  | 'admin.sign_in_method_changed'
  | 'admin.org_suspended'
  | 'admin.org_reactivated'
  | 'admin.org_deleted'
  | 'admin.org_viewed'
  | 'admin.user_viewed'
  | 'admin.org_setup_invited'
  | 'admin.org_setup_resent'
  | 'admin.org_setup_withdrawn'
  | 'admin.org_app_enrolled'
  | 'admin.org_app_suspended'
  | 'admin.org_app_resumed'
  | 'admin.org_app_removed'
  | 'admin.team_created'
  | 'admin.service_registered'
  | 'admin.service_updated'
  | 'admin.service_deleted'
  | 'admin.setting_changed'
  | 'admin.user_signed_out'
  | 'admin.staff_granted'
  | 'admin.staff_revoked'
  | 'org.created'
  | 'org.renamed'
  | 'org.deleted'
  | 'org.deletion_delivered'
  | 'org.invited'
  | 'org.invitation_revoked'
  | 'org.invitation_declined'
  | 'org.joined'
  | 'org.role_changed'
  | 'org.member_removed'
  | 'org.left'
  | 'org.ownership_passed'
  | 'org.domain_added'
  | 'org.domain_verified'
  | 'org.domain_removed'
  | 'org.scim_token_created'
  | 'org.scim_token_revoked'
  | 'org.saml_saved'
  | 'org.oidc_saved'
  | 'org.domain_managed'
  | 'org.domain_unmanaged'
  | 'org.require_sso_changed'
  | 'org.policy_changed'
  | 'org.account_managed'
  | 'org.account_kept_personal'
  | 'org.accounts_released'
  | 'org.account_deactivated'
  | 'org.account_reactivated'
  | 'org.account_signed_out'
  | 'org.sso_expiry_warned'
  | 'org.saml_metadata_refreshed'
  | 'org.account_deleted'
  | 'scim.account_created'
  | 'scim.group_created'
  | 'scim.group_updated'
  | 'scim.group_deleted'
  | 'scim.role_changed'
  | 'org.group_role_changed'
  | 'org.apps_restricted'
  | 'org.app_allowed'
  | 'org.app_disallowed'
  | 'org.audit_exported'
  | 'org.audit_stream_changed'
  | 'org.api_key_created'
  | 'org.api_key_revoked'
  | 'scim.account_deactivated'
  | 'scim.account_reactivated'
  | 'scim.account_deletion_scheduled'
  | 'org.account_deletion_due'
  | 'scim.user_created'
  | 'scim.user_updated'
  | 'scim.user_deleted'
  | 'scim.member_added'
  | 'scim.member_removed'
  | 'authz.scope_policy_would_refuse'
  | 'authz.scope_policy_refused'
  | 'admin.scope_policy_changed'
  | 'service_account.used'
  | 'org.service_account_created'
  | 'org.service_account_deleted'
  | 'org.service_account_credential_added'
  | 'org.service_account_credential_removed'
  | 'org.service_account_updated'
  | 'authz.assigned'
  | 'authz.unassigned'
  | 'authz.role_created'
  | 'authz.role_deleted'
  | 'admin.platform_role_given'
  | 'admin.platform_role_taken'
  | 'authz.group_created'
  | 'authz.group_deleted'
  | 'authz.group_member_added'
  | 'authz.group_member_removed'
  | 'authz.access_requested'
  | 'authz.access_request_decided'
  | 'org.support_access_granted'
  | 'org.support_access_ended'
  | 'admin.support_access_used'
  | 'admin.authzen_changed'
  | 'authz.review_started'
  | 'authz.review_finished'
  | 'sts.token_exchanged'
  | 'sts.policy_created'
  | 'sts.policy_deleted'
  | 'oauth.token_revoked'
  | 'oauth.client_registered'
  | 'oidc.backchannel_logout_sent'
  | 'saml_idp.app_created'
  | 'saml_idp.app_deleted'
  | 'saml_idp.sso_issued'
  | 'iam.policy_created'
  | 'iam.policy_deleted'
  | 'iam.policy_attached'
  | 'iam.policy_detached';

export async function audit(
  db: D1Database,
  now: number,
  event: AuditEvent,
  fields: {
    actorUserId?: string | null;
    clientId?: string | null;
    ipPrefix?: string | null;
    detail?: Record<string, string | number | boolean | null>;
  } = {},
): Promise<void> {
  try {
    await db
      .prepare(
        `INSERT INTO audit_events (id, at, event, actor_user_id, client_id, ip_prefix, detail)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        now,
        event,
        fields.actorUserId ?? null,
        fields.clientId ?? null,
        fields.ipPrefix ?? null,
        fields.detail ? JSON.stringify(fields.detail) : null,
      )
      .run();
  } catch (error) {
    console.error('audit write failed', event, error instanceof Error ? error.name : 'unknown');
  }
  // What services subscribed to hear (DESIGN §4.51).
  try {
    await enqueueFromAudit(db, now, event, fields.actorUserId ?? null, fields.detail ?? {});
  } catch (error) {
    console.error('account event failed', event, error instanceof Error ? error.name : 'unknown');
  }
}
