import { LOGIN_AUTHZ } from './authz/login-manifest';
import type { ServiceAuthz, SystemRole } from './authz/types';

/**
 * The 2earl services that accept tokens from this server (DESIGN §4.8). Each declares its own
 * resource URL, its own permissions and where it receives account-deletion notices.
 *
 * Adding a service:
 * 1. an entry here (scopes prefixed with its `id`, worded for the consent page);
 * 2. once the service is deployed: a Service Binding named `deletionBinding` in wrangler.jsonc to
 *    its `AccountEvents` entrypoint (docs/GATEWAY_INTEGRATION.md §5). Notices for deletions made
 *    before the binding exists wait in `deletion_notices` and are delivered then.
 */

export interface Service {
  /** Short, stable identifier. Every scope of the service starts with `${id}:`. */
  id: string;
  /** How the service reads on the consent page and in /admin. */
  name: string;
  /** Canonical resource URL (RFC 8707): the only audience its tokens are issued for. */
  resource(env: Env): string;
  /** Scope → what the user is agreeing to, in their words. */
  scopes: Readonly<Record<string, string>>;
  /**
   * Service Binding to the service's `AccountEvents` entrypoint: `deleteUser(userId)` when an
   * account is deleted, `exportUser(userId)` for "Download your data".
   */
  deletionBinding: string;
  /**
   * Whether the service keeps data for organizations (DESIGN §4.14). If so, deleting an
   * organization reaches its `AccountEvents.deleteOrganization(orgId)` too, like account deletion.
   */
  organizationEvents?: boolean;
  /**
   * Whether the resource checks DPoP proofs (DESIGN §4.15). Only then are its access tokens bound
   * to the client's key; for any other resource a client with a proof gets a bearer token
   * (`token_type: bearer`, RFC 9449 §5), and its refresh token is bound all the same.
   */
  dpop?: boolean;
  /**
   * Narrower addresses of the same service, each its own resource with a subset of its scopes.
   * The MCP gateway serves every 2earl service at `/mcp` and each one alone at `/<service>`
   * (2earl/mcp docs/DESIGN.md §3): a token for one address is useless at another.
   */
  endpoints?: readonly { name: string; resource(env: Env): string; scopes: readonly string[] }[];
  /**
   * The service's permissions and system roles (DESIGN §4.32), for services whose data people
   * share and that ask login what someone may do. Services without one aren't in the
   * authorization API.
   */
  authz?: ServiceAuthz;
  /**
   * Scopes only some clients may ask for (DESIGN §4.32, phase 13c): an app's own sign-in scope is
   * for that app, not for any app that knows its name. Scope → the client IDs allowed. Scopes
   * not listed: any client, after the person's consent.
   */
  firstPartyClients?: Readonly<Record<string, (env: Env) => readonly string[]>>;
}

/** What Emanet Merkez's staff may change, one permission per area . */
const MERKEZ_CHANGES = [
  'emanet:control.partners',
  'emanet:control.agents',
  'emanet:control.deliveries',
  'emanet:control.money',
  'emanet:control.settings',
  'emanet:control.privacy',
] as const;

/** KYC's permissions and roles: a customer's people and API, and the operator's staff. */
const KYC_TENANT_READ = ['kyc:sessions.read'] as const;
const KYC_AUTHZ: ServiceAuthz = {
  permissions: {
    'kyc:sessions.read': 'See the organization’s identity verifications and their status',
    'kyc:sessions.create': 'Start identity verifications for the organization',
    'kyc:identity.read': 'See the identity details of people the organization verified',
    'kyc:evidence.read': 'See the photos taken during the organization’s verifications',
    'kyc:reviews.decide': 'Approve or reject verifications that wait for the organization’s review',
    'kyc:config.write': 'Change the organization’s KYC workflows and webhooks',
    'kyc:usage.read': 'See the organization’s KYC usage, plan and statements',
    'kyc:data.delete': 'Delete verification data the organization holds in 2earl KYC',
    'kyc:operator.read': 'Open 2earl KYC’s back office',
    'kyc:operator.settings': 'Change 2earl KYC’s operator settings and document catalogue',
    'kyc:people.search': 'Look up 2earl accounts by address in 2earl KYC',
    'kyc:tenants.read': 'See KYC customers, their members and delivery logs',
    'kyc:tenants.manage': 'Create, activate and suspend KYC customers and connect their apps',
    'kyc:subscriptions.write': 'Change a KYC customer’s plan',
    'kyc:plans.read': 'See KYC plans and prices',
    'kyc:plans.manage': 'Create and retire KYC plans and prices',
    'kyc:statements.manage': 'Prepare, finalise and export KYC statements',
    'kyc:sensitive.approve': 'Approve a KYC customer for sensitive documents',
    'kyc:audit.read': 'Read KYC’s audit log and erasure requests',
    'kyc:tasks.review': 'Claim and decide back-office review tasks',
    'kyc:tasks.sensitive': 'Decide back-office tasks for sensitive documents',
    'kyc:tasks.lead':
      'Assign and release back-office tasks, see queue metrics, give second approval',
  },
  roles: {
    'kyc:owner': {
      name: 'KYC owner',
      assignable: 'org',
      privileged: true,
      permissions: [
        ...KYC_TENANT_READ,
        // Start a verification from the console (KYC CCR-15): a link to send, nothing to read.
        'kyc:sessions.create',
        'kyc:reviews.decide',
        'kyc:config.write',
        'kyc:usage.read',
        'kyc:data.delete',
      ],
    },
    'kyc:admin': {
      name: 'KYC admin',
      assignable: 'org',
      permissions: [
        ...KYC_TENANT_READ,
        // Start a verification from the console (KYC CCR-15): a link to send, nothing to read.
        'kyc:sessions.create',
        'kyc:reviews.decide',
        'kyc:config.write',
        'kyc:usage.read',
        'kyc:data.delete',
      ],
    },
    'kyc:developer': {
      name: 'KYC developer',
      assignable: 'org',
      permissions: [...KYC_TENANT_READ, 'kyc:config.write', 'kyc:usage.read'],
    },
    'kyc:reviewer': {
      name: 'KYC reviewer',
      assignable: 'org',
      permissions: [...KYC_TENANT_READ, 'kyc:reviews.decide'],
    },
    'kyc:auditor': {
      name: 'KYC auditor',
      assignable: 'org',
      permissions: [...KYC_TENANT_READ, 'kyc:usage.read'],
    },
    // For the organization's servers (service accounts, DESIGN §4.33): the API, not the console.
    'kyc:integration': {
      name: 'KYC integration',
      assignable: 'org',
      privileged: true,
      permissions: [
        ...KYC_TENANT_READ,
        'kyc:sessions.create',
        'kyc:identity.read',
        'kyc:evidence.read',
        'kyc:data.delete',
        'kyc:usage.read',
      ],
    },
    // The 2earl owner, the only operator today: everything the operator's staff can do.
    'kyc:operator': {
      name: 'KYC operator',
      assignable: 'platform',
      privileged: true,
      permissions: [
        'kyc:operator.read',
        'kyc:operator.settings',
        'kyc:people.search',
        'kyc:tenants.read',
        'kyc:tenants.manage',
        'kyc:subscriptions.write',
        'kyc:plans.read',
        'kyc:plans.manage',
        'kyc:statements.manage',
        'kyc:sensitive.approve',
        'kyc:audit.read',
        'kyc:tasks.review',
        'kyc:tasks.sensitive',
        'kyc:tasks.lead',
      ],
    },
    'kyc:platform_admin': {
      name: 'KYC platform admin',
      assignable: 'platform',
      privileged: true,
      permissions: [
        'kyc:operator.read',
        'kyc:operator.settings',
        'kyc:people.search',
        'kyc:tenants.read',
        'kyc:tenants.manage',
        'kyc:subscriptions.write',
        'kyc:plans.read',
      ],
    },
    'kyc:finance': {
      name: 'KYC finance',
      assignable: 'platform',
      privileged: true,
      permissions: [
        'kyc:operator.read',
        'kyc:tenants.read',
        'kyc:subscriptions.write',
        'kyc:plans.read',
        'kyc:plans.manage',
        'kyc:statements.manage',
      ],
    },
    'kyc:compliance': {
      name: 'KYC compliance',
      assignable: 'platform',
      privileged: true,
      permissions: [
        'kyc:operator.read',
        'kyc:tenants.read',
        'kyc:sensitive.approve',
        'kyc:audit.read',
      ],
    },
    'kyc:backoffice_reviewer': {
      name: 'KYC back-office reviewer',
      assignable: 'platform',
      permissions: ['kyc:operator.read', 'kyc:tasks.review'],
    },
    'kyc:sensitive_reviewer': {
      name: 'KYC sensitive-documents reviewer',
      assignable: 'platform',
      privileged: true,
      permissions: ['kyc:operator.read', 'kyc:tasks.review', 'kyc:tasks.sensitive'],
    },
    'kyc:backoffice_lead': {
      name: 'KYC back-office lead',
      assignable: 'platform',
      privileged: true,
      permissions: ['kyc:operator.read', 'kyc:tasks.review', 'kyc:tasks.lead'],
    },
    'kyc:support': {
      name: 'KYC support',
      assignable: 'platform',
      permissions: ['kyc:operator.read', 'kyc:tenants.read'],
    },
  },
  // A member gets nothing in KYC until an owner or admin gives a role (KYC's own rule).
  orgDefaults: { owner: 'kyc:owner', admin: 'kyc:admin', auditor: 'kyc:auditor' },
  staffDefaults: { owner: 'kyc:operator', admin: 'kyc:platform_admin', support: 'kyc:support' },
  // Staff an owner lets in see status and usage, never identities or photos.
  supportRole: 'kyc:auditor',
  // KYC's customers are organizations 2earl enrolled (DESIGN §4.35).
  customers: true,
  // KYC's back office turns KYC on for a customer it activates; one its staff invite, or one who
  // signs up by themselves, is a KYC customer from the start.
  enrolPermission: 'kyc:tenants.manage',
  enrolOnInvite: true,
  // The KYC team: its owner administers; admins and auditors get support's view until given more.
  teamDefaults: { owner: 'kyc:platform_admin', admin: 'kyc:support', auditor: 'kyc:support' },
  scopeGrants: {
    'kyc:console': '*',
    'kyc:sessions.write': ['kyc:sessions.create'],
    'kyc:sessions.read': ['kyc:sessions.read'],
    'kyc:identity.read': ['kyc:identity.read'],
    'kyc:evidence.read': ['kyc:evidence.read'],
    'kyc:data.delete': ['kyc:data.delete'],
    'kyc:config.write': ['kyc:config.write'],
    'kyc:usage.read': ['kyc:usage.read'],
  },
};

/** 2earl HR's permissions and system roles (2earl/hr). */
const HR_AUTHZ: ServiceAuthz = {
  permissions: {
    'hr:jobs.read': 'View job openings',
    'hr:jobs.write': 'Create, edit, publish, and close job openings',
    'hr:candidates.read': 'View candidate applications and structured feedback',
    'hr:candidates.write': 'Move candidate pipeline stages and record feedback',
    'hr:people.read': 'View people directory and onboarding status',
    'hr:people.write': 'Create and update people profiles, SCIM groups, and onboarding',
    'hr:leave.read': 'View leave policies, balances, and requests',
    'hr:leave.write': 'Submit and cancel leave requests',
    'hr:leave.approve': 'Approve or reject leave requests and manage policies',
    'hr:audit.read': 'Read immutable organization audit logs',
    'hr:org.admin': 'Manage organization HR settings, SSO/SCIM, and data retention',
    'hr:tenants.manage': 'Enrol and manage HR tenant organizations (platform)',
    'hr:support.read': 'Inspect tenant status for platform support',
  },
  roles: {
    'hr:org_owner': {
      name: 'HR Organization Owner',
      assignable: 'org',
      privileged: true,
      permissions: [
        'hr:jobs.read',
        'hr:jobs.write',
        'hr:candidates.read',
        'hr:candidates.write',
        'hr:people.read',
        'hr:people.write',
        'hr:leave.read',
        'hr:leave.write',
        'hr:leave.approve',
        'hr:audit.read',
        'hr:org.admin',
      ],
    },
    'hr:people_admin': {
      name: 'People and Compliance Admin',
      assignable: 'org',
      privileged: true,
      permissions: [
        'hr:jobs.read',
        'hr:people.read',
        'hr:people.write',
        'hr:leave.read',
        'hr:leave.write',
        'hr:leave.approve',
        'hr:audit.read',
        'hr:org.admin',
      ],
    },
    'hr:recruiter': {
      name: 'Recruiter',
      assignable: 'org',
      permissions: [
        'hr:jobs.read',
        'hr:jobs.write',
        'hr:candidates.read',
        'hr:candidates.write',
        'hr:people.read',
      ],
    },
    'hr:hiring_manager': {
      name: 'Hiring Manager',
      assignable: 'org',
      permissions: [
        'hr:jobs.read',
        'hr:candidates.read',
        'hr:candidates.write',
        'hr:people.read',
        'hr:leave.read',
        'hr:leave.approve',
      ],
    },
    'hr:viewer': {
      name: 'HR Viewer',
      assignable: 'org',
      permissions: ['hr:jobs.read', 'hr:people.read', 'hr:leave.read', 'hr:leave.write'],
    },
    'hr:support': {
      name: '2earl HR Support',
      assignable: 'platform',
      privileged: true,
      permissions: ['hr:tenants.manage', 'hr:support.read', 'hr:audit.read'],
    },
  },
  orgDefaults: {
    owner: 'hr:org_owner',
    admin: 'hr:people_admin',
    auditor: 'hr:viewer',
    member: 'hr:viewer',
  },
  staffDefaults: {
    owner: 'hr:support',
    admin: 'hr:support',
    support: 'hr:support',
  },
  supportRole: 'hr:viewer',
  customers: true,
  enrolPermission: 'hr:tenants.manage',
  enrolOnInvite: true,
  scopeGrants: {
    'hr:console': '*',
    'hr:jobs.read': ['hr:jobs.read'],
    'hr:jobs.write': ['hr:jobs.read', 'hr:jobs.write'],
    'hr:candidates.read': ['hr:candidates.read'],
    'hr:candidates.write': ['hr:candidates.read', 'hr:candidates.write'],
    'hr:people.read': ['hr:people.read', 'hr:leave.read'],
    'hr:people.write': [
      'hr:people.read',
      'hr:people.write',
      'hr:leave.read',
      'hr:leave.write',
      'hr:leave.approve',
    ],
    'hr:org.admin': ['hr:org.admin', 'hr:audit.read', 'hr:leave.approve'],
  },
};

export const SERVICES: readonly Service[] = [
  {
    id: 'mcp',
    name: '2earl MCP gateway',
    resource: (env) => env.MCP_RESOURCE,
    // The gateway's own scope, and one set per service behind it, prefixed `mcp:<service>.`
    // (2earl/mcp docs/DESIGN.md §4). Write implies read; the gateway enforces the hierarchy.
    scopes: {
      'mcp:tools.read': 'See which tools are available to you',
      'mcp:promptshare.read': 'Read your prompts and public prompts in Prompt share',
      'mcp:promptshare.write': 'Create, change and delete your prompts in Prompt share',
      'mcp:promptshare.state':
        'Save to and read your shared sessions in Prompt share, including ones other people can see',
    },
    deletionBinding: 'MCP_GATEWAY_EVENTS',
    endpoints: [
      {
        // Prompt share's own MCP address, the one its directory listing uses.
        name: 'Prompt share',
        resource: (env) => `${new URL(env.MCP_RESOURCE).origin}/promptshare`,
        scopes: ['mcp:promptshare.read', 'mcp:promptshare.write', 'mcp:promptshare.state'],
      },
    ],
  },
  {
    // Prompt share (2earl/promptshare). Its own data, so its own deletion and export. The scope
    // is for its website's sign-in (phase P2); assistants use the `mcp:promptshare.*` scopes.
    id: 'promptshare',
    name: 'Prompt share',
    resource: (env) => env.PROMPTSHARE_RESOURCE,
    scopes: {
      'promptshare:account': 'Sign in to Prompt share',
    },
    deletionBinding: 'PROMPTSHARE_EVENTS',
    firstPartyClients: {
      'promptshare:account': (env) => [`${env.PROMPTSHARE_RESOURCE}/oauth/client.json`],
    },
  },
  {
    // Emanet (2earl/emanet-core and its apps). One core keeps the data, so one deletion and one
    // export; each app is its own resource with its own scope, so a token for one app is useless
    // at another. Creditors are organizations, so deleting one reaches Emanet too.
    id: 'emanet',
    name: 'Emanet',
    resource: (env) => env.EMANET_KURUMSAL_RESOURCE,
    scopes: {
      'emanet:partner': 'Sign in to Emanet Kurumsal for your organization',
      'emanet:field': 'Sign in to Emanet Saha as a field agent',
      'emanet:control': 'Sign in to Emanet Merkez as 2earl staff',
      // The creditors' API (emanet-kurumsal /api/v1), for the organization's service accounts.
      // Kurumsal takes these only from service accounts, never from a person's token.
      'emanet:cases.read': 'Read your organization’s cases and their timelines in Emanet',
      'emanet:cases.write':
        'Send, change, confirm and withdraw your organization’s cases in Emanet',
      'emanet:events.read': 'Read your organization’s case events in Emanet',
      'emanet:invoices.read': 'Read your organization’s Emanet invoices',
    },
    deletionBinding: 'EMANET_EVENTS',
    organizationEvents: true,
    // Each app signs in with its own metadata document (2earl/emanet-* src/auth.ts).
    firstPartyClients: {
      'emanet:partner': (env) => [`${env.EMANET_KURUMSAL_RESOURCE}/oauth/client.json`],
      'emanet:field': (env) => [`${env.EMANET_SAHA_RESOURCE}/oauth/client.json`],
      'emanet:control': (env) => [`${env.EMANET_MERKEZ_RESOURCE}/oauth/client.json`],
    },
    // What the two apps' `can` maps decided before phase 13 (emanet-kurumsal and emanet-merkez
    // src/core.ts): with no assignments, the defaults give exactly that.
    authz: {
      permissions: {
        'emanet:cases.read': 'See the organization’s cases',
        'emanet:cases.write': 'Add, change, confirm and withdraw cases, and upload files of cases',
        'emanet:integrations.manage':
          'Manage API keys and webhooks, which act for the organization',
        'emanet:control.review': 'Open Emanet Merkez and settle identity reviews',
        'emanet:control.partners': 'Onboard partners and change their terms, prices and fields',
        'emanet:control.agents':
          'Activate, suspend and vet field agents, and change their bank account for payouts',
        'emanet:control.deliveries': 'Confirm or dismiss deliveries to the impound lot',
        'emanet:control.money': 'Issue invoices, record receipts, send payouts and close months',
        'emanet:control.settings': 'Change Emanet’s settings, providers and launch readiness',
        'emanet:control.privacy':
          'Answer privacy requests, erase data, place legal holds and open the sealed archive',
      },
      roles: {
        'emanet:partner_admin': {
          name: 'Partner admin',
          assignable: 'org',
          permissions: ['emanet:cases.read', 'emanet:cases.write', 'emanet:integrations.manage'],
        },
        'emanet:case_manager': {
          name: 'Case manager',
          assignable: 'org',
          permissions: ['emanet:cases.read', 'emanet:cases.write'],
        },
        'emanet:viewer': {
          name: 'Viewer',
          assignable: 'org',
          permissions: ['emanet:cases.read'],
        },
        'emanet:staff_admin': {
          name: 'Merkez admin',
          assignable: 'platform',
          privileged: true,
          permissions: ['emanet:control.review', ...MERKEZ_CHANGES],
        },
        // Money and deliveries, nothing else: not partners, agents' bank accounts or settings.
        'emanet:staff_finance': {
          name: 'Merkez finance',
          assignable: 'platform',
          privileged: true,
          permissions: [
            'emanet:control.review',
            'emanet:control.money',
            'emanet:control.deliveries',
          ],
        },
        'emanet:staff_reviewer': {
          name: 'Merkez reviewer',
          assignable: 'platform',
          permissions: ['emanet:control.review'],
        },
      },
      orgDefaults: {
        owner: 'emanet:partner_admin',
        admin: 'emanet:partner_admin',
        member: 'emanet:case_manager',
        auditor: 'emanet:viewer',
      },
      staffDefaults: {
        owner: 'emanet:staff_admin',
        admin: 'emanet:staff_admin',
        support: 'emanet:staff_reviewer',
      },
      // Staff let in by an owner read, and change nothing.
      supportRole: 'emanet:viewer',
      // Banks and other creditors are enrolled by 2earl (DESIGN §4.35).
      customers: true,
      // Merkez turns Emanet on when it approves a company's onboarding.
      enrolPermission: 'emanet:control.partners',
      // The Emanet team: its owner runs Merkez; admins and auditors review until given more.
      teamDefaults: {
        owner: 'emanet:staff_admin',
        admin: 'emanet:staff_reviewer',
        auditor: 'emanet:staff_reviewer',
      },
      scopeGrants: {
        'emanet:partner': ['emanet:cases.read', 'emanet:cases.write', 'emanet:integrations.manage'],
        'emanet:control': ['emanet:control.review', ...MERKEZ_CHANGES],
        // Field agents' rights are their status in emanet-core, not roles.
        'emanet:field': [],
        'emanet:cases.read': ['emanet:cases.read'],
        'emanet:cases.write': ['emanet:cases.read', 'emanet:cases.write'],
        'emanet:events.read': ['emanet:cases.read'],
        'emanet:invoices.read': ['emanet:cases.read'],
      },
    },
    endpoints: [
      {
        name: 'Emanet Saha',
        resource: (env) => env.EMANET_SAHA_RESOURCE,
        scopes: ['emanet:field'],
      },
      {
        name: 'Emanet Merkez',
        resource: (env) => env.EMANET_MERKEZ_RESOURCE,
        scopes: ['emanet:control'],
      },
    ],
  },
  {
    // 2earl KYC (2earl/kyc): identity verification sold to companies. Its customers are login
    // organizations (since 2026-11-28). People being verified never hold a login account; these
    // scopes are for the KYC console (staff and customer members) and for customers' service
    // accounts.
    id: 'kyc',
    name: '2earl KYC',
    resource: (env) => env.KYC_RESOURCE,
    scopes: {
      'kyc:console': 'Sign in to the 2earl KYC console',
      'kyc:sessions.write': 'Start identity verifications in 2earl KYC for your organization',
      'kyc:sessions.read': 'See the status of your organization’s identity verifications',
      'kyc:identity.read': 'See the identity details of people your organization verified',
      'kyc:evidence.read': 'See the photos taken during your organization’s verifications',
      'kyc:data.delete': 'Delete verification data your organization holds in 2earl KYC',
      'kyc:config.write': 'Change your organization’s KYC workflows and webhooks',
      'kyc:usage.read': 'See your organization’s KYC usage, plan and statements',
    },
    deletionBinding: 'KYC_EVENTS',
    // Deleting an organization stops its KYC customer and erases its people's data (2earl/kyc
    // src/account-events.ts deleteOrganization, KYC_ON_LOGIN K5).
    organizationEvents: true,
    // Only KYC's console may ask for its sign-in scope (DESIGN §4.32).
    firstPartyClients: {
      'kyc:console': (env) => [`${env.KYC_RESOURCE}/console/client.json`],
    },
    // KYC's tenants become login organizations (owner, 2026-11-28; DESIGN §4.32). Its roles,
    // until now in KYC's own tenant_members and staff_members (2earl/kyc docs/ADMIN.md §4),
    // live here. Nothing changes for KYC until it asks login (2earl/kyc, next).
    authz: KYC_AUTHZ,
  },
  {
    id: 'hr',
    name: '2earl HR',
    resource: (env) => env.HR_RESOURCE,
    scopes: {
      'hr:console': 'Sign in to 2earl HR',
      'hr:jobs.read': 'Read job openings',
      'hr:jobs.write': 'Create, update, and publish job openings',
      'hr:candidates.read': 'Read candidate applications and interview feedback',
      'hr:candidates.write': 'Manage candidate pipeline stages and submit feedback',
      'hr:people.read': 'Read employee and contractor directory',
      'hr:people.write': 'Manage employee profiles, onboarding, and leave',
      'hr:org.admin': 'Manage organization HR settings, SSO/SCIM, and compliance',
    },
    deletionBinding: 'HR_EVENTS',
    organizationEvents: true,
    firstPartyClients: {
      'hr:console': (env) => [`${env.HR_RESOURCE}/auth/client.json`],
    },
    authz: HR_AUTHZ,
  },
];

/**
 * login itself, as an OpenID Connect provider (DESIGN §4.11): "Sign in with 2earl" for any site
 * or app. Not a 2earl service: no data of its own to delete or export, so it is not in
 * SERVICES. Its resource is the UserInfo endpoint, the one place its tokens are accepted, and it
 * is the default audience when an OpenID Connect client sends no `resource`.
 */
export const IDENTITY: Service = {
  id: 'login',
  name: 'Your 2earl account',
  resource: (env) => `${env.ISSUER}/userinfo`,
  scopes: {
    openid: 'Sign you in with your 2earl account, with an ID only this app gets',
    profile: 'See your name',
    email: 'See your email address',
    organizations: 'See which organizations you belong to, and your role in each',
  },
  deletionBinding: '',
  // /userinfo checks proofs (src/token-check.ts).
  dpop: true,
  // login's own rules for organizations and staff (DESIGN §4.32).
  authz: LOGIN_AUTHZ,
};

/** Every scope of every service, with its consent wording. */
export const ALL_SCOPES: Readonly<Record<string, string>> = Object.assign(
  {},
  IDENTITY.scopes,
  ...SERVICES.map((service) => service.scopes),
) as Record<string, string>;

/**
 * The service a resource belongs to. For one of its narrower endpoints: the same service, named
 * and scoped as that endpoint, so consent offers and tokens carry only the endpoint's scopes.
 */
export function serviceForResource(env: Env, resource: string | undefined): Service | undefined {
  if (resource === undefined) return undefined;
  if (resource === IDENTITY.resource(env)) return IDENTITY;
  for (const service of SERVICES) {
    if (service.resource(env) === resource) return service;
    const endpoint = service.endpoints?.find((e) => e.resource(env) === resource);
    if (endpoint) {
      return {
        id: service.id,
        name: endpoint.name,
        resource: (e: Env) => endpoint.resource(e),
        scopes: Object.fromEntries(
          endpoint.scopes.map((scope) => [scope, service.scopes[scope] ?? scope]),
        ),
        deletionBinding: service.deletionBinding,
        ...(service.dpop ? { dpop: true } : {}),
        ...(service.authz ? { authz: service.authz } : {}),
        ...(service.firstPartyClients ? { firstPartyClients: service.firstPartyClients } : {}),
      };
    }
  }
  return undefined;
}

/** Every resource tokens may be issued for: each service's, and each of its endpoints'. */
export function allResources(env: Env): string[] {
  return [
    ...SERVICES.flatMap((s) => [
      s.resource(env),
      ...(s.endpoints ?? []).map((e) => e.resource(env)),
    ]),
    IDENTITY.resource(env),
  ];
}

export function serviceById(id: string): Service | undefined {
  return SERVICES.find((s) => s.id === id);
}

/** Plain-language label for a scope; unknown scopes are shown as they are. */
export function scopeLabel(scope: string): string {
  return ALL_SCOPES[scope] ?? scope;
}

/** Only the scopes that belong to `service`: a token for one service never carries another's. */
export function scopesFor(service: Service, scopes: readonly string[]): string[] {
  return scopes.filter((scope) => Object.hasOwn(service.scopes, scope));
}

// ---- Authorization (DESIGN §4.32) ---------------------------------------------------------------

/** The services in the authorization API: login itself, and every service with a manifest. */
export const AUTHZ_SERVICES: readonly (Service & { authz: ServiceAuthz })[] = [
  IDENTITY,
  ...SERVICES,
].filter((s): s is Service & { authz: ServiceAuthz } => s.authz !== undefined);

/** A service's manifest by its ID, or undefined if it has none. */
export function authzOf(serviceId: string): ServiceAuthz | undefined {
  return AUTHZ_SERVICES.find((s) => s.id === serviceId)?.authz;
}

/** A system role by its full ID (`<service>:<name>`). */
export function systemRole(roleId: string): SystemRole | undefined {
  const service = roleId.slice(0, Math.max(0, roleId.indexOf(':')));
  return authzOf(service)?.roles[roleId];
}

/** Whether a service declares this permission. */
export function permissionExists(permission: string): boolean {
  const service = permission.slice(0, Math.max(0, permission.indexOf(':')));
  return Object.hasOwn(authzOf(service)?.permissions ?? {}, permission);
}
