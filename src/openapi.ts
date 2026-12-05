/**
 * The OpenAPI 3.1 description of login's HTTP APIs (DESIGN §4.49): the organization API and the
 * platform API. Served at /docs/openapi.json. test/platform-api.test.ts checks that every
 * /api/v1 route the app registers is described here.
 */

type Method = 'get' | 'post';

interface Op {
  method: Method;
  path: string;
  summary: string;
  api: 'organization' | 'platform';
  /** Organization API: the key's access it needs. Platform API: the staff role. */
  needs: 'read' | 'write' | 'support' | 'admin';
  body?: Record<string, unknown>;
  query?: string[];
  created?: boolean;
}

const op = (
  method: Method,
  path: string,
  summary: string,
  api: Op['api'],
  needs: Op['needs'],
  extra: Partial<Op> = {},
): Op => ({ method, path, summary, api, needs, ...extra });

const str = { type: 'string' };
const int = { type: 'integer' };
const bool = { type: 'boolean' };

export const OPERATIONS: readonly Op[] = [
  // ---- Organization API (DESIGN §4.24) ----
  op(
    'get',
    '/api/v1/organization',
    'The organization: name, status, members, services',
    'organization',
    'read',
  ),
  op(
    'get',
    '/api/v1/members',
    'Members with role, managed and directory state',
    'organization',
    'read',
  ),
  op('post', '/api/v1/members/{id}/role', 'Change a member’s role', 'organization', 'write', {
    body: { role: { enum: ['admin', 'auditor', 'member'] } },
  }),
  op(
    'post',
    '/api/v1/members/{id}/deactivate',
    'Deactivate a managed account',
    'organization',
    'write',
  ),
  op(
    'post',
    '/api/v1/members/{id}/reactivate',
    'Lift the organization’s deactivation',
    'organization',
    'write',
  ),
  op(
    'post',
    '/api/v1/members/{id}/sign-out',
    'Sign a managed account out everywhere',
    'organization',
    'write',
  ),
  op(
    'post',
    '/api/v1/members/{id}/remove',
    'Remove a member the organization doesn’t manage',
    'organization',
    'write',
  ),
  op(
    'post',
    '/api/v1/members/{id}/delete',
    'Delete a managed account, in every service',
    'organization',
    'write',
  ),
  op('get', '/api/v1/invitations', 'Open invitations', 'organization', 'read'),
  op('post', '/api/v1/invitations', 'Invite an address', 'organization', 'write', {
    body: { email: str, role: { enum: ['admin', 'auditor', 'member'] } },
    created: true,
  }),
  op('post', '/api/v1/invitations/{id}/revoke', 'Withdraw an invitation', 'organization', 'write'),
  op(
    'get',
    '/api/v1/domains',
    'Domains and whether they are verified and managed',
    'organization',
    'read',
  ),
  op('get', '/api/v1/audit', 'The organization’s audit log, oldest first', 'organization', 'read', {
    query: ['since', 'cursor', 'limit'],
  }),
  op(
    'get',
    '/api/v1/roles',
    'Roles in apps: built-in and the organization’s own',
    'organization',
    'read',
  ),
  op('get', '/api/v1/assignments', 'Roles given, and to whom', 'organization', 'read'),
  op('post', '/api/v1/assignments', 'Give a role', 'organization', 'write', {
    body: {
      role: str,
      principal: { type: 'object' },
      days: int,
      reason: str,
      condition: { type: 'object' },
    },
    created: true,
  }),
  op('post', '/api/v1/assignments/{id}/revoke', 'Take a role back', 'organization', 'write'),

  // ---- Platform API (DESIGN §4.49) ----
  op('get', '/api/v1/admin/users', 'Accounts, searchable, by creation', 'platform', 'support', {
    query: ['q', 'status', 'cursor', 'limit'],
  }),
  op(
    'get',
    '/api/v1/admin/users/{id}',
    'One account, with staff role, password and organizations',
    'platform',
    'support',
  ),
  op(
    'post',
    '/api/v1/admin/users/{id}/sign-out',
    'End every session and app grant',
    'platform',
    'support',
  ),
  op('post', '/api/v1/admin/users/{id}/suspend', 'Suspend an account', 'platform', 'admin'),
  op('post', '/api/v1/admin/users/{id}/reactivate', 'Reactivate an account', 'platform', 'admin'),
  op(
    'post',
    '/api/v1/admin/users/{id}/reset-second-factor',
    'Remove every second factor',
    'platform',
    'admin',
  ),
  op(
    'post',
    '/api/v1/admin/users/{id}/delete',
    'Delete an account, in every service',
    'platform',
    'admin',
  ),
  op('get', '/api/v1/admin/temporary-users', 'Temporary users', 'platform', 'support'),
  op(
    'post',
    '/api/v1/admin/temporary-users',
    'Make a temporary user; answers its address and password once',
    'platform',
    'admin',
    {
      body: {
        label: str,
        purpose: { enum: ['review', 'demo', 'pilot', 'support', 'other'] },
        days: int,
        organization: str,
        second_factor_exempt: bool,
        captcha_exempt: bool,
      },
      created: true,
    },
  ),
  op(
    'post',
    '/api/v1/admin/temporary-users/{id}/password',
    'A new password, answered once',
    'platform',
    'admin',
  ),
  op('post', '/api/v1/admin/temporary-users/{id}/extend', 'Move the expiry', 'platform', 'admin', {
    body: { days: int },
  }),
  op(
    'post',
    '/api/v1/admin/temporary-users/{id}/delete',
    'Delete a temporary user',
    'platform',
    'admin',
  ),
  op('get', '/api/v1/admin/signup', 'Sign-up mode and invitations', 'platform', 'support'),
  op('post', '/api/v1/admin/signup', 'Open or close sign-up', 'platform', 'admin', {
    body: { mode: { enum: ['open', 'invite'] } },
  }),
  op(
    'post',
    '/api/v1/admin/signup/invitations',
    'Invite an address to sign up',
    'platform',
    'admin',
    {
      body: { email: str },
      created: true,
    },
  ),
  op(
    'post',
    '/api/v1/admin/signup/invitations/{id}/remove',
    'Withdraw a sign-up invitation',
    'platform',
    'admin',
  ),
  op('get', '/api/v1/admin/organizations', 'Organizations, by creation', 'platform', 'support', {
    query: ['cursor', 'limit'],
  }),
  op(
    'get',
    '/api/v1/admin/organizations/{id}',
    'One organization, with its services',
    'platform',
    'support',
  ),
  op(
    'post',
    '/api/v1/admin/organizations/{id}/suspend',
    'Suspend an organization',
    'platform',
    'admin',
  ),
  op(
    'post',
    '/api/v1/admin/organizations/{id}/reactivate',
    'Reactivate an organization',
    'platform',
    'admin',
  ),
  op(
    'post',
    '/api/v1/admin/organizations/{id}/delete',
    'Delete an organization (after the grace period)',
    'platform',
    'admin',
  ),
  op(
    'post',
    '/api/v1/admin/organizations/{id}/restore',
    'Restore an organization scheduled for deletion',
    'platform',
    'admin',
  ),
  op('get', '/api/v1/admin/services', 'The service catalog', 'platform', 'support'),
  op(
    'post',
    '/api/v1/admin/services/{id}/enable',
    'Switch a service on for everyone',
    'platform',
    'admin',
  ),
  op(
    'post',
    '/api/v1/admin/services/{id}/disable',
    'Switch a service off for everyone',
    'platform',
    'admin',
  ),
  op(
    'get',
    '/api/v1/admin/mail',
    'Mail delivery over the last week: sent, failed, last error',
    'platform',
    'support',
  ),
  op(
    'post',
    '/api/v1/admin/services/{id}/events/retry',
    'Send a service’s given-up account events again',
    'platform',
    'admin',
  ),
  op(
    'get',
    '/api/v1/admin/settings',
    'Every setting with its value, default and bounds',
    'platform',
    'support',
  ),
  op('get', '/api/v1/admin/deletions', 'The deletion ledger', 'platform', 'support', {
    query: ['state', 'kind', 'limit'],
  }),
  op(
    'post',
    '/api/v1/admin/deletions/{id}/retry',
    'Try a stopped deletion again',
    'platform',
    'admin',
  ),
  op('get', '/api/v1/admin/audit', 'The security log, oldest first', 'platform', 'support', {
    query: ['since', 'cursor', 'limit'],
  }),
];

export function openApiDocument(issuer: string): Record<string, unknown> {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const o of OPERATIONS) {
    const params = [
      ...[...o.path.matchAll(/\{(\w+)\}/g)].map((m) => ({
        name: m[1],
        in: 'path',
        required: true,
        schema: str,
      })),
      ...(o.query ?? []).map((name) => ({ name, in: 'query', required: false, schema: str })),
      ...(o.method === 'post' && o.api === 'platform'
        ? [
            {
              name: 'Idempotency-Key',
              in: 'header',
              required: false,
              schema: str,
              description: 'A repeat within a day answers as the first time.',
            },
          ]
        : []),
    ];
    paths[o.path] = {
      ...(paths[o.path] ?? {}),
      [o.method]: {
        summary: o.summary,
        tags: [o.api === 'platform' ? 'Platform API' : 'Organization API'],
        security: [{ [o.api === 'platform' ? 'platformKey' : 'organizationKey']: [] }],
        description:
          o.api === 'platform'
            ? `Needs a key with the ${o.needs} role${o.needs === 'support' ? ' (or admin)' : ''}.`
            : `Needs a ${o.needs === 'write' ? 'read-and-write' : 'read'} key.`,
        ...(params.length ? { parameters: params } : {}),
        ...(o.body
          ? {
              requestBody: {
                required: true,
                content: {
                  'application/json': { schema: { type: 'object', properties: o.body } },
                },
              },
            }
          : {}),
        responses: {
          [o.created ? '201' : '200']: {
            description: 'OK',
            content: { 'application/json': { schema: { type: 'object' } } },
          },
          '4XX': { $ref: '#/components/responses/Problem' },
        },
      },
    };
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'login APIs',
      version: '1.0.0',
      description:
        'The organization API (keys an organization’s owners make) and the platform API (keys the owner makes on /admin/api-keys). JSON in and out; lists are { data, next_cursor }; errors { error, message }.',
    },
    servers: [{ url: issuer }],
    paths,
    components: {
      securitySchemes: {
        organizationKey: {
          type: 'http',
          scheme: 'bearer',
          description: '2earl_… organization key',
        },
        platformKey: { type: 'http', scheme: 'bearer', description: '2earl_pk_… platform key' },
      },
      responses: {
        Problem: {
          description: 'An error',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { error: str, message: str },
                required: ['error'],
              },
            },
          },
        },
      },
    },
  };
}
