import { AsyncLocalStorage } from 'node:async_hooks';
import type { IconName } from './icons';

/**
 * The signed-in app shell (DESIGN §4.5): who is signed in and where they are, for the request
 * being rendered. Set once per request by a middleware in app.ts, read by `page()` in pages.ts,
 * so every account, organization and admin page gets the same navigation without each page
 * function passing it along.
 */

export interface ViewerOrg {
  id: string;
  name: string;
  /** The app whose internal team this is, or null for a customer organization. */
  team: string | null;
}

export interface Viewer {
  name: string | null;
  email: string | null;
  /** 2earl staff role (DESIGN §4.29), for the Admin link. */
  staff: 'owner' | 'admin' | 'support' | null;
  /** Organizations this account belongs to, for the rail switcher (2EARL_THEME "Dashboard layout"). */
  orgs?: ViewerOrg[];
}

export interface ShellContext {
  viewer: Viewer;
  path: string;
}

const store = new AsyncLocalStorage<ShellContext>();

export function withShell<T>(context: ShellContext, run: () => Promise<T>): Promise<T> {
  return store.run(context, run);
}

export function shellContext(): ShellContext | undefined {
  return store.getStore();
}

/** Pages under these paths are part of the signed-in app; everything else stays focused. */
export function isShellPath(path: string): boolean {
  if (path === '/account/managed') return false;
  return (
    path === '/account' ||
    path.startsWith('/account/') ||
    path.startsWith('/orgs') ||
    path === '/admin' ||
    path.startsWith('/admin/')
  );
}

export type NavKey =
  'overview' | 'security' | 'devices' | 'apps' | 'orgs' | 'data' | 'guide' | 'admin';

export const NAV: {
  key: NavKey;
  label: string;
  href: string;
  group: string;
  icon: IconName;
  staffOnly?: boolean;
}[] = [
  { key: 'overview', label: 'Overview', href: '/account', group: '', icon: 'overview' },
  {
    key: 'security',
    label: 'Sign-in & security',
    href: '/account/security',
    group: 'Security',
    icon: 'shield',
  },
  {
    key: 'devices',
    label: 'Devices',
    href: '/account/sessions',
    group: 'Security',
    icon: 'monitor',
  },
  {
    key: 'apps',
    label: 'Connected apps',
    href: '/account/apps',
    group: 'Security',
    icon: 'apps',
  },
  {
    key: 'orgs',
    label: 'Organizations',
    href: '/account/orgs',
    group: 'Workspace',
    icon: 'building',
  },
  { key: 'data', label: 'Your data', href: '/account/data', group: 'Workspace', icon: 'data' },
  { key: 'guide', label: 'Guide', href: '/account/guide', group: 'Help', icon: 'book' },
  {
    key: 'admin',
    label: 'Admin',
    href: '/admin',
    group: '',
    icon: 'admin',
    staffOnly: true,
  },
];

/** Which navigation entry a path belongs to. */
export function navFor(path: string): NavKey {
  if (path.startsWith('/admin')) return 'admin';
  if (path.startsWith('/orgs') || path.startsWith('/account/orgs')) return 'orgs';
  if (path.startsWith('/account/sessions')) return 'devices';
  if (path.startsWith('/account/apps')) return 'apps';
  if (path.startsWith('/account/guide')) return 'guide';
  if (path.startsWith('/account/data') || path.startsWith('/account/delete')) return 'data';
  if (
    path.startsWith('/account/security') ||
    path.startsWith('/account/methods') ||
    path.startsWith('/account/passkeys')
  ) {
    return 'security';
  }
  return 'overview';
}

/** The admin area's own navigation (DESIGN §4.6): who may see each entry is `staffCan`'s. */
export type AdminNavKey =
  | 'overview'
  | 'users'
  | 'orgs'
  | 'invitations'
  | 'signin'
  | 'apps'
  | 'services'
  | 'settings'
  | 'deletions'
  | 'temporary'
  | 'apikeys'
  | 'log'
  | 'team'
  | 'guide';

export const ADMIN_NAV: {
  key: AdminNavKey;
  label: string;
  href: string;
  group: string;
  icon: IconName;
}[] = [
  { key: 'overview', label: 'Overview', href: '/admin', group: '', icon: 'overview' },
  { key: 'users', label: 'Users', href: '/admin/users', group: 'People', icon: 'users' },
  { key: 'team', label: 'Staff', href: '/admin/team', group: 'People', icon: 'user' },
  {
    key: 'temporary',
    label: 'Temporary users',
    href: '/admin/temporary',
    group: 'People',
    icon: 'users',
  },
  {
    key: 'orgs',
    label: 'Organizations',
    href: '/admin/orgs',
    group: 'Customers',
    icon: 'building',
  },
  {
    key: 'invitations',
    label: 'Sign-up',
    href: '/admin/invitations',
    group: 'Access',
    icon: 'mail',
  },
  {
    key: 'signin',
    label: 'Sign-in methods',
    href: '/admin/sign-in',
    group: 'Access',
    icon: 'key',
  },
  { key: 'apps', label: 'Clients & IdP', href: '/admin/apps', group: 'Integrations', icon: 'apps' },
  {
    key: 'services',
    label: 'Services',
    href: '/admin/services',
    group: 'Integrations',
    icon: 'data',
  },
  {
    key: 'apikeys',
    label: 'Platform API',
    href: '/admin/api-keys',
    group: 'Integrations',
    icon: 'key',
  },
  { key: 'log', label: 'Security log', href: '/admin/log', group: 'Operations', icon: 'log' },
  {
    key: 'deletions',
    label: 'Deletions',
    href: '/admin/deletions',
    group: 'Operations',
    icon: 'trash',
  },
  {
    key: 'settings',
    label: 'Settings',
    href: '/admin/settings',
    group: 'Operations',
    icon: 'sliders',
  },
  { key: 'guide', label: 'Admin guide', href: '/admin/guide', group: 'Help', icon: 'book' },
];

/** Which admin entry a path belongs to. */
export function adminNavFor(path: string): AdminNavKey {
  const found = ADMIN_NAV.find((item) => item.href !== '/admin' && path.startsWith(item.href));
  return found?.key ?? 'overview';
}

/** The section of the guide for the page at `path`. */
export function guideHref(path: string): string {
  if (path.startsWith('/admin')) {
    const key = path.replace(/^\/admin\/?/, '').split('/')[0] ?? '';
    const map: Record<string, string> = {
      '': 'overview',
      users: 'users',
      team: 'team',
      orgs: 'orgs',
      invitations: 'invitations',
      'sign-in': 'signin',
      apps: 'apps',
      services: 'services',
      settings: 'settings',
      deletions: 'deletions',
      temporary: 'temporary',
      'api-keys': 'apikeys',
      log: 'log',
    };
    return `/admin/guide#${map[key] ?? 'overview'}`;
  }
  if (path.startsWith('/orgs')) return '/account/guide#orgs';
  const key = path.replace(/^\/account\/?/, '').split('/')[0] ?? '';
  const map: Record<string, string> = {
    '': 'overview',
    security: 'security',
    methods: 'security',
    sessions: 'devices',
    apps: 'apps',
    orgs: 'orgs',
    data: 'data',
    delete: 'data',
  };
  return `/account/guide#${map[key] ?? 'start'}`;
}
