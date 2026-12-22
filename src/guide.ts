import { icon, type IconName } from './icons';
import { escapeHtml, page } from './pages';

/**
 * The guide (DESIGN §4.37): what each screen is for, what can be done there and what to know
 * before doing it, for people (/account/guide) and for 2earl staff (/admin/guide). The top bar's
 * Guide link opens the section of the page someone is on.
 */

interface GuideSection {
  id: string;
  icon: IconName;
  title: string;
  /** The screen it explains, if it is one. */
  href?: string;
  intro: string;
  can: string[];
  know: string[];
}

interface Guide {
  title: string;
  lead: string;
  sections: GuideSection[];
  terms: [string, string][];
  questions: [string, string][];
}

const ACCOUNT: Guide = {
  title: 'Guide',
  lead: 'What each page of your account is for, and what happens when you change something there.',
  sections: [
    {
      id: 'start',
      icon: 'user',
      title: 'Your 2earl account',
      intro:
        'One account signs you in to every 2earl service: Emanet, KYC, Prompt Share and the apps you connect.',
      can: [
        'Sign in with Google, with a code we email you, with a password, or with a passkey once you’ve added one.',
        'Type your work address on the sign-in page: if your organization connected its own sign-in, you go straight there.',
        'Use the menu on the left to move between the parts of your account; the Guide link at the top opens the part you’re on.',
      ],
      know: [
        'Signing in to one 2earl service signs you in to the others in the same browser.',
        'If your organization manages your account, some settings are decided by it, and the page says so.',
      ],
    },
    {
      id: 'overview',
      icon: 'overview',
      title: 'Overview',
      href: '/account',
      intro:
        'Your account at a glance. The security checkup at the top says in one line how safe the account is and lists what is left to do, most important first.',
      can: [
        'Follow a recommendation with its button: add a second factor, add a passkey, create new recovery codes, review your devices.',
        'Open the cards below to go to your second factor, devices, connected apps and organizations.',
      ],
      know: [
        'Red means do it now, amber means soon, blue is worth a look. Green means there is nothing to do.',
      ],
    },
    {
      id: 'security',
      icon: 'shield',
      title: 'Sign-in & security',
      href: '/account/security',
      intro:
        'How you get into your account, and what stops someone else from doing so even if they get into your email or Google account.',
      can: [
        'Add another way to sign in (Google or an email address), or remove one you don’t use.',
        'Add a passkey: your fingerprint, face, screen lock or a security key. It is the safest second factor and also signs you in on its own.',
        'Set up an authenticator app that shows six-digit codes.',
        'Create new recovery codes, and read the recent activity of your account.',
      ],
      know: [
        'Keep your recovery codes somewhere safe, outside this browser: they get you in if you lose your passkey or phone.',
        'Adding or removing a factor asks for your second factor again if you last used it more than 5 minutes ago.',
      ],
    },
    {
      id: 'devices',
      icon: 'monitor',
      title: 'Devices',
      href: '/account/sessions',
      intro: 'Every browser where your account is signed in, with when it was last used.',
      can: ['Sign out a device you don’t recognise, or all devices except this one.'],
      know: [
        'Signing a device out doesn’t disconnect apps. Disconnect them under Connected apps.',
        'If you see a device that isn’t yours, sign it out, then add a second factor.',
      ],
    },
    {
      id: 'apps',
      icon: 'apps',
      title: 'Connected apps',
      href: '/account/apps',
      intro:
        'Apps you allowed to act for you, such as an AI assistant using the 2earl MCP gateway, and what each may do.',
      can: ['Disconnect an app: its access ends within about a minute.'],
      know: [
        'An app only gets what you ticked on the page that asked you. A new permission means asking you again.',
      ],
    },
    {
      id: 'orgs',
      icon: 'building',
      title: 'Organizations',
      href: '/account/orgs',
      intro:
        'The companies and teams you belong to. An organization uses 2earl’s apps together, and its people have roles in it.',
      can: [
        'Members: invite people one by one or in bulk (paste a list or upload a CSV using the template), create managed @2earl.com login accounts with auto-generated passwords (emailed to a real address or copied once), change roles, or remove members.',
        'Activity: see what changed in the organization, download CSV/JSON exports, or stream signed events to your SIEM with optional custom authentication headers and event category filters.',
        'Roles in apps: give people, groups, or service accounts roles in enrolled apps, open time-limited read-only support tickets for 2earl staff, and run access reviews.',
        'IAM policies: define org-scoped explicit Allow/Deny statements, permission boundaries, and simulate effective access for your organization’s users and service accounts.',
        'Domains & SSO: verify your domain, connect SAML/OIDC single sign-on and SCIM directory sync, and configure Security rules (MFA, passkeys, allowed sign-in methods, session length, and IP ranges) — Security rules work right away even without a custom domain or SSO.',
        'Settings: rename the organization, create API keys and service accounts (public key, JWKS URL, federated OIDC, or secret), leave or delete it.',
      ],
      know: [
        'Owners can do everything. Admins manage members. Members use the apps. Auditors can look at everything and change nothing.',
        'Org-created @2earl.com login accounts are login-only (no mailbox) and managed by your organization from day one, so your Security rules apply to them automatically.',
        '2earl support staff cannot view your organization’s app data unless an owner opens a time-limited, read-only support ticket under Roles in apps.',
      ],
    },
    {
      id: 'data',
      icon: 'data',
      title: 'Your data',
      href: '/account/data',
      intro: 'Everything your account holds is yours to take with you or to delete.',
      can: [
        'Download one file with your profile, sign-ins, devices, apps, organizations and what 2earl services hold about you.',
        'Delete your account here and in every 2earl service.',
      ],
      know: ['Deleting can’t be undone. You’ll confirm it on the next page.'],
    },
  ],
  terms: [
    [
      'Passkey',
      'A key that lives on your device and unlocks with your fingerprint, face or screen lock. It works only on login.2earl.com, so a fake site can’t use it.',
    ],
    [
      'Second factor',
      'Something only you have, asked for after you sign in: a passkey or an authenticator app.',
    ],
    [
      'Recovery codes',
      'Ten one-time codes that replace your second factor if you lose it. Each works once.',
    ],
    ['Connected app', 'An app you allowed to use your 2earl account, within what you allowed.'],
    [
      'Single sign-on (SSO)',
      'Signing in through your organization’s own system (Okta, Microsoft Entra ID, Google Workspace) instead of 2earl’s.',
    ],
    [
      'Managed account',
      'An account managed by your organization — either a login-only @2earl.com account created by an owner, or an account at your company’s verified managed domain. Your organization’s Security rules and lifecycle controls apply to it.',
    ],
  ],
  questions: [
    [
      'I lost my phone or my security key.',
      'Sign in and use a recovery code when you’re asked for your second factor. Then remove the lost one under Sign-in & security and add a new one.',
    ],
    [
      'I see a device I don’t know.',
      'Sign it out under Devices, check your ways to sign in, and add a passkey.',
    ],
    [
      'My work address sends me to my company’s sign-in, and it isn’t working.',
      'On the single sign-on page, choose “Send me a code by email instead”. Your organization’s rules decide whether that lets you in.',
    ],
    [
      'How do I leave an organization?',
      'Open it, go to Settings and choose Leave. If you’re its only owner, make someone else an owner first.',
    ],
  ],
};

const ADMIN: Guide = {
  title: 'Admin guide',
  lead: 'How 2earl is run from here: what each admin page is for, and what to do in the situations that come up.',
  sections: [
    {
      id: 'overview',
      icon: 'overview',
      title: 'Overview',
      href: '/admin',
      intro:
        'Start here. “Needs attention” lists what is waiting for staff; the numbers and the apps show how 2earl stands.',
      can: [
        'Open an item in “Needs attention” to go where it is handled.',
        'See each app’s customers and team, the settings that matter and the latest security events.',
      ],
      know: ['An empty “Needs attention” means nothing is waiting for you.'],
    },
    {
      id: 'users',
      icon: 'users',
      title: 'Users',
      href: '/admin/users',
      intro: 'Everyone with a 2earl account.',
      can: [
        'Find someone by email address, name or user ID, filter by status (active, suspended, staff, managed, no second factor), and switch sort order or page size.',
        'Sign someone out everywhere: their sessions end and their apps are disconnected; they can sign in again.',
        'Suspend an account so it can’t sign in, reactivate it, reset its second factor or delete it.',
      ],
      know: [
        'Support can sign people out; only admins and the owner suspend, reset and delete.',
        'Every action is in the security log, and the person is told by email.',
      ],
    },
    {
      id: 'team',
      icon: 'user',
      title: 'Staff',
      href: '/admin/team',
      intro: 'Who runs 2earl with you, and what each of them may do.',
      can: [
        'Make an existing account Admin or Support, or take that back.',
        'See which apps are run by their own team, and open each team.',
      ],
      know: [
        'Only the owner changes who is staff, and staff need a second factor.',
        'An app’s own staff (KYC’s reviewers, say) don’t need to be 2earl staff: put them in the app’s team instead (Organizations → App teams).',
      ],
    },
    {
      id: 'orgs',
      icon: 'building',
      title: 'Organizations',
      href: '/admin/orgs',
      intro:
        'Every company or institution that uses 2earl’s apps, the invitations to set one up, and each app’s team.',
      can: [
        'Invite an organization: its future owner gets an email, signs in, names it and becomes its owner.',
        'Turn an app on for an organization once its agreement is in place; suspend or turn it off later.',
        'View open support access tickets from organization owners and create a temporary support user in one click from Temporary users.',
        'Suspend an organization (it freezes) or delete it.',
        'Make an app’s team: an organization whose members are that app’s staff.',
      ],
      know: [
        'An organization has no rights in an app until the app is turned on for it.',
        'Opening an organization’s page shows in its activity as “2earl staff”, without your name.',
      ],
    },
    {
      id: 'invitations',
      icon: 'mail',
      title: 'Sign-up',
      href: '/admin/invitations',
      intro: 'Whether anyone can create a 2earl account, or only the people you invite.',
      can: [
        'Switch sign-up between open to everyone and by invitation.',
        'Invite an address, or withdraw an invitation.',
      ],
      know: ['Withdrawing an invitation doesn’t sign anyone out; suspend the user for that.'],
    },
    {
      id: 'signin',
      icon: 'key',
      title: 'Sign-in methods',
      href: '/admin/sign-in',
      intro:
        'The ways people can sign in: Google, a code by email and passkeys, and the next ones.',
      can: [
        'Turn a way of signing in off or on for everyone, without a deploy.',
        'See whether a provider’s credentials are in place, and the redirect address to register with it.',
      ],
      know: [
        'You can’t turn off the last way in, or one that would leave you, the owner, without a way in.',
        'Company sign-ins (Okta, Entra ID) are set up by each organization; people who type an address at its domain go straight there.',
      ],
    },
    {
      id: 'apps',
      icon: 'apps',
      title: 'Apps',
      href: '/admin/apps',
      intro: 'The apps that use 2earl to sign people in, and what they may ask for.',
      can: [
        'Mark an app as verified after checking who publishes it, so the consent page says so.',
        'Register an app that can’t publish its own description, and create credentials for resource servers.',
        'Watch, then enforce, that each 2earl app’s own permissions are asked for only by that app.',
      ],
      know: ['Enforce the first-party permissions once only strangers are listed in the report.'],
    },
    {
      id: 'services',
      icon: 'data',
      title: 'Services',
      href: '/admin/services',
      intro:
        'The catalog of 2earl’s services: each one’s address, scopes, permissions and roles. Nothing about a service is written in login’s code.',
      can: [
        'Register a service, or change one, without a deploy.',
        'Disable a service for everyone at once, and enable it again with what organizations set up.',
        'Delete a service nothing depends on.',
      ],
      know: [
        'A service is used by an organization only once you turn it on for that organization, on the organization’s page. Until then the organization doesn’t see it.',
        'A permission means nothing until the app’s own code checks it: change permissions and roles together with the app.',
      ],
    },
    {
      id: 'settings',
      icon: 'sliders',
      title: 'Settings',
      href: '/admin/settings',
      intro:
        'Limits and lifetimes for all of 2earl: sessions, second factor, organizations, machine access, roles.',
      can: [
        'Change a value within its bounds; it counts from the next request.',
        'Put a group back to its defaults.',
      ],
      know: [
        'Lowering a limit takes nothing away: what exists stays, and nothing new is added above the limit.',
        'Every change is in the security log, with the value before and after.',
      ],
    },
    {
      id: 'deletions',
      icon: 'trash',
      title: 'Deletions',
      href: '/admin/deletions',
      intro:
        'Every deletion of an account, organization, service or app, while it runs and after, and the notices services still owe.',
      can: [
        'Restore an organization during its grace period.',
        'Try a deletion again after it stopped, and send given-up notices again.',
      ],
      know: [
        'Access is taken away before data: a deletion that stops halfway leaves nobody signed in.',
        'A finished account deletion no longer names the person: only a random reference stays.',
      ],
    },
    {
      id: 'temporary',
      icon: 'users',
      title: 'Temporary users',
      href: '/admin/temporary',
      intro:
        'Short-lived accounts for app directory reviewers, demos, pilots, or troubleshooting open organization help requests.',
      can: [
        'View open support help requests from customer organizations and spin up a temporary user for that organization in one click.',
        'Create a temporary user with a generated @2earl.com address and password, rotate its password, extend its expiry, or delete it early.',
      ],
      know: [
        'Temporary addresses have no mailbox; copy the password when shown.',
        'Expired temporary users and their data across services are deleted automatically.',
      ],
    },
    {
      id: 'apikeys',
      icon: 'key',
      title: 'Platform API',
      href: '/admin/api-keys',
      intro: 'API keys for automation and support tooling calling /api/v1/admin.',
      can: [
        'Create scoped Admin or Support API keys with optional expiry dates and revoke them immediately.',
      ],
      know: [
        'Keys never act on the owner or other staff and cannot change settings or staff roles.',
      ],
    },
    {
      id: 'log',
      icon: 'log',
      title: 'Security log',
      href: '/admin/log',
      intro:
        'Sign-ins, changes to accounts and organizations, and what staff did, for the last 90 days.',
      can: [
        'Search by email, user ID, IP network, app, or event detail, filter by event category and time range (24h, 7d, 30d, 90d), and page through results.',
      ],
      know: ['Times are in UTC. Addresses are shortened to their network, not kept whole.'],
    },
  ],
  terms: [
    ['Customer', 'An organization that uses at least one of 2earl’s apps.'],
    [
      'App team',
      'An organization whose members are one app’s staff; its owners give them that app’s roles.',
    ],
    [
      'Staff role',
      'Owner, Admin or Support: what someone may do in this admin area and, by default, in each app.',
    ],
    [
      'First-party permission',
      'A permission that belongs to one 2earl app, which only that app may ask for.',
    ],
  ],
  questions: [
    [
      'Someone can’t sign in any more.',
      'Find them under Users. If they lost their second factor, reset it; they add a new one at their next sign-in. If they were suspended by mistake, reactivate them.',
    ],
    [
      'A sign-in looks suspicious.',
      'Sign the person out everywhere under Users, then check the security log for what else that account did.',
    ],
    [
      'A new company wants to use KYC or Emanet.',
      'Organizations → Invite an organization with its future owner’s address. Once they’ve set it up and the agreement is signed, open it and turn the app on.',
    ],
    [
      'A company wants its people to sign in with Okta or Entra ID.',
      'Its owner verifies the domain and connects the provider on the organization’s Domains & SSO page. From then on their addresses go straight to it.',
    ],
    [
      'Someone asks for their data to be deleted.',
      'They can delete their account themselves under Your data. If they can’t sign in, delete it under Users after checking it’s them.',
    ],
  ],
};

function guideHtml(guide: Guide): string {
  const toc = guide.sections
    .map(
      (s) => `<li><a href="#${s.id}">${icon(s.icon)}<span>${escapeHtml(s.title)}</span></a></li>`,
    )
    .join('');
  const sections = guide.sections
    .map(
      (s) =>
        `<section class="card guide-section" id="${s.id}" aria-labelledby="${s.id}-heading">` +
        `<header class="card-head"><span class="card-icon">${icon(s.icon)}</span><div><h2 id="${s.id}-heading">${escapeHtml(s.title)}</h2>` +
        `<p class="section-text">${escapeHtml(s.intro)}</p></div>` +
        (s.href ? `<a class="button secondary small" href="${s.href}">Open this page</a>` : '') +
        '</header>' +
        '<div class="card-body guide-body">' +
        '<div><h3>What you can do</h3>' +
        `<ul class="guide-list">${s.can.map((c) => `<li>${escapeHtml(c)}</li>`).join('')}</ul></div>` +
        '<div><h3>Good to know</h3>' +
        `<ul class="guide-list guide-know">${s.know.map((k) => `<li>${escapeHtml(k)}</li>`).join('')}</ul></div>` +
        '</div></section>',
    )
    .join('');
  return (
    `<header class="page-head"><h1>${escapeHtml(guide.title)}</h1><p class="lede">${escapeHtml(guide.lead)}</p></header>` +
    '<nav class="card guide-toc" aria-labelledby="toc-heading">' +
    '<header class="card-head"><div><h2 id="toc-heading">On this page</h2></div></header>' +
    `<ul class="guide-toc-list">${toc}<li><a href="#terms">${icon('book')}<span>Words used here</span></a></li><li><a href="#questions">${icon('help')}<span>When something happens</span></a></li></ul>` +
    '</nav>' +
    sections +
    '<section class="card" id="terms" aria-labelledby="terms-heading">' +
    `<header class="card-head"><span class="card-icon">${icon('book')}</span><div><h2 id="terms-heading">Words used here</h2></div></header>` +
    `<div class="card-body"><dl class="guide-terms">${guide.terms
      .map(([t, d]) => `<div><dt>${escapeHtml(t)}</dt><dd>${escapeHtml(d)}</dd></div>`)
      .join('')}</dl></div></section>` +
    '<section class="card" id="questions" aria-labelledby="questions-heading">' +
    `<header class="card-head"><span class="card-icon">${icon('help')}</span><div><h2 id="questions-heading">When something happens</h2></div></header>` +
    `<div class="card-body guide-faq">${guide.questions
      .map(
        ([q, a]) =>
          `<details class="disclosure"><summary>${escapeHtml(q)}</summary><p>${escapeHtml(a)}</p></details>`,
      )
      .join('')}</div></section>`
  );
}

export function accountGuidePage(): string {
  return page('Guide', guideHtml(ACCOUNT));
}

export function adminGuidePage(): string {
  return page('Admin guide', guideHtml(ADMIN), { wide: true, section: 'Admin' });
}
