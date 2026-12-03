import { WorkerEntrypoint } from 'cloudflare:workers';
import { normaliseEmail } from './directory';
import { ensureCatalog } from './service-registry';

/**
 * 2earl KYC's people lookup (DESIGN §4.8a): KYC's console names people by email address, not by
 * account ID, and its administrators add staff by searching for them. A named entrypoint bound
 * only by KYC (its wrangler.jsonc); the public Internet and other services can't reach it.
 *
 * What crosses over: account ID, the account's address, its display name and whether it is
 * active. Addresses are those the account has proven (a verified sign-in method) or its primary
 * address. Nothing else (sign-in methods, organizations, factors, history) is returned. For
 * connecting a customer, `searchOrganizations` returns customer organizations with their name,
 * member count and owners' addresses, never their members' list or settings.
 *
 * KYC decides who may search: only its operator's platform administrators (KYC `src/people.ts`).
 * Its customers' members may only resolve one exact address, never search.
 */
export interface DirectoryPerson {
  userId: string;
  email: string | null;
  name: string | null;
  active: boolean;
}

/** A customer organization as KYC's administrators see it when connecting one. */
export interface DirectoryOrganization {
  orgId: string;
  name: string;
  createdAt: number;
  members: number;
  owners: string[];
}

const SEARCH_MIN = 3;
const ORG_SEARCH_MIN = 2;
const SEARCH_MAX = 10;
const PROFILES_MAX = 100;
const ID = /^[A-Za-z0-9_.:@-]{1,100}$/;

const PERSON = `u.id AS userId, u.display_name AS name, u.status,
  COALESCE(u.primary_email,
    (SELECT email FROM identities WHERE user_id = u.id AND email_verified = 1
     ORDER BY CASE provider WHEN 'email' THEN 0 ELSE 1 END LIMIT 1)) AS email`;

interface Row {
  userId: string;
  name: string | null;
  status: string;
  email: string | null;
}
const person = (r: Row): DirectoryPerson => ({
  userId: r.userId,
  email: r.email,
  name: r.name,
  active: r.status === 'active',
});

export class KycDirectory extends WorkerEntrypoint<Env> {
  /**
   * Active accounts whose address or name contains `query` (at least 3 characters), at most 10,
   * by address. Wildcards in the query are literal.
   */
  async search(query: string): Promise<DirectoryPerson[]> {
    await ensureCatalog(this.env.DB);
    const q = typeof query === 'string' ? query.trim() : '';
    if (q.length < SEARCH_MIN || q.length > 254) return [];
    const like = `%${q.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;
    const { results } = await this.env.DB.prepare(
      `SELECT ${PERSON} FROM users u
       WHERE u.status = 'active'
         AND (u.primary_email LIKE ?1 ESCAPE '\\' OR u.display_name LIKE ?1 ESCAPE '\\'
              OR u.id IN (SELECT user_id FROM identities
                          WHERE email LIKE ?1 ESCAPE '\\' AND email_verified = 1))
       ORDER BY email COLLATE NOCASE, u.id LIMIT ?2`,
    )
      .bind(like, SEARCH_MAX)
      .all<Row>();
    return results.map(person);
  }

  /**
   * The one active account with this verified address, or null for an unknown, unverified,
   * suspended or ambiguous one (same rule as Prompt share's lookup).
   */
  async findByEmail(email: string): Promise<DirectoryPerson | null> {
    await ensureCatalog(this.env.DB);
    const address = typeof email === 'string' ? normaliseEmail(email) : null;
    if (!address) return null;
    const { results } = await this.env.DB.prepare(
      `SELECT DISTINCT ${PERSON} FROM identities i JOIN users u ON u.id = i.user_id
       WHERE i.email = ? COLLATE NOCASE AND i.email_verified = 1 AND u.status = 'active'
       LIMIT 2`,
    )
      .bind(address)
      .all<Row>();
    return results.length === 1 && results[0] ? person(results[0]) : null;
  }

  /**
   * Customer organizations for KYC's "connect an existing organization" (DESIGN §4.8a): active
   * customer organizations (never an app's team) whose name contains `query`, whose ID is
   * `query`, or one of whose owners' addresses contains it; at least 2 characters, at most 10,
   * by name. Each with its ID, name, when it was made, how many active members it has, and up to
   * three owners' addresses (what a KYC administrator could already find with `search`).
   * Wildcards in the query are literal.
   */
  async searchOrganizations(query: string): Promise<DirectoryOrganization[]> {
    await ensureCatalog(this.env.DB);
    const q = typeof query === 'string' ? query.trim() : '';
    if (q.length < ORG_SEARCH_MIN || q.length > 254) return [];
    const like = `%${q.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;
    const { results } = await this.env.DB.prepare(
      `SELECT o.id AS orgId, o.name, o.created_at AS createdAt,
              (SELECT COUNT(*) FROM org_members m JOIN users u ON u.id = m.user_id
               WHERE m.org_id = o.id AND u.status = 'active') AS members
       FROM organizations o
       WHERE o.status = 'active' AND o.kind = 'customer'
         AND (o.name LIKE ?1 ESCAPE '\\' OR o.id = ?2
              OR o.id IN (SELECT m.org_id FROM org_members m JOIN users u ON u.id = m.user_id
                          WHERE m.role = 'owner' AND u.status = 'active'
                            AND (u.primary_email LIKE ?1 ESCAPE '\\'
                                 OR u.id IN (SELECT user_id FROM identities
                                             WHERE email LIKE ?1 ESCAPE '\\'
                                               AND email_verified = 1))))
       ORDER BY o.name COLLATE NOCASE, o.id LIMIT ?3`,
    )
      .bind(like, q, SEARCH_MAX)
      .all<{ orgId: string; name: string; createdAt: number; members: number }>();
    if (results.length === 0) return [];
    const owners = await this.env.DB.prepare(
      `SELECT m.org_id AS orgId, ${PERSON} FROM org_members m JOIN users u ON u.id = m.user_id
       WHERE m.role = 'owner' AND u.status = 'active'
         AND m.org_id IN (${results.map(() => '?').join(',')})
       ORDER BY m.joined_at, u.id`,
    )
      .bind(...results.map((r) => r.orgId))
      .all<Row & { orgId: string }>();
    return results.map((r) => ({
      orgId: r.orgId,
      name: r.name,
      createdAt: r.createdAt,
      members: r.members,
      owners: owners.results
        .filter((o) => o.orgId === r.orgId && o.email !== null)
        .slice(0, 3)
        .map((o) => o.email as string),
    }));
  }

  /** Address and name for accounts KYC already knows, at most 100; unknown IDs are left out. */
  async profiles(userIds: string[]): Promise<DirectoryPerson[]> {
    await ensureCatalog(this.env.DB);
    if (!Array.isArray(userIds)) return [];
    const ids = [...new Set(userIds.filter((id) => typeof id === 'string' && ID.test(id)))].slice(
      0,
      PROFILES_MAX,
    );
    if (ids.length === 0) return [];
    const { results } = await this.env.DB.prepare(
      `SELECT ${PERSON} FROM users u WHERE u.id IN (${ids.map(() => '?').join(',')})`,
    )
      .bind(...ids)
      .all<Row>();
    return results.map(person);
  }
}
