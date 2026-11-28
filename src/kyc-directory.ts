import { WorkerEntrypoint } from 'cloudflare:workers';
import { normaliseEmail } from './directory';

/**
 * 2earl KYC's people lookup (DESIGN §4.8a): KYC's console names people by email address, not by
 * account ID, and its administrators add staff by searching for them. A named entrypoint bound
 * only by KYC (its wrangler.jsonc); the public Internet and other services can't reach it.
 *
 * What crosses over: account ID, the account's address, its display name and whether it is
 * active. Addresses are those the account has proven (a verified sign-in method) or its primary
 * address. Nothing else (sign-in methods, organizations, factors, history) is returned.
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

const SEARCH_MIN = 3;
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

  /** Address and name for accounts KYC already knows, at most 100; unknown IDs are left out. */
  async profiles(userIds: string[]): Promise<DirectoryPerson[]> {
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
