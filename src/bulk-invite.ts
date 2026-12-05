import { normaliseEmail } from './directory';

/**
 * Inviting many people at once (DESIGN §4.53): a pasted list or a CSV file, one person a line,
 * `email[,role]`. A header line naming the columns is skipped; the role is the form's when a line
 * has none. Separators: comma, semicolon or tab, so spreadsheets in any locale export fine.
 */

export type BulkRole = 'member' | 'admin' | 'auditor';

export type SkipReason =
  | 'not_email'
  | 'bad_role'
  | 'repeated'
  | 'member'
  | 'invited'
  | 'full'
  | 'daily_limit'
  | 'too_many';

export interface BulkLine {
  email: string;
  role: BulkRole;
}

/** Lines taken from one submission; the rest are reported as `too_many`. */
export const BULK_MAX = 100;
/** The largest file or pasted list read, in bytes. */
export const BULK_MAX_BYTES = 64 * 1024;

const ROLES: Record<string, BulkRole> = {
  member: 'member',
  admin: 'admin',
  auditor: 'auditor',
  // The names on the page, in both languages.
  üye: 'member',
  yönetici: 'admin',
  denetçi: 'auditor',
};

export function parseBulk(
  text: string,
  fallbackRole: BulkRole,
): { lines: BulkLine[]; skipped: { email: string; reason: SkipReason }[] } {
  const lines: BulkLine[] = [];
  const skipped: { email: string; reason: SkipReason }[] = [];
  const seen = new Set<string>();
  const rows = text
    .replace(/^\uFEFF/, '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  rows.forEach((row, index) => {
    const [rawEmail = '', rawRole = ''] = row.split(/[,;\t]/).map((cell) =>
      cell
        .trim()
        .replace(/^"(.*)"$/, '$1')
        .trim(),
    );
    // A header: the first line, naming columns instead of an address.
    if (index === 0 && /^(e-?mail|email address|e-posta|adres)$/i.test(rawEmail)) return;
    const email = normaliseEmail(rawEmail);
    if (!email) {
      skipped.push({ email: rawEmail.slice(0, 254), reason: 'not_email' });
      return;
    }
    const role = rawRole ? ROLES[rawRole.toLocaleLowerCase('tr')] : fallbackRole;
    if (!role) {
      skipped.push({ email, reason: 'bad_role' });
      return;
    }
    if (seen.has(email)) {
      skipped.push({ email, reason: 'repeated' });
      return;
    }
    seen.add(email);
    if (lines.length >= BULK_MAX) {
      skipped.push({ email, reason: 'too_many' });
      return;
    }
    lines.push({ email, role });
  });
  return { lines, skipped };
}

/** What the page says about a line that wasn't invited. */
export const SKIP_LABEL: Record<SkipReason, string> = {
  not_email: 'Not an email address',
  bad_role: 'Unknown role: use member, admin or auditor',
  repeated: 'Already in the list',
  member: 'Already a member',
  invited: 'Already invited',
  full: 'The organization is full',
  daily_limit: 'Over today’s invitation limit',
  too_many: 'Over 100 in one go',
};
