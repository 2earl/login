/**
 * Keyset paging for lists ordered by creation (DESIGN §4.52): a cursor is `<created_at>.<id>` of
 * the last row shown, so a page costs the same however deep it is and rows added meanwhile don't
 * shift it.
 */
export const cursorOf = (at: number, id: string) => `${String(at)}.${id}`;

export function parseCursor(raw: string | undefined | null): { at: number; id: string } | null {
  const m = raw ? /^(\d{1,12})\.([A-Za-z0-9_:.-]{1,100})$/.exec(raw) : null;
  return m ? { at: Number(m[1]), id: m[2] ?? '' } : null;
}

/** Rows shown on a page of /admin/users and /admin/orgs. */
export const ADMIN_PAGE = 100;

/** The page and the cursor of the next one, from `limit + 1` rows. */
export function pageOf<T extends { created_at: number; id: string }>(
  rows: T[],
  limit: number,
): { page: T[]; next: string | null } {
  const page = rows.slice(0, limit);
  const last = page.at(-1);
  return { page, next: rows.length > limit && last ? cursorOf(last.created_at, last.id) : null };
}
