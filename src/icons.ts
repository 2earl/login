/**
 * Line icons for the signed-in app (24px grid, drawn with `currentColor`). Drawn for 2earl, not
 * copied from an icon set. An icon is never the only way something is said: each sits beside a
 * word, so it is hidden from screen readers.
 */

const PATHS = {
  overview:
    '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  shield: '<path d="M12 3 4.5 6v6c0 4.4 3.2 8.1 7.5 9 4.3-.9 7.5-4.6 7.5-9V6z"/>',
  shieldCheck:
    '<path d="M12 3 4.5 6v6c0 4.4 3.2 8.1 7.5 9 4.3-.9 7.5-4.6 7.5-9V6z"/><path d="m8.75 12 2.25 2.25 4.25-4.5"/>',
  shieldAlert:
    '<path d="M12 3 4.5 6v6c0 4.4 3.2 8.1 7.5 9 4.3-.9 7.5-4.6 7.5-9V6z"/><path d="M12 8v4.5"/><path d="M12 15.75h.01"/>',
  monitor:
    '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8.5 20h7"/><path d="M12 16v4"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.25"/><path d="M11 18h2"/>',
  apps: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.75"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.75"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.75"/><path d="M17 13.5v7"/><path d="M13.5 17h7"/>',
  building:
    '<rect x="4.5" y="3" width="15" height="18" rx="1.5"/><path d="M9 7h.01"/><path d="M15 7h.01"/><path d="M9 11h.01"/><path d="M15 11h.01"/><path d="M9 15h.01"/><path d="M15 15h.01"/><path d="M10.5 21v-3h3v3"/>',
  data: '<ellipse cx="12" cy="5.5" rx="7.5" ry="2.75"/><path d="M4.5 5.5v13c0 1.5 3.4 2.75 7.5 2.75s7.5-1.25 7.5-2.75v-13"/><path d="M4.5 12c0 1.5 3.4 2.75 7.5 2.75s7.5-1.25 7.5-2.75"/>',
  users:
    '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8"/><path d="M18 14.2c2.2.6 3.5 2.6 3.5 5.8"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-7 8-7s8 3 8 7"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 7 8.5 6 8.5-6"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m10.9 12.1 8.6-8.6"/><path d="m16.5 6.5 3 3"/><path d="m14.5 8.5 2 2"/>',
  passkey:
    '<circle cx="9" cy="8" r="4"/><path d="M3 20.5c0-3.3 2.7-6 6-6 1.2 0 2.3.3 3.2.9"/><circle cx="17.5" cy="14.5" r="2.5"/><path d="M17.5 17v4.5"/><path d="M17.5 19.5h2"/>',
  lifebuoy:
    '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3.75"/><path d="m5.6 5.6 3.75 3.75"/><path d="m14.65 14.65 3.75 3.75"/><path d="m18.4 5.6-3.75 3.75"/><path d="m9.35 14.65-3.75 3.75"/>',
  log: '<path d="M8.5 6h12"/><path d="M8.5 12h12"/><path d="M8.5 18h12"/><path d="M3.75 6h.01"/><path d="M3.75 12h.01"/><path d="M3.75 18h.01"/>',
  activity: '<path d="M3 12h4l3-7.5 4 15 3-7.5h4"/>',
  lock: '<rect x="4.5" y="10.5" width="15" height="10.5" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/>',
  globe:
    '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.4 2.5 3.7 5.5 3.7 9s-1.3 6.5-3.7 9c-2.4-2.5-3.7-5.5-3.7-9S9.6 5.5 12 3z"/>',
  sliders:
    '<path d="M4 6.5h9"/><path d="M18.5 6.5H20"/><circle cx="16" cy="6.5" r="2.25"/><path d="M4 12h3"/><path d="M12.5 12H20"/><circle cx="10" cy="12" r="2.25"/><path d="M4 17.5h11"/><circle cx="17.5" cy="17.5" r="2.25"/>',
  download: '<path d="M12 3.5v11"/><path d="m7 10 5 5 5-5"/><path d="M4.5 19.5h15"/>',
  trash:
    '<path d="M4 7h16"/><path d="M9.5 7V4.5h5V7"/><path d="M6 7l1 13.5h10L18 7"/><path d="M10 11v6"/><path d="M14 11v6"/>',
  arrowLeft: '<path d="M19 12H5"/><path d="m11 6-6 6 6 6"/>',
  chevron: '<path d="m9.5 6 6 6-6 6"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="m8.25 12.25 2.5 2.5 5-5.5"/>',
  alertCircle: '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.25"/><path d="M12 16.25h.01"/>',
  plus: '<path d="M12 5v14"/><path d="M5 12h14"/>',
  signOut:
    '<path d="M14.5 4h4a1.5 1.5 0 0 1 1.5 1.5v13a1.5 1.5 0 0 1-1.5 1.5h-4"/><path d="m9.5 16.5 4.5-4.5-4.5-4.5"/><path d="M14 12H3.5"/>',
  admin:
    '<path d="M12 3 4.5 6v6c0 4.4 3.2 8.1 7.5 9 4.3-.9 7.5-4.6 7.5-9V6z"/><circle cx="12" cy="10.5" r="2.5"/><path d="M8.25 16.5c.7-1.6 2.1-2.5 3.75-2.5s3.05.9 3.75 2.5"/>',
  book: '<path d="M5 4.5A1.5 1.5 0 0 1 6.5 3H19v15H6.5A1.5 1.5 0 0 0 5 19.5z"/><path d="M5 19.5A1.5 1.5 0 0 0 6.5 21H19"/><path d="M9 7h6"/><path d="M9 10.5h4"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.25a2.5 2.5 0 0 1 4.9.75c0 1.75-2.4 2.25-2.4 3.75"/><path d="M12 17h.01"/>',
  link: '<path d="M10 13.5a4 4 0 0 0 6 .5l3-3a4 4 0 0 0-5.7-5.7l-1.3 1.3"/><path d="M14 10.5a4 4 0 0 0-6-.5l-3 3a4 4 0 0 0 5.7 5.7l1.3-1.3"/>',
} as const;

export type IconName = keyof typeof PATHS;

export function icon(name: IconName, className = 'icon'): string {
  return (
    `<svg class="${className}" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">` +
    PATHS[name] +
    '</svg>'
  );
}
