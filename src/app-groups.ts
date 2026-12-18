import type { ConnectedApp } from './pages';

/**
 * One app, however many times it was allowed. Each sign-in to an app can leave its own grant
 * (one per browser or device), so a person who uses an app every day has many; they are still one
 * app to them. Apps with the same name and host are the same app (a client registered again,
 * e.g. by dynamic registration, gets a new client ID but is still that app).
 */
export interface AppGroup {
  name: string;
  domain: string | null;
  /** For its icon: the most recently allowed grant's client. */
  clientId: string;
  grantIds: string[];
  /** Everything any of its grants may do, in the order first seen. */
  scopes: string[];
  firstAllowedAt: number;
  lastAllowedAt: number;
}

/** Groups grants by app, most recently allowed first. */
export function groupApps(apps: ConnectedApp[]): AppGroup[] {
  const groups = new Map<string, AppGroup>();
  const newestFirst = [...apps].sort((a, b) => b.allowedAt - a.allowedAt);
  for (const app of newestFirst) {
    const key = `${app.name}\u0000${app.domain ?? ''}`;
    const group = groups.get(key);
    if (!group) {
      groups.set(key, {
        name: app.name,
        domain: app.domain,
        clientId: app.clientId,
        grantIds: [app.grantId],
        scopes: [...new Set(app.scopes)],
        firstAllowedAt: app.allowedAt,
        lastAllowedAt: app.allowedAt,
      });
      continue;
    }
    group.grantIds.push(app.grantId);
    for (const scope of app.scopes) if (!group.scopes.includes(scope)) group.scopes.push(scope);
    group.firstAllowedAt = Math.min(group.firstAllowedAt, app.allowedAt);
  }
  return [...groups.values()];
}
