import { describe, expect, it } from 'vitest';
import { groupApps } from '../src/app-groups';

const grant = (grantId: string, name: string, allowedAt: number, scopes: string[] = []) => ({
  grantId,
  clientId: `https://${name.toLowerCase()}.example/client`,
  name,
  domain: `${name.toLowerCase()}.example`,
  scopes,
  allowedAt,
});

describe('connected apps grouped by app', () => {
  it('folds an app’s grants into one, newest app first, with all it may do', () => {
    const groups = groupApps([
      grant('a1', 'Meyl', 100, ['Sign in to Meyl']),
      grant('b1', 'Glama', 300, ['Read your prompts']),
      grant('a2', 'Meyl', 200, ['Sign in to Meyl', 'Sign in to Meyl administration']),
    ]);
    expect(groups.map((g) => g.name)).toEqual(['Glama', 'Meyl']);
    const meyl = groups[1];
    expect(meyl?.grantIds).toEqual(['a2', 'a1']);
    expect(meyl?.firstAllowedAt).toBe(100);
    expect(meyl?.lastAllowedAt).toBe(200);
    expect(meyl?.scopes).toEqual(['Sign in to Meyl', 'Sign in to Meyl administration']);
  });

  it('keeps apps with the same name on different hosts apart', () => {
    const other = { ...grant('c1', 'Meyl', 50), domain: 'meyl.2earl.com' };
    expect(groupApps([grant('a1', 'Meyl', 100), other])).toHaveLength(2);
  });
});
