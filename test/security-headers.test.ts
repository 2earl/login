import { describe, expect, it } from 'vitest';
import {
  CAPTCHA_CSP,
  CONSENT_CSP,
  DEFAULT_CSP,
  MFA_CSP,
  applySecurityHeaders,
  cspNonce,
  withScriptNonce,
} from '../src/security-headers';

describe('applySecurityHeaders', () => {
  it('keeps a header a handler already set', () => {
    const headers = new Headers({ 'Cache-Control': 'private, max-age=60' });
    applySecurityHeaders(headers);
    expect(headers.get('Cache-Control')).toBe('private, max-age=60');
  });

  it('keeps a page-specific CSP', () => {
    const headers = new Headers({ 'Content-Security-Policy': CONSENT_CSP });
    applySecurityHeaders(headers);
    expect(headers.get('Content-Security-Policy')).toBe(CONSENT_CSP);
  });

  it('uses the given CSP when none is set', () => {
    const headers = new Headers();
    applySecurityHeaders(headers, CONSENT_CSP);
    expect(headers.get('Content-Security-Policy')).toBe(CONSENT_CSP);
  });
});

describe('Referrer-Policy', () => {
  // Regression: under no-referrer, browsers send `Origin: null` on same-site form posts, which
  // made POST /logout fail its Origin check in production.
  it('is same-origin, so same-site form posts keep their Origin header', async () => {
    const { BASE_HEADERS } = await import('../src/security-headers');
    expect(BASE_HEADERS['Referrer-Policy']).toBe('same-origin');
  });
});

describe('CSP values', () => {
  it('default CSP restricts form targets to this origin', () => {
    expect(DEFAULT_CSP).toContain("form-action 'self'");
  });

  it('consent CSP omits form-action but still forbids framing', () => {
    expect(CONSENT_CSP).not.toContain('form-action');
    expect(CONSENT_CSP).toContain("frame-ancestors 'none'");
  });
});

describe('script nonce (Cloudflare bot detection injects an inline script)', () => {
  const origin = 'https://login.2earl.com';

  it('adds the nonce to an existing script-src and keeps the rest', () => {
    const csp = withScriptNonce(MFA_CSP, 'abc', origin);
    expect(csp).toContain("script-src 'self' 'nonce-abc'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).not.toContain('challenge-platform');
    expect(withScriptNonce(CAPTCHA_CSP, 'abc', origin)).toContain(
      "script-src 'self' https://challenges.cloudflare.com 'nonce-abc'",
    );
  });

  it('gives a policy without scripts only the nonce and Cloudflare’s challenge path', () => {
    const csp = withScriptNonce(DEFAULT_CSP, 'abc', origin);
    expect(csp).toContain(`script-src 'nonce-abc' ${origin}/cdn-cgi/challenge-platform/`);
    expect(csp).toContain(`connect-src ${origin}/cdn-cgi/challenge-platform/`);
    expect(csp).toContain("default-src 'none'");
  });

  it('never allows unsafe-inline', () => {
    for (const policy of [DEFAULT_CSP, CONSENT_CSP, MFA_CSP, CAPTCHA_CSP]) {
      expect(withScriptNonce(policy, 'abc', origin)).not.toContain('unsafe-inline');
    }
  });

  it('makes a fresh 128-bit nonce each time', () => {
    const a = cspNonce();
    expect(atob(a)).toHaveLength(16);
    expect(cspNonce()).not.toBe(a);
  });
});
