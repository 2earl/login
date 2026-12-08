/**
 * Response headers applied to every response from login.2earl.com.
 * See docs/DESIGN.md §7 and docs/THREAT_MODEL.md (B1).
 */

/** Strict default CSP: no scripts, no framing, forms post only to this origin. */
export const DEFAULT_CSP = [
  "default-src 'none'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ');

/**
 * CSP for the consent page. It omits `form-action` because some browsers apply it to the
 * redirect that follows submission, and approving consent redirects to the client's
 * redirect URI (already restricted by exact matching).
 */
export const CONSENT_CSP = [
  "default-src 'none'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ');

/**
 * CSP for the second-factor pages, the only ones with a script: /passkey.js from this origin
 * (WebAuthn needs the browser API), and fetch to this origin only.
 */
export const MFA_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "connect-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ');

/**
 * CSP for pages with Cloudflare Turnstile (DESIGN §4.46): the second-factor policy (passkey.js
 * may be on the sign-in page too) plus Turnstile's script and frame, from Cloudflare only.
 */
export const CAPTCHA_CSP = [
  "default-src 'none'",
  "script-src 'self' https://challenges.cloudflare.com",
  'frame-src https://challenges.cloudflare.com',
  "connect-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ');

/** An HTML response with the captcha CSP. */
export function captchaHtml(html: string, status = 200): Response {
  return new Response(html, {
    status,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': CAPTCHA_CSP },
  });
}

export const BASE_HEADERS: Readonly<Record<string, string>> = {
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  // same-origin, not no-referrer: under no-referrer browsers send `Origin: null` on same-site
  // form posts, which breaks the Origin check on state-changing requests. same-origin still
  // sends nothing to other sites, so codes and state in our URLs cannot leak there.
  'Referrer-Policy': 'same-origin',
  'X-Content-Type-Options': 'nosniff',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Cache-Control': 'no-store',
  // Only 2earl.com is for search engines (DESIGN §4.31): account pages, codes and consent
  // screens stay out of search results.
  'X-Robots-Tag': 'noindex, nofollow',
};

/**
 * Applies the security headers to a response. Headers already set by a handler (for example a
 * page-specific CSP, or the OAuth library's own consent headers) are left untouched.
 */
export function applySecurityHeaders(headers: Headers, csp: string = DEFAULT_CSP): void {
  for (const [name, value] of Object.entries(BASE_HEADERS)) {
    if (!headers.has(name)) headers.set(name, value);
  }
  if (!headers.has('Content-Security-Policy')) headers.set('Content-Security-Policy', csp);
}

/**
 * Cloudflare's bot detection (JavaScript Detections, on with Bot Fight Mode) adds an inline
 * script to every HTML page it serves, which loads more from this path. Cloudflare puts the
 * nonce of our CSP header on what it injects; without one, `script-src 'self'` blocked it and
 * every page logged a CSP violation. See developers.cloudflare.com/cloudflare-challenges/
 * challenge-types/javascript-detections/.
 */
export const CF_CHALLENGE_PATH = '/cdn-cgi/challenge-platform/';

/** A fresh nonce (128 random bits, base64) for one response. */
export function cspNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...bytes));
}

/**
 * The CSP with this response's nonce in `script-src`, so only scripts carrying it run inline
 * (never 'unsafe-inline'). A policy without scripts gets `script-src` and `connect-src` for
 * Cloudflare's challenge path on this origin only.
 */
export function withScriptNonce(csp: string, nonce: string, origin: string): string {
  const directives = csp
    .split(';')
    .map((d) => d.trim())
    .filter(Boolean);
  const challenge = `${origin}${CF_CHALLENGE_PATH}`;
  const find = (name: string) => directives.findIndex((d) => d.split(/\s+/)[0] === name);
  const script = find('script-src');
  if (script >= 0) {
    directives[script] = `${directives[script] ?? ''} 'nonce-${nonce}'`;
  } else {
    directives.push(`script-src 'nonce-${nonce}' ${challenge}`);
  }
  const connect = find('connect-src');
  if (connect < 0) {
    directives.push(`connect-src ${challenge}`);
  } else if (!/\s'self'(\s|$)/.test(directives[connect] ?? '')) {
    directives[connect] = `${directives[connect] ?? ''} ${challenge}`;
  }
  return directives.join('; ');
}
