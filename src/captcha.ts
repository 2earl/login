import { setting, settingText } from './config';
import { decryptSecret, encryptSecret } from './mfa';

/**
 * Captcha on the forms bots abuse (DESIGN §4.46): Cloudflare Turnstile. The site key is a text
 * setting (or `TURNSTILE_SITE_KEY`); the secret key is written once on /admin/settings and kept
 * encrypted (or `TURNSTILE_SECRET_KEY`). Until both exist no form asks: the service works without
 * a captcha rather than locking everyone out. Which forms ask is a setting per form.
 *
 * The answer is checked here, never in the browser: Siteverify must say `success`, for the form's
 * own `action`, for this host name.
 */

export type CaptchaForm = 'signup' | 'password_signin' | 'email_code' | 'forgot';

export const TURNSTILE_SCRIPT = 'https://challenges.cloudflare.com/turnstile/v0/api.js';
const SITEVERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const SECRET_KEY = 'captcha.secret_enc';
const CONTEXT = 'turnstile-secret';

const FORM_SETTING = {
  signup: 'captcha.signup',
  password_signin: 'captcha.password_signin',
  email_code: 'captcha.email_code',
  forgot: 'captcha.forgot',
} as const;

const envSecret = (env: Env): string | null => {
  const raw = (env as unknown as Record<string, unknown>).TURNSTILE_SECRET_KEY;
  return typeof raw === 'string' && raw.length > 0 ? raw : null;
};

async function storedSecret(env: Env): Promise<string | null> {
  const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
    .bind(SECRET_KEY)
    .first<{ value: string }>();
  if (!row) return envSecret(env);
  try {
    return await decryptSecret(env.MFA_ENCRYPTION_KEY, CONTEXT, row.value);
  } catch {
    return envSecret(env);
  }
}

/** Whether a secret key is set (in settings or as a Worker secret). */
export async function captchaSecretSet(env: Env): Promise<boolean> {
  return (await storedSecret(env)) !== null;
}

export async function saveCaptchaSecret(env: Env, now: number, secret: string): Promise<boolean> {
  const value = secret.trim();
  if (value.length < 10 || value.length > 200 || /\s/.test(value)) return false;
  const sealed = await encryptSecret(env.MFA_ENCRYPTION_KEY, CONTEXT, value);
  await env.DB.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
  )
    .bind(SECRET_KEY, sealed, now)
    .run();
  return true;
}

export async function clearCaptchaSecret(env: Env): Promise<boolean> {
  const result = await env.DB.prepare('DELETE FROM settings WHERE key = ?').bind(SECRET_KEY).run();
  return result.meta.changes > 0;
}

/** Forms that ask only after attempts from the network, when `captcha.after_attempts` is set. */
const ADAPTIVE: readonly CaptchaForm[] = ['password_signin', 'email_code'];
const RISKY_EVENTS = ['login.failed', 'login.code_failed', 'login.code_refused', 'login.code_sent'];
const WINDOW_SECONDS = 60 * 60;

/** Who is asking: the network prefix and the time, for the adaptive captcha. */
export interface Requester {
  ip: string | null;
  now: number;
}

/**
 * Whether the network `ip` (a prefix) made enough failed sign-ins or code requests in the last
 * hour to be asked (DESIGN §4.54). Without a network to go by, it is asked.
 */
async function networkIsBusy(env: Env, from: Requester, threshold: number): Promise<boolean> {
  const { ip, now } = from;
  if (!ip) return true;
  const row = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM audit_events
     WHERE ip_prefix = ? AND at > ? AND event IN (${RISKY_EVENTS.map(() => '?').join(', ')})`,
  )
    .bind(ip, now - WINDOW_SECONDS, ...RISKY_EVENTS)
    .first<{ n: number }>();
  return (row?.n ?? 0) >= threshold;
}

/**
 * The site key to show on this form, or null when the form doesn't ask. With `from` (the request's
 * network prefix and time) the password and code forms may skip the captcha for a quiet network.
 */
export async function captchaFor(
  env: Env,
  form: CaptchaForm,
  from?: Requester,
): Promise<string | null> {
  if (setting(FORM_SETTING[form]) !== 1) return null;
  const siteKey = settingText('captcha.site_key', env);
  if (!siteKey) return null;
  if (!(await captchaSecretSet(env))) return null;
  const threshold = setting('captcha.after_attempts');
  if (
    threshold > 0 &&
    from !== undefined &&
    ADAPTIVE.includes(form) &&
    !(await networkIsBusy(env, from, threshold))
  ) {
    return null;
  }
  return siteKey;
}

export type CaptchaResult = 'ok' | 'missing' | 'failed' | 'unavailable';

/**
 * Checks the widget's answer (`cf-turnstile-response`) for `form`. 'ok' also when the form doesn't
 * ask. 'unavailable' (Cloudflare couldn't be asked) passes only with `captcha.fail_open`.
 */
export async function verifyCaptcha(
  env: Env,
  fetchFn: typeof fetch,
  form: CaptchaForm,
  formData: FormData,
  from: Requester,
): Promise<CaptchaResult> {
  if (!(await captchaFor(env, form, from))) return 'ok';
  const ip = from.ip;
  const secret = await storedSecret(env);
  if (!secret) return 'ok';
  const token = formData.get('cf-turnstile-response');
  if (typeof token !== 'string' || token.length === 0 || token.length > 2048) return 'missing';
  const body = new FormData();
  body.set('secret', secret);
  body.set('response', token);
  if (ip) body.set('remoteip', ip);
  body.set('idempotency_key', crypto.randomUUID());
  try {
    const response = await fetchFn(SITEVERIFY, {
      method: 'POST',
      body,
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw new Error(`siteverify_http_${String(response.status)}`);
    const result = await response.json<{
      success?: boolean;
      action?: string;
      hostname?: string;
    }>();
    const host = new URL(env.ISSUER).hostname;
    if (result.success !== true) return 'failed';
    if (result.action !== undefined && result.action !== form) return 'failed';
    if (result.hostname !== undefined && result.hostname !== host) return 'failed';
    return 'ok';
  } catch (error) {
    console.warn('captcha check unavailable', error instanceof Error ? error.name : 'unknown');
    return setting('captcha.fail_open') === 1 ? 'ok' : 'unavailable';
  }
}

/** Whether a result lets the form through. */
export const captchaPassed = (result: CaptchaResult) => result === 'ok';

/** The widget, for inside a form. */
export function captchaWidget(siteKey: string | null, form: CaptchaForm): string {
  if (!siteKey) return '';
  return (
    `<div class="cf-turnstile captcha" data-sitekey="${siteKey.replace(/[^A-Za-z0-9_-]/g, '')}" data-action="${form}" data-theme="auto" data-size="flexible"></div>` +
    '<noscript><p class="note">This form needs JavaScript to show a short check that you’re a person.</p></noscript>'
  );
}
