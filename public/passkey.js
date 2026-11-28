// Passkeys on /account/security (add), /mfa (second factor) and the sign-in page (sign in with a
// passkey alone, from a button or from the browser's autofill on the email field). The server
// makes and checks every challenge; this script only carries them between the server and the
// browser's WebAuthn API. Loaded only on those pages (script-src 'self', connect-src 'self').

const supported =
  typeof window.PublicKeyCredential === 'function' &&
  typeof navigator.credentials?.create === 'function';

// The device's own passkey provider: Apple (iCloud Keychain) on a Mac, iPhone or iPad, Google
// (Google Password Manager) elsewhere. Both work everywhere; this only decides what comes first.
const ua = navigator.userAgent;
const uaPlatform = navigator.userAgentData?.platform ?? '';
const isIOS = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
const isChromium = Boolean(navigator.userAgentData) || /Chrome\/|Edg\//.test(ua);
const platform =
  /macOS|iOS/i.test(uaPlatform) || /Macintosh|iPhone|iPad|iPod/.test(ua)
    ? 'apple'
    : /Android/i.test(uaPlatform) || /Android/.test(ua)
      ? 'android'
      : /Windows/i.test(uaPlatform) || /Windows/.test(ua)
        ? 'windows'
        : 'other';
const defaultProvider = platform === 'apple' ? 'apple' : 'google';

// Where to make a passkey of each kind: on this device, or on a phone by QR code when this
// browser can't save to that provider (Apple away from Apple devices, Google from Safari on a
// Mac). iOS asks its own question (iCloud Keychain, or Google if it's turned on in Settings).
function whereFor(provider) {
  if (provider === 'apple') return platform === 'apple' ? 'here' : 'phone';
  if (provider === 'google') {
    if (isIOS) return null;
    return platform === 'apple' && !isChromium ? 'phone' : 'here';
  }
  return null;
}

function fromB64url(text) {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function toB64url(buffer) {
  let binary = '';
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function post(url, body) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    credentials: 'same-origin',
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.message || t('Something went wrong. Try again.'));
  return data;
}

// The page's language (DESIGN §4.31): the server translates the page and its messages; these few
// sentences are the browser's own, so they are translated here.
const WORDS = {
  tr: {
    'Something went wrong. Try again.': 'Bir şeyler ters gitti. Yeniden deneyin.',
    'The passkey request was cancelled or timed out.':
      'Geçiş anahtarı isteği iptal edildi ya da zaman aşımına uğradı.',
    'This passkey is already on your account.': 'Bu geçiş anahtarı zaten hesabınızda.',
    'This browser refused the passkey request.': 'Bu tarayıcı geçiş anahtarı isteğini reddetti.',
    'This browser can’t use a passkey here.': 'Bu tarayıcı burada geçiş anahtarı kullanamıyor.',
    'The passkey request didn’t work. Try again.':
      'Geçiş anahtarı isteği çalışmadı. Yeniden deneyin.',
    'This browser can’t use passkeys.': 'Bu tarayıcı geçiş anahtarlarını kullanamıyor.',
    'Add an Apple passkey with your iPhone': 'iPhone’unuzla Apple geçiş anahtarı ekle',
    'Add a Google passkey with an Android phone': 'Android telefonla Google geçiş anahtarı ekle',
    'Google Password Manager already has your 2earl passkey. One there is enough.':
      'Google Şifre Yöneticisi’nde 2earl geçiş anahtarınız zaten var. Orada bir tane yeterli.',
    'iCloud Keychain already has your 2earl passkey. One there is enough.':
      'iCloud Anahtar Zinciri’nde 2earl geçiş anahtarınız zaten var. Orada bir tane yeterli.',
  },
};
const t = (text) => WORDS[document.documentElement.lang]?.[text] ?? text;

function explain(error, button) {
  if (error?.name === 'NotAllowedError')
    return t('The passkey request was cancelled or timed out.');
  if (error?.name === 'InvalidStateError') {
    // The password manager asked for already holds this account's passkey.
    if (button?.dataset.provider === 'google') {
      return t('Google Password Manager already has your 2earl passkey. One there is enough.');
    }
    if (button?.dataset.provider === 'apple') {
      return t('iCloud Keychain already has your 2earl passkey. One there is enough.');
    }
    return t('This passkey is already on your account.');
  }
  if (error?.name === 'SecurityError') return t('This browser refused the passkey request.');
  if (error?.name === 'NotSupportedError') return t('This browser can’t use a passkey here.');
  // The browser's own wording is for developers; our server's messages are written for people.
  if (error instanceof window.DOMException) return t('The passkey request didn’t work. Try again.');
  return error?.message || t('Something went wrong. Try again.');
}

// Wires a button and returns the same action for starting it without a click. `onFailure` runs
// after a cancelled or failed attempt.
function wire(button, run, onFailure) {
  const status = document.getElementById(button.dataset.status);
  if (!supported) {
    button.disabled = true;
    if (status) status.textContent = t('This browser can’t use passkeys.');
    onFailure?.(null);
    return null;
  }
  if (!('fallback' in button.dataset)) button.hidden = false;
  const go = async ({ quiet = false } = {}) => {
    button.disabled = true;
    if (status) status.textContent = '';
    try {
      const next = await run(button);
      if (next) window.location.assign(next);
    } catch (error) {
      // An attempt nobody clicked for says nothing when the browser declines it: Safari allows
      // one request without a click per page, and a closed window needs no explaining either.
      if (status && !(quiet && error?.name === 'NotAllowedError')) {
        status.textContent = explain(error, button);
      }
      onFailure?.(error);
    } finally {
      button.disabled = false;
    }
  };
  button.addEventListener('click', () => go());
  return go;
}

async function register(button) {
  const provider = button.dataset.provider ?? 'any';
  const where = whereFor(provider);
  const options = await post('/account/security/passkeys/options', {
    provider,
    ...(where ? { where } : {}),
  });
  if (options.redirect) return options.redirect; // a fresh second-factor check comes first
  const credential = await navigator.credentials.create({
    publicKey: {
      ...options,
      challenge: fromB64url(options.challenge),
      user: { ...options.user, id: fromB64url(options.user.id) },
      excludeCredentials: (options.excludeCredentials ?? []).map((c) => ({
        ...c,
        id: fromB64url(c.id),
      })),
    },
  });
  const nameField = document.getElementById(button.dataset.label);
  const result = await post('/account/security/passkeys', {
    label: nameField ? nameField.value : '',
    next: button.dataset.next ?? '',
    platform,
    response: {
      id: credential.id,
      rawId: toB64url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: {
        clientDataJSON: toB64url(credential.response.clientDataJSON),
        attestationObject: toB64url(credential.response.attestationObject),
        transports: credential.response.getTransports?.() ?? [],
      },
    },
  });
  return result.redirect;
}

// Whether the last challenge was limited to this device's own provider's passkeys.
let narrowed = false;

async function authenticate(button) {
  const { narrowed: limited, ...options } = await post('/mfa/passkey/options', {
    prefer: button.dataset.prefer ?? defaultProvider,
  });
  narrowed = limited === true;
  const credential = await navigator.credentials.get({
    publicKey: {
      ...options,
      challenge: fromB64url(options.challenge),
      allowCredentials: (options.allowCredentials ?? []).map((c) => ({
        ...c,
        id: fromB64url(c.id),
      })),
    },
  });
  const result = await post('/mfa/passkey', {
    returnTo: button.dataset.returnTo ?? '',
    response: {
      id: credential.id,
      rawId: toB64url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: {
        clientDataJSON: toB64url(credential.response.clientDataJSON),
        authenticatorData: toB64url(credential.response.authenticatorData),
        signature: toB64url(credential.response.signature),
        userHandle: credential.response.userHandle
          ? toB64url(credential.response.userHandle)
          : undefined,
      },
    },
  });
  return result.redirect;
}

function assertionJson(credential) {
  return {
    id: credential.id,
    rawId: toB64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: toB64url(credential.response.clientDataJSON),
      authenticatorData: toB64url(credential.response.authenticatorData),
      signature: toB64url(credential.response.signature),
      userHandle: credential.response.userHandle
        ? toB64url(credential.response.userHandle)
        : undefined,
    },
  };
}

function publicKeyRequest(options) {
  return {
    ...options,
    challenge: fromB64url(options.challenge),
    allowCredentials: (options.allowCredentials ?? []).map((c) => ({
      ...c,
      id: fromB64url(c.id),
    })),
  };
}

// The autofill request waits quietly in the background; a click on the button replaces it.
let autofill = null;

async function signIn(button, mediation, signal) {
  const reauth = button.dataset.reauth === '1';
  // The background autofill request stays silent if it can't start: nobody asked for it yet.
  const options = await post('/login/passkey/options', { reauth }).catch((error) => {
    if (mediation === 'conditional') return null;
    throw error;
  });
  if (!options) return null;
  const credential = await navigator.credentials.get({
    publicKey: publicKeyRequest(options),
    ...(mediation ? { mediation } : {}),
    ...(signal ? { signal } : {}),
  });
  if (!credential) return null;
  const result = await post('/login/passkey', {
    returnTo: button.dataset.returnTo ?? '',
    response: assertionJson(credential),
  });
  return result.redirect;
}

async function offerAutofill(button) {
  if (button.dataset.reauth === '1') return;
  if (!document.querySelector('input[autocomplete~="webauthn"]')) return;
  const available = await window.PublicKeyCredential.isConditionalMediationAvailable?.().catch(
    () => false,
  );
  if (!available) return;
  autofill = new window.AbortController();
  try {
    const next = await signIn(button, 'conditional', autofill.signal);
    if (next) window.location.assign(next);
  } catch (error) {
    // The background request is silent until someone chooses a passkey: browser refusals
    // (unsupported, aborted, no passkeys) aren't news to a person who didn't ask yet.
    if (error instanceof window.DOMException) return;
    const status = document.getElementById(button.dataset.status);
    if (status) status.textContent = explain(error);
  }
}

// Adding a passkey: this device's own kind comes first, as the primary button.
for (const choices of document.querySelectorAll('[data-passkey-choices]')) {
  const first = choices.querySelector(`[data-provider="${defaultProvider}"]`);
  const second = choices.querySelector(
    `[data-provider="${defaultProvider === 'apple' ? 'google' : 'apple'}"]`,
  );
  if (first && second) {
    choices.prepend(first);
    first.classList.replace('secondary', 'primary');
    second.classList.replace('primary', 'secondary');
  }
}
// Where the browser can't save that kind here, the button says the phone makes it.
const PHONE_LABELS = {
  apple: 'Add an Apple passkey with your iPhone',
  google: 'Add a Google passkey with an Android phone',
};
for (const button of document.querySelectorAll('[data-passkey="register"][data-provider]')) {
  const label = PHONE_LABELS[button.dataset.provider];
  if (label && whereFor(button.dataset.provider) === 'phone') button.textContent = t(label);
}
// Back from confirming it's you (?add=apple): carry on with the add that was asked for.
const resume = new window.URLSearchParams(window.location.search).get('add');
if (resume) {
  const url = new window.URL(window.location.href);
  url.searchParams.delete('add');
  window.history.replaceState(null, '', url);
}
for (const button of document.querySelectorAll('[data-passkey="register"]')) {
  const go = wire(button, register);
  if (go && resume && button.dataset.provider === resume) void go({ quiet: true });
}
for (const button of document.querySelectorAll('[data-passkey="sign-in"]')) {
  wire(button, (b) => {
    autofill?.abort();
    autofill = null;
    return signIn(b);
  });
  if (supported) void offerAutofill(button);
}
// The second-factor step: the passkey request starts as the page opens, and the other ways
// (another passkey, the app, a recovery code) appear only once it's cancelled or fails.
const otherWays = document.querySelector('[data-other-ways]');
const showOtherWays = document.querySelector('[data-show-other-ways]');
function revealOtherWays() {
  if (otherWays) otherWays.hidden = false;
  if (showOtherWays) showOtherWays.hidden = true;
  if (narrowed) {
    for (const fallback of document.querySelectorAll(
      '[data-passkey="authenticate"][data-fallback]',
    )) {
      fallback.hidden = false;
    }
  }
}
showOtherWays?.addEventListener('click', () => {
  narrowed = true; // asked for on purpose: offer every passkey too
  revealOtherWays();
});
for (const button of document.querySelectorAll('[data-passkey="authenticate"]')) {
  const go = wire(button, authenticate, revealOtherWays);
  if (go && button.dataset.auto === '1' && !button.disabled) {
    if (otherWays) otherWays.hidden = true;
    if (showOtherWays) showOtherWays.hidden = false;
    void go({ quiet: true });
  }
}
