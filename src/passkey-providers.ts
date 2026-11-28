/**
 * Where a passkey lives (DESIGN §4.7). A site can't choose where the browser saves a passkey:
 * Safari saves to iCloud Keychain, Chrome to Google Password Manager unless the person picks
 * iCloud Keychain in Chrome's window. What a site can do is ask for one kind at a time (only that
 * kind's passkeys in excludeCredentials, so Chrome doesn't refuse an Apple passkey because a
 * Google one exists), and learn afterwards where it went from the authenticator's AAGUID.
 *
 * AAGUIDs: https://github.com/passkeydeveloper/passkey-authenticator-aaguids
 */

export type PasskeyProvider = 'apple' | 'google' | 'microsoft' | 'other';

/** What the page asks for: one of the two big providers, or anything (security key, others). */
export type RequestedProvider = 'apple' | 'google' | 'any';

/** The platform the browser says it runs on; only a fallback when the AAGUID is all zeros. */
export type ClientPlatform = 'apple' | 'android' | 'windows' | 'other';

const ZERO_AAGUID = '00000000-0000-0000-0000-000000000000';

const KNOWN: Record<string, { provider: PasskeyProvider; name: string }> = {
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': { provider: 'apple', name: 'iCloud Keychain' },
  'dd4ec289-e01d-41c9-bb89-70fa845d4bf2': { provider: 'apple', name: 'iCloud Keychain' },
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': { provider: 'google', name: 'Google Password Manager' },
  '08987058-cadc-4b81-b6e1-30de50dcbe96': { provider: 'microsoft', name: 'Windows Hello' },
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': { provider: 'microsoft', name: 'Windows Hello' },
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': { provider: 'microsoft', name: 'Windows Hello' },
  'd3452668-01fd-4c12-926c-83a4204853aa': {
    provider: 'microsoft',
    name: 'Microsoft Password Manager',
  },
  // A passkey kept in one Chrome or Edge profile on a Mac, not synced anywhere.
  'adce0002-35bc-c60a-648b-0b25f1f05503': { provider: 'other', name: 'Chrome on Mac' },
  '771b48fd-d3d4-4f74-9232-fc157ab0507a': { provider: 'other', name: 'Edge on Mac' },
  'bada5566-a7aa-401f-bd96-45619a55120d': { provider: 'other', name: '1Password' },
  'd548826e-79b4-db40-a3d8-11116f7e8349': { provider: 'other', name: 'Bitwarden' },
  '531126d6-e717-415c-9320-3d9aa6981239': { provider: 'other', name: 'Dashlane' },
  '53414d53-554e-4700-0000-000000000000': { provider: 'other', name: 'Samsung Pass' },
  '50726f74-6f6e-5061-7373-50726f746f6e': { provider: 'other', name: 'Proton Pass' },
  'b84e4048-15dc-4dd0-8640-f4f60813c8af': { provider: 'other', name: 'NordPass' },
  'b78a0a55-6ef8-d246-a042-ba0f6d55050c': { provider: 'other', name: 'LastPass' },
  '0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6': { provider: 'other', name: 'Keeper' },
  'fdb141b2-5d84-443e-8a35-4698c205a502': { provider: 'other', name: 'KeePassXC' },
};

/** How the pages name each provider. */
export const PROVIDER_NAMES: Record<PasskeyProvider, string> = {
  apple: 'iCloud Keychain',
  google: 'Google Password Manager',
  microsoft: 'Windows Hello',
  other: 'Passkey',
};

export function isRequestedProvider(value: unknown): value is RequestedProvider {
  return value === 'apple' || value === 'google' || value === 'any';
}

export function isClientPlatform(value: unknown): value is ClientPlatform {
  return value === 'apple' || value === 'android' || value === 'windows' || value === 'other';
}

/**
 * Where a new passkey went. A known AAGUID decides. Some browsers send zeros with "none"
 * attestation; then a passkey made on the device itself is put down to the device's own provider
 * (the platform comes from the browser, so it only labels the passkey; it grants nothing).
 */
export function identifyProvider(
  aaguid: string | null | undefined,
  hint: { attachment?: string | null | undefined; platform?: ClientPlatform | null | undefined },
): { provider: PasskeyProvider; name: string | null } {
  const known = aaguid ? KNOWN[aaguid.toLowerCase()] : undefined;
  if (known) return known;
  if ((!aaguid || aaguid === ZERO_AAGUID) && hint.attachment === 'platform') {
    if (hint.platform === 'apple') return { provider: 'apple', name: PROVIDER_NAMES.apple };
    if (hint.platform === 'android') return { provider: 'google', name: PROVIDER_NAMES.google };
    if (hint.platform === 'windows') {
      return { provider: 'microsoft', name: PROVIDER_NAMES.microsoft };
    }
  }
  return { provider: 'other', name: null };
}

/**
 * The passkeys to try first for a provider: that provider's, and the ones added before providers
 * were recorded (they could be anyone's). All of them when that leaves nothing.
 */
export function preferredFirst<T extends { provider: PasskeyProvider | null }>(
  passkeys: T[],
  provider: RequestedProvider,
): { chosen: T[]; narrowed: boolean } {
  if (provider === 'any') return { chosen: passkeys, narrowed: false };
  const own = passkeys.filter((p) => p.provider === provider);
  if (own.length === 0) return { chosen: passkeys, narrowed: false };
  const chosen = passkeys.filter((p) => p.provider === provider || p.provider === null);
  return { chosen, narrowed: chosen.length < passkeys.length };
}
