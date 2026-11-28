-- Where a passkey lives (DESIGN §4.7): Apple (iCloud Keychain / Passwords), Google (Google
-- Password Manager), Microsoft (Windows Hello) or another password manager or security key. Read
-- from the authenticator's AAGUID when the passkey is added; NULL for passkeys added before this
-- was recorded (the AAGUID is only sent at registration, so they can't be filled in later).
ALTER TABLE mfa_factors ADD COLUMN webauthn_aaguid TEXT;
ALTER TABLE mfa_factors ADD COLUMN webauthn_provider TEXT
  CHECK (webauthn_provider IS NULL OR webauthn_provider IN ('apple', 'google', 'microsoft', 'other'));
