-- Agent registration (auth.md, DESIGN §4.43): an AI agent asks for access on a person's behalf by
-- naming their email address. The request is an ordinary device request (0011) that only the
-- person who owns that address may approve; the column holds the address the agent named.
ALTER TABLE device_codes ADD COLUMN login_hint TEXT;
