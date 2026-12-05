-- The adaptive captcha (DESIGN §4.54) counts a network's recent failed sign-ins and code requests.
CREATE INDEX audit_events_ip_at ON audit_events (ip_prefix, at);
