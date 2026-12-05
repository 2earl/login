# login

Identity service and OAuth 2.1 / OpenID Connect authorization server, served for 2earl at
`https://login.2earl.com`. Runs on Cloudflare Workers. Its name, links and mail are settings, so
another company can run it as its own (docs/DESIGN.md §4.44, §4.48).

**Status (2026-12-05):** live. Sign-in with Google, email codes, passkeys, email and password,
and organizations' SAML and OpenID Connect single sign-on; sign-up with a verified address and
Cloudflare Turnstile; second factors; organizations with SCIM, roles, IAM policies and an API;
service accounts, token exchange, DPoP and PAR; temporary users for reviews and demos; one
deletion pipeline for accounts, organizations, services and apps. See docs/DESIGN.md.

## Development

Requires Node.js 24 and pnpm (version pinned in `package.json`).

```sh
pnpm install
pnpm dev         # local Worker on http://localhost:8787
pnpm test        # tests run inside the Workers runtime
pnpm test:e2e    # browser tests: Chromium against `wrangler dev` (see e2e/)
pnpm typecheck   # also checks that worker-configuration.d.ts matches wrangler.jsonc
pnpm lint
```

After changing `wrangler.jsonc`, run `pnpm cf-typegen` and commit `worker-configuration.d.ts`.
Production deploys run only from `main`, through the `deploy` workflow, after owner approval.

## Documents

- [Design](docs/DESIGN.md): scope, architecture, flows, protocol surface, data model,
  infrastructure, CI/CD
- [Threat model](docs/THREAT_MODEL.md): assets, trust boundaries, threats, mitigations, residual
  risks
- [Data protection](docs/DATA_PROTECTION.md): GDPR notes: data inventory, retention, rights
- [Gateway integration](docs/GATEWAY_INTEGRATION.md): what the MCP gateway needs from this service:
  token validation over a Service Binding, scopes, constraints, open decisions

## Security

Report vulnerabilities to legal@2earl.com. See [SECURITY.md](SECURITY.md).

## License

Proprietary. All rights reserved; see [LICENSE](LICENSE).
