# BMMS TypeScript backend

The BMMS **control plane**: Fastify API and provisioning worker for platform
administrators. Organizations use the separate organization platform (Next.js
+ Go); see `docs/CONTRACT.md` in the `bmms-organization` repository. This repo provides: Keycloak browser login, platform
administration, organization registration and provisioning (one PostgreSQL
database per organization), and secretary onboarding (invitation email,
recipient email verification, invitation acceptance).

## Documentation
- [docs/local-development.md](docs/local-development.md) — startup commands, tests, Keycloak setup, manual email smoke test.
- [docs/onboarding-api.md](docs/onboarding-api.md) — onboarding flow and API contract.
- [docs/tenancy-and-domains.md](docs/tenancy-and-domains.md) — organizations, provisioning, domains, isolation, local two-organization setup.
- [docs/lan-testing.md](docs/lan-testing.md) — opt-in setup for testing from other computers.

## Requirements
Docker with Compose v2 (the stack runs from the bmms-workspace repository).
No cloud account or domain is needed yet.

## Start locally
The whole stack (PostgreSQL, Keycloak, this API and worker, both frontends)
runs in Docker from the **bmms-workspace** repository: clone it, run
`./setup.sh`, then `docker compose up -d`. See
[docs/local-development.md](docs/local-development.md).
```bash
curl http://127.0.0.1:3001/health
curl http://127.0.0.1:3001/ready
```
Health returns status ok. Readiness returns status ready only if PostgreSQL is reachable.

## Checks and compiled run
```bash
npm run typecheck
npm run build
npm start
```
Stop the development server before npm start because they use the same port.

## Files
- src/app.ts: application and health/readiness routes.
- src/server.ts: HTTP listener and graceful shutdown.
- src/config.ts: environment validation.
- src/db.ts: central PostgreSQL pool.
- src/migrate.ts: ordered, checksummed SQL migrations under an advisory lock.
- migrations/control/: central database migrations. Never edit an applied migration.
- src/worker.ts: provisioning worker (`npm run dev:worker`); runs separately from the API.
- src/modules/auth/: Keycloak login (PKCE), sessions, platform-admin checks.
- src/modules/organizations/: registration (`POST /admin/tenants`), onboarding status, suspend/reactivate/delete and the deletion worker.
- src/modules/provisioning/: job status endpoint and the six worker steps.
- src/modules/invitations/: invitation email, recipient OTP verification, acceptance.
- src/modules/domains/: hostname rules, DomainProvider (local/production), domain records.
- src/modules/storage/: StorageProvider (local filesystem).
- src/modules/audit/: append-only audit log (`GET /admin/audit`).
- src/modules/administrators/: grant, disable and remove administrators; own sessions.
- src/modules/usage/: per-organization database and storage measurements.
- src/modules/platform/: notifications and read-only platform settings.
- src/modules/internal/: internal API for the organization platform (service token): hostname resolution, database and storage access, invitation acceptance.
- tests/: `test:unit` (no database), `test:onboarding`, `test:tenancy` and `test:administration` (disposable databases).

The migration runner supports transactional control-database SQL only. CREATE DATABASE
belongs in the provisioning adapter, outside a transaction. updated_at must be set by
future write queries; no update trigger is installed.

## Not implemented yet
- Production storage adapter, real KMS and secrets manager, TLS to remote tenant databases.
- DNS-record automation and per-domain certificates for custom domains.
- Usage history (only the latest measurement is kept) and billing.

## Local credentials and production boundary
The Compose credentials are disposable local-development values, bound to loopback.
The local bootstrap database user is privileged: this starter does not demonstrate
production privilege isolation. Split migration, API and provisioner identities before
connecting real organizations. Never use these credentials or expose this Compose database
in production. .env is ignored; do not commit it. No secrets should appear in logs.

Reference: https://fastify.dev/docs/latest/Reference/TypeScript/
