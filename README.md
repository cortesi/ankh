# Ankh

Restless Murmur and Verber embed Ankh for account management. Each product
runs its own service and database. Ankh supplies registration, sign-in,
account settings, organizations, operator tools, mail and optional bug reports.

Read the [integration contracts](docs/contracts.md) before changing a shared
interface. See [operator commands](docs/operators.md) for account inspection,
waitlist review and job recovery.

Use `vadmin updates` or `rcli --profile prod updates` to manage email topics
and inspect destinations before sending. See [Operate email updates](docs/email-updates.md)
for sender checks, release approval and recovery.

## Crates

- `ankh-types` — shared IDs and DTOs (and the TypeScript generation pipeline).
- `ankh-names` — shared namespace name policies.
- `ankh-constants` — identity/session/mail/admin defaults.
- `ankh-core` — account operations and product changes in one transaction.
- `ankh-db` — Postgres schema, migrations, credential storage and job queues.
- `ankh-client` — native browser sign-in, loopback callback and session client.
- `ankh-mail` — transactional and topic mail rendering and delivery.
- `ankh-mail-ses` — mail delivery through Amazon SES.
- `ankh-web` — Axum routers, extractors, services, hooks, and audit surfaces.
- `ankh-cli` — common admin CLI plumbing.
- `ankh-testdata` — deterministic identity fixtures and harness helpers.
- `ankh-demo` — local demo server that boots the whole stack against dev Postgres.
- `ankh-xtask` — repository automation.

## Frontend Packages

- `@ankh/types` — generated TypeScript declarations.
- `@ankh/ui` — unbranded auth/org/device primitives. Ships an optional base
  stylesheet (`import "@ankh/ui/ankh.css"`) whose `--ankh-*` CSS variables a leaf
  can override to rebrand; leaves may also supply their own CSS instead.
- `@ankh/auth-react` — shared React auth, org, and device-session flows.
- `@ankh/demo-web` — minimal SPA assembling the shared flows against `ankh-demo`,
  for exercising the whole stack in a browser in isolation.

## Quick start

```sh
cargo xtask db start    # start the local Postgres used by integration tests
ncode tidy              # Rust + frontend formatting and lints
ncode test              # Rust tests (auto-starts Postgres) + frontend smoke tests
cargo xtask demo --seed # build the demo UI + run the full stack with seeded identities
```

`cargo xtask demo --seed` serves the demo UI and the API from one origin
(http://127.0.0.1:8080). For hot-reload UI work, add `--no-frontend` and run
`pnpm --filter @ankh/demo-web dev` alongside it.

Testing is local-only; there is no CI. When changing a surface consumed by the
leaves, run `cargo xtask check-siblings` to validate `../restless` and
`../verber-mono/site`. Before release run `cargo xtask check-siblings --strict` to include both native Verber projects. See `DEV.md` for setup.
