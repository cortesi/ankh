# Development Notes

## Testing

- `ncode tidy` runs Rust formatting, Rust lints, frontend linting, and
  frontend formatting checks.
- `ncode test` starts the local Postgres if it is not already running,
  runs the Rust tests with `cargo nextest`, then runs the frontend package smoke
  tests. The DB-backed integration tests are part of the default run, so a
  reachable Postgres is required (`ncode test` provisions it for you).

`cargo nextest` is required for `ncode test`; install it with
`cargo install cargo-nextest --locked`.

The Ankh frontend workspace uses Node `26.12.0` and pnpm `10.32.1`. Enable
Corepack before running frontend commands directly:

```sh
corepack enable
cd frontend
pnpm install --frozen-lockfile
```

## Local Postgres

Use PostgreSQL 18 for integration tests to match the production major version.
Put its `bin` directory first on `PATH` before running `ncode test` or `cargo xtask db`.
On macOS, install it with `brew install postgresql@18`.

- `cargo xtask db start` is idempotent: it initializes and starts the instance
  when stopped, and leaves an already-running healthy instance untouched so
  active test or demo connections stay open. Pass `--restart` to restart the
  workspace instance, `--recreate` to drop and rebuild `tmp/pgdata`, or
  `--port` to override the port.
- `cargo xtask db stop` stops only this workspace's `tmp/pgdata` instance (it
  never stops a Postgres owned by another worktree).
- `cargo xtask db status` reports whether this workspace's instance is running,
  reusing another worktree's compatible instance, or blocked by a foreign
  listener.

The default port is `55435`, with data in `tmp/pgdata`.

### Multiple worktrees and port overrides

- **Shared default port**: If another Ankh worktree is already running a
  compatible Postgres on `55435`, `cargo xtask db start` (and `ncode test`)
  reuses it safely without recreating `tmp/pgdata`. Foreign listeners and
  incompatible Postgres servers on the same port still fail with a clear error.
- **Isolated port**: Set `ANKH_TEST_PG_PORT=<PORT>` to run an isolated Postgres
  instance for a worktree (for example, when testing schema changes). Both
  `cargo xtask db` / `cargo xtask demo` and `ankh_db::test_support::FreshDbConfig::default()`
  honor `ANKH_TEST_PG_PORT`:

  ```sh
  ANKH_TEST_PG_PORT=55499 ncode test
  ```

## Demo server

`cargo xtask demo` runs the whole Ankh stack (public + admin routers, the
identity database, and a `DevMailer`) as a live local server, in isolation from
the leaf products. It ensures Postgres is running first, then serves on
`http://localhost:8080` (the next free port if 8080 is busy).

- `cargo xtask demo --seed` seeds deterministic identities and prints their
  login credentials (a verified user, an unverified user, a sysadmin, and an
  org) before serving.
- `cargo xtask demo --reset` recreates the database first.
- `cargo xtask demo --port <PORT>` overrides the HTTP port.
- `cargo xtask demo --no-frontend` skips building the demo UI (serve an existing
  bundle, or run Vite separately for hot-reload).

The demo uses non-`Secure` session cookies so cookie auth works over plain HTTP
on localhost, and writes captured mail to `tmp/mail/` as `DevMailer` artifacts.
Point `ankh-cli` at `http://localhost:8080` to exercise the admin API.

## Demo UI

`@ankh/demo-web` is a minimal SPA that assembles the shared `@ankh/auth-react`
pages and panels against the demo backend. `cargo xtask demo` builds it (via
`vite build`) into `crates/ankh-demo/dist/`, and `ankh-demo` serves it as the
SPA fallback — so the UI and the API share one origin and `@ankh/auth-react`'s
same-origin requests reach the backend directly, no proxy required.

For hot-reload UI work, run the backend and the Vite dev server side by side:

```sh
cargo xtask demo --seed --no-frontend   # backend + API on :8080
pnpm --filter @ankh/demo-web dev         # UI on :5173, proxies /api and /admin to :8080
```

The dev server's proxy target defaults to `http://127.0.0.1:8080`; override it
with `ANKH_DEMO_BACKEND_URL`. A leaf product's own frontend dev server can be
proxied to the demo the same way.

## Workspace Layout

Ankh is developed as a sibling checkout beside its consumers:

```text
../ankh
../restless
../verber-mono/site
```

[Pinpoint](docs/pinpoint.md) lives in this workspace. Enable `reports` to run
the report tests in `ankh-db`, `ankh-web`, and `ankh-cli`. Ncode enables all
features by default. To check the client builds, run
`cargo check --target wasm32-unknown-unknown -p pinpoint-types -p pinpoint-redact -p pinpoint-egui`.

Until the API is stable enough for pinned Git revisions, Restless and Verber
consume Ankh through Rust path dependencies and frontend `file:` dependencies.

## Cross-repo changes

Both leaves build against most Ankh crates and the `@ankh/*` frontend packages,
so any change to a consumed surface is a breaking change. Before committing such
a change:

- Update `../restless` and `../verber-mono/site` in the same change.
- Remember that `ankh-types` DTO changes force each leaf to regenerate its
  checked-in `generated.d.ts` (the leaves prepend Ankh's shared declarations to
  their own product declarations).
- Run `cargo xtask check-siblings` for local website checks. It skips absent checkouts.

## Release qualification

Prepare CEF on a supported host as described in `../verber-mono/DEV.md`.

```sh
(cd ../verber-mono && cargo xtask cef setup)
ncode tidy
ncode test
cargo xtask check-siblings --strict
```

Strict mode checks Restless, then Verber's `site`, `libs/box` and `products/privacy/box`.
It verifies the Cargo and frontend paths, starts the site test database and loads the
CEF environment for native tests. Each Verber project runs `ncode tidy --check` and
`ncode test`. A missing prerequisite or project fails qualification.

Each service image includes `/app/private-check`. Use ECS Exec while workers are paused.
Set `ANKH_OPERATOR_TEST_ID` in the task definition to the designated operator UUID.
The command prints `ANKH_PRIVATE_OK` only after the local readiness check, runtime
database checks, pause and account checks pass. Check the image digest separately
against the release manifest through ECS. The command never sends mail or events.

## Continuous integration

There is none. Testing is local-only; `ncode tidy`, `ncode test`,
and `cargo xtask check-siblings` are the gates.
