# Ankh Extraction Contracts

This document records the greenfield contracts for the shared identity split.
Restless and Verber Web are both pre-production consumers, so Ankh is the source
of truth for the shared surface and no compatibility shims are required.

## Sibling Checkout Layout

During path-dependency development, Ankh, Restless, and verber-mono are sibling
checkouts. Verber Web is a project of verber-mono:

```text
../ankh
../pinpoint
../restless
../verber-mono/verber-web
```

`pinpoint` is a module (see "Module Contract"). Both leaves already consume Ankh through the sibling layout. A leaf checkout
that consumes Ankh without the sibling checkout is not a supported development
shape during extraction.

Current leaf consumption:

- Restless: path-deps `ankh-constants`, `ankh-names`, `ankh-types`, `ankh-db`,
  `ankh-mail`, `ankh-web`, `ankh-cli`, `ankh-testdata`, and `ankh-xtask`; its
  `xtask` crate consumes the `ankh_xtask::command` library module. Frontend
  `packages/web` `file:`-deps `@ankh/types`, `@ankh/ui`, and `@ankh/auth-react`.
- Verber Web: path-deps the same Rust crate set (constants, names, types, db,
  mail, web, cli, testdata, xtask) and `ankh-mail-ses`; its `xtask` consumes the `ankh_xtask`
  `admin`, `web`, `frontend`, and `command` library modules. Frontend
  `packages/web` `file:`-deps `@ankh/types`, `@ankh/ui`, and `@ankh/auth-react`.

Rust path dependencies use sibling paths such as `../ankh/crates/ankh-types`
from a leaf workspace. Frontend package references use sibling `file:`
dependencies such as `file:../../../../ankh/frontend/packages/auth-react` from
packages under a leaf `frontend/packages/*` directory.

### Changing a consumed API

Because both leaves build against these crates and packages, any change to a
consumed surface is a breaking change that must be made in the same step as the
matching leaf edits:

1. Make the change in Ankh and update `../restless` and `../verber-mono/verber-web`
   together.
2. Ankh DTO changes (`ankh-types`) force regeneration of each leaf's checked-in
   `generated.d.ts`, since each leaf prepends Ankh's shared declarations to its
   own; run each leaf's `cargo xtask tidy` to catch staleness.
3. Validate with `cargo xtask check-siblings` from Ankh before committing.

The sequential smoke gate after leaf consumption begins is:

```sh
(cd ../ankh && ncode test)
(cd ../verber-mono/verber-web && ncode test)
(cd ../restless && ncode test)
```

## Shared Rust Crates

- `ankh-types` owns shared ID newtypes, identity DTOs, org DTOs, sysadmin DTOs,
  session DTOs, and device authorization DTOs.
- `ankh-names` owns namespace normalization, syntax validation, and composed
  shared plus product-specific reserved-name policies.
- `ankh-constants` owns identity, session, mail, device authorization, invite,
  password, rate-limit, and admin pagination defaults.
- `ankh-db` owns the canonical identity schema, shared Postgres setup, hashing,
  pagination, identity models, and concrete `AnkhDb` methods.
- `ankh-mail` owns provider-agnostic transactional mail, dev mail, recording
  mail, catalogs, branding, rendering, and readback helpers.
- `ankh-mail-ses` owns mail delivery through the Amazon SES v2 `SendEmail`
  operation.
- `ankh-web` owns shared Axum extractors, auth/org/device/admin services,
  routers, hook dispatch, error envelopes, rate limits, and audit seams.
- `ankh-cli` owns common admin client plumbing, config/profile handling,
  rendering, errors, and shared command handlers.
- `ankh-testdata` owns deterministic shared identities, orgs, invites, mail
  helpers, seed helpers, and test harness utilities.
- `ankh-xtask` owns Ankh automation and later shared dev-kit helpers.

## Shared Frontend Packages

- `@ankh/types` contains generated TypeScript declarations for shared DTOs.
- `@ankh/ui` contains unbranded auth/org/device primitives only.
- `@ankh/auth-react` contains common auth, org, invite, and device-session UI
  flows with product customization slots.

## Shared Database Tables

Ankh owns:

- `ankh_schema_version`
- `ankh_settings`
- `namespaces`
- `users`
- `sessions`
- `device_auth_grants`
- `device_sessions`
- `tokens`
- `invites`
- `sysadmins`
- `sysadmin_tokens`
- `organizations`
- `org_members`
- `org_invites`
- `email_topics`
- `email_subscriptions`
- `email_dispatch_control`
- `email_releases`
- `email_recipients`
- `email_attempts`
- `email_deleted_counts`

Leaf schemas keep their own `schema_version` tables and product resources.
A product opens one transaction and calls `migrate_identity` with the
expected module and product versions and its topic seeds. For a fresh
database, install the module and product schemas in that order. For a
populated database, check all three versions before changing data.
Apply grants and call `finish_identity` last, then commit. The product
and each module own their version records. Repeating the migration
checks the current structure without seeding the catalog again.

`AnkhDb::set_sysadmin_password` sets the password of a sysadmin by email. One
transaction stores the new hash, updates `updated_at`, and revokes each token of
the sysadmin. A missing sysadmin is `Error::SysadminMissing`. No route calls it:
a leaf calls it from its operator tooling.

## Account State Contract

`ankh_db::AccountState` is the state machine of an account. Its pure
transition function is `ankh_db::transition`, and `AccountState::from_columns`
is the one reader of the stored columns. Email verification and the waitlist
are two independent holds before an account becomes active:

| State | Meaning |
| --- | --- |
| `unverified` | The email is not verified. The account is released. |
| `unverified_waitlisted` | The email is not verified. The account is on the waitlist. |
| `verified_waitlisted` | The email is verified. The account is on the waitlist. |
| `active` | The email is verified. The account is released. |
| `suspended` | The owner suspended the account. The prior state is kept. |

The events are `Verify`, `Release`, `Hold`, `Suspend`, and `Reinstate`:

- `Verify` keeps the first verification time. On a suspended account it
  updates the state that a reinstatement restores.
- `Release` and `Hold` set the waitlist hold. A suspended account refuses
  them. `Release` refuses `unverified_waitlisted` with `NotVerified`: a
  waitlisted account must verify its email before its release. A release of
  `unverified` or `active` changes nothing and succeeds.
- `Suspend` is refused on a suspended account. `Reinstate` is refused on an
  account that is not suspended, and restores the prior state.
- A refusal is an `AccountTransitionError`, and leaves the stored state
  unchanged. A repeated `Verify`, `Release`, or `Hold` changes nothing and
  succeeds.

Signup creates `unverified`, or `unverified_waitlisted` when the waitlist is
on and no invite applies. Each signup sends the verification mail, also a
waitlisted one, so a verification moves `unverified_waitlisted` to
`verified_waitlisted`, and the owner then releases the account to `active`.
`POST /admin/v1/users/release` and an admin invitation of a waitlisted account
answer 409 with `account is not verified yet` until the account is verified. `set_user_waitlisted`, `mark_email_verified`,
`is_user_waitlisted`, and `is_email_verified` apply and read the state machine.

The `users` columns `account_state`, `verified_at`, `suspended_at`, and
`suspended_from` store the state, and a CHECK constraint ties them together.
Schema version 2 replaced the version 1 columns `waitlist_status` and
`email_verified_at`. The current production migrator rejects version 1.

A suspension is one transaction. It locks the user row, writes the suspended
state, deletes each web session, and revokes each device session of the user.
The admin route then dispatches `on_device_sessions_revoked`. A reinstatement
changes only the state: the revoked sessions stay revoked.

The admin user payloads `UserSummary` and `UserDetail` report the account
state. `state` is the `AccountStateKind` name, and `suspended_at` is `null`
unless `state` is `suspended`. `verified_at` keeps the verification time of a
suspended account. The TypeScript declaration set includes `AccountStateKind`.
The `users list` and `users get` commands of the admin command lines show the
state and the suspension time.

Account rules of the sign-in paths:

- The web login refuses a suspended account with 403. An unverified or a
  waitlisted account signs in, and `UserInfo` reports its holds.
- `RequireActiveUser` refuses a waitlisted or a suspended account with 403.
  An unverified account passes.
- `POST /api/v1/auth/resend-verification` takes any web session, so a
  waitlisted account can ask for a new verification mail. A suspended account
  gets 403.
- A device sign-in requires an `active` account: `POST /api/v1/device/login`,
  `GET /api/v1/device/authorize`, and `POST /api/v1/device/token` refuse every
  other state with 403 and the body
  `{"state":"unverified"|"waitlisted"|"suspended","message":"…"}`. A
  suspension comes first, then the waitlist, then verification.
- `DeviceBearerSession` refuses a session of a suspended user with 401.

## Test Accounts

An operator makes a test account and its device sessions through the admin
API, and never sets or types a password:

- `POST /admin/v1/users` (`users create --email EMAIL --username NAME`)
  calls `AnkhDb::add_user_without_password`, applies `Verify`, and applies
  `Release` when the account is waitlisted, so the account is `active` with
  the waitlist on or off. It sends no mail, answers 201 with the admin
  `UserDetail`, and audits `user.create`. A taken email or username is 409.
- The account stores `ankh_db::LOCKED_PASSWORD_HASH` (`"!"`). No password
  verifies against it, so each password sign-in is 401.
  `AnkhDb::password_locked` reports it. A password reset gives the account a
  password, and it then stops being a test account.
- `POST /admin/v1/device-sessions`
  (`device-sessions create USER_ID --name DEVICE_NAME [--platform PLATFORM]`)
  issues a device session with `DEVICE_SESSION_TTL` and the configured
  session limit, and answers 201 with its ID, token, and expiry. It refuses
  with 409 an account that has a password, so an administrator cannot act as
  a real user, and an account that is not active. It audits
  `device_session.create`. The command line defaults the platform to that of
  its host.

The admin `UserDetail` reports `namespace_id`, the personal namespace of the
user, and `users get` shows it.

## Device Password Login

`POST /api/v1/device/login` takes
`{"email","password","device_name","platform"}` and returns 200
`{"token","session_id","account":{"email"}}`. The token is a normal device
session, so the user and the owner list and revoke it as before.

- An unknown email and a wrong password both get 401, with the same body.
- The route checks the password before it reveals the account state.
- The route shares the per-email and the global rate limits of the web login.
  A refusal is 429.
- A malformed email or device name gets 400.

## Device Session Contract

`device_auth_grants` store PKCE S256 loopback grants. Raw grant codes are
returned once, hashed at rest, attempt-limited, and consumed exactly once.

`device_sessions` store bearer device sessions. Raw tokens are 32 random bytes
encoded with base64url, returned once, and never stored. Validation rejects
missing, expired, or revoked sessions, and sessions of a suspended user. Each
valid use sets `last_used_at` to now and `expires_at` to now plus
`DEVICE_SESSION_TTL`, in one update. So a device in use stays signed in.

`DeviceAuthConfig::session_limit` limits the active device sessions of each
user. A device sign-in at the limit gets 400. The default is
`DEVICE_SESSION_LIMIT`. A leaf sets `None` for no limit: Verber Web does,
and Restless keeps the default. `AnkhDb::create_device_session` applies the
default limit, and `AnkhDb::create_device_session_with_limit` takes the limit.

`DELETE /api/v1/device/session` signs a device out: it revokes the device
session of its own bearer, through `DeviceBearerSession`, and returns 204. A
missing, expired, or revoked token gets 401. It dispatches
`on_device_sessions_revoked` with the one session.

A web session revoked by ID, or deleted, no longer authenticates.

`DevicePlatform` is validated in Rust and serialized as text. Known values are
`macos`, `windows`, `linux`, `web`, and `other`; unknown database values become
`Other(String)`.

Password reset and user deletion revoke web sessions, device sessions, and
outstanding identity tokens inside Ankh. A suspension revokes web and device
sessions. Any path that revokes device sessions
dispatches `on_device_sessions_revoked` after the database mutation succeeds.

## Restless Device Route Migration

| Old Restless route | New Ankh route |
| --- | --- |
| `GET /player/authorize` | `GET /api/v1/device/authorize` |
| `POST /api/player/auth/exchange` | `POST /api/v1/device/token` |
| `GET /api/v1/player-sessions` | `GET /api/v1/device-sessions` |
| `DELETE /api/v1/player-sessions/{id}` | `DELETE /api/v1/device-sessions/{id}` |
| `POST /api/v1/player-token` | `POST /api/v1/device-sessions` |
| `GET /api/player/sessions` | deleted; use `GET /api/v1/device-sessions` |
| `DELETE /api/player/sessions/{id}` | deleted; use `DELETE /api/v1/device-sessions/{id}` |
| `GET /admin/v1/player-sessions` | `GET /admin/v1/device-sessions` |
| `POST /admin/v1/player-sessions/{id}/revoke` | `POST /admin/v1/device-sessions/{id}/revoke` |

## Public Routes

- `/api/v1/auth/signup`
- `/api/v1/auth/login`
- `/api/v1/auth/logout`
- `/api/v1/auth/me`
- `/api/v1/auth/waitlist-status`
- `/api/v1/auth/verify-email`
- `/api/v1/auth/resend-verification`
- `/api/v1/auth/forgot-password`
- `/api/v1/auth/validate-reset-token`
- `/api/v1/auth/reset-password`
- `/api/v1/orgs`
- `/api/v1/orgs/{id}`
- `/api/v1/orgs/{id}/membership`
- `/api/v1/orgs/{id}/leave`
- `/api/v1/orgs/{id}/members`
- `/api/v1/orgs/{id}/invites`
- `/api/v1/orgs/{id}/members/{member_id}`
- `/api/v1/orgs/{id}/invites/{invite_id}`
- `/api/v1/org-invites/{token}`
- `/api/v1/org-invites/{token}/accept`
- `GET /api/v1/device-sessions`
- `POST /api/v1/device-sessions`
- `DELETE /api/v1/device-sessions/{id}`
- `GET /api/v1/device/authorize`
- `POST /api/v1/device/token`
- `POST /api/v1/device/login`
- `DELETE /api/v1/device/session`
- `GET /api/v1/email/unsubscribe/{token}`
- `POST /api/v1/email/unsubscribe/{token}`

## Admin Routes

- `POST /admin/v1/auth/login`
- `GET /admin/v1/sysadmins`
- `GET /admin/v1/sysadmins/me`
- `GET /admin/v1/users`
- `POST /admin/v1/users`
- `GET /admin/v1/users/{id}`
- `DELETE /admin/v1/users/{id}`
- `POST /admin/v1/users/release`
- `POST /admin/v1/users/invite`
- `POST /admin/v1/users/suspend`
- `POST /admin/v1/users/reinstate`
- `GET /admin/v1/sessions`
- `POST /admin/v1/sessions/{id}/revoke`
- `GET /admin/v1/device-sessions`
- `POST /admin/v1/device-sessions`
- `POST /admin/v1/device-sessions/{id}/revoke`
- `GET /admin/v1/settings`
- `POST /admin/v1/settings/waitlist`
- `GET /admin/v1/orgs`
- `POST /admin/v1/orgs`
- `GET /admin/v1/orgs/{id}`
- `PATCH /admin/v1/orgs/{id}`
- `DELETE /admin/v1/orgs/{id}`
- `GET /admin/v1/orgs/{id}/members`
- `POST /admin/v1/orgs/{id}/members`
- `DELETE /admin/v1/orgs/{id}/members/{user_id}`
- `PATCH /admin/v1/orgs/{id}/members/{user_id}`
- `POST /admin/v1/orgs/{id}/transfer`
- `GET /admin/v1/orgs/{id}/invites`
- `POST /admin/v1/orgs/{id}/invites`
- `DELETE /admin/v1/orgs/{id}/invites/{invite_id}`
- `POST /admin/v1/namespaces/{id}/suspend`
- `POST /admin/v1/namespaces/{id}/reinstate`

### Email updates

These paths are relative to `/admin/v1/updates`. All require a sysadmin
session. Each mutation requires `X-Confirm-Host` for the current product.
Lookup, recipient inspection and dry runs use POST for private inputs
but do not mutate application data.

| Method | Paths |
| --- | --- |
| GET | `/doctor`, `/topics`, `/topics/{key}`, `/topics/{key}/subscribers` |
| POST | `/topics`, `/users/lookup`, `/subscribe`, `/unsubscribe` |
| PATCH, DELETE | `/topics/{key}` |
| PUT | `/mode` |
| GET | `/releases`, `/releases/{id}`, `/recipients/{id}/attempts` |
| POST | `/releases/preview`, `/releases/{id}/recipients`, `/attempts/{id}/resolve` |
| POST | `/releases/{id}/dry-run`, `/releases/{id}/test`, `/releases/{id}/confirm`, `/releases/{id}/step` |
| POST | `/releases/{id}/discard`, `/releases/{id}/cancel` |

Schema 4 stores each product's permanent topic keys and optional
membership periods. Retirement preserves history. Only the product mounts
its account preference routes and decides which keys appear in its forms.
For a form write, check the observed account UUID, address and last period
(`never`, `active(ID)` or `ended(ID)`) in the same transaction as access.
Reload on conflict. The product owns form wording and evidence.

## CLI Command Groups

`rcli` and `vadmin` keep their leaf binary names. Common Ankh command groups are
top-level variants beside product command groups:

- auth
- users, with `create`, `suspend`, and `reinstate`
- web sessions
- device sessions, with `create`
- sysadmins
- settings
- [updates](email-updates.md)
- orgs
- members
- invites

Shared global flags are `--config`, `--profile`, `--base-url`, `--format`,
`--quiet`, `--verbose`, and `--trace-id`.

## Mail Contract

Ankh starts with provider-agnostic dev-mode delivery. The initial API includes
`Email`, async `Mailer`, `DevMailer`, `RecordingMailer`, `MailCatalog`, and
`MailBranding`. `Email` has `to`, `from`, `subject`, `text_body`, and optional
`html_body`; it does not include SES-specific fields.

The shared catalog covers verification, password reset, waitlist invite,
waitlist release, and org invite mail. Templates use `{app_name}` rather than
hardcoded product names. Leaves configure app name, public base URL, sender,
support address, output directory, and any real copy overrides.

`ankh-mail-ses` adds `SesMailer`, an SES adapter over the async `Mailer` trait.
It takes AWS credentials from the default provider chain, and a leaf sets the
region and, for tests, an endpoint override. A refusal or a transport failure
is `Error::Delivery`. `ankh-mail` itself stays free of AWS types. The mail
contract excludes SES-specific metadata, bounce handling, attachments, and
batching: the SES account suppression list handles bounces and complaints.

### Topic delivery

A dry run returns the complete selected destinations and a review checksum.
A marked test binds its request UUID to that review. Confirmation checks
the reviewed live audience under lock. Each step carries the same review,
release key, optional sole account UUID and confirmation's mode revision.
A new invocation must review remaining eligible work again.

Optional live mail uses a subscription target and includes an HTTPS
unsubscribe action and both list headers. The built-in `users` topic
uses verified account targets. A direct test uses only the configured
active, verified account. Neither account path creates an unsubscribe
token or list headers. The test destination can independently receive
ordinary live mail. Tests never count toward live totals.

## Module Contract

A module is a sibling project that adds a shared feature to each leaf on top
of Ankh, such as `pinpoint`, the bug reporter. A module depends on Ankh, and
Ankh never depends on a module or holds module code. A leaf composes each
module as it composes Ankh:

- **Schema order.** A module owns its tables and a `<module>_schema_version`
  table, such as `pinpoint_schema_version`. Its tables can reference Ankh
  tables, so the leaf applies the module schema after `AnkhDb::apply_schema`
  and before its own product schema. A reference to `users` uses
  `ON DELETE SET NULL` or `ON DELETE CASCADE`, so that the deletion of a user
  never fails on a module foreign key. Record the Ankh version only after
  the module and product initialization and grants succeed.
- **Readiness.** The `health_ready` probe of the leaf compares the newest
  version in each module version table with the version constant of the module,
  beside the Ankh and the product versions. A missing table reads as not ready.
- **Database pool.** A module uses the `AnkhDbPool` of the `AnkhWebState`. Its
  queries take the client of a pooled `AnkhDb`.
- **Router mount.** A module gives Axum routers without their own state type.
  The leaf merges them beside `ankh_web::router()` and
  `ankh_web::admin_router()`, and layers the `AnkhWebState` and the module
  state as extensions. Module routes authenticate with the Ankh extractors:
  `DeviceBearerSession` for devices, `RequireSession` or `RequireActiveUser`
  for web sessions, and `SysadminAuth` for the admin routes. Module routes
  live under `/api/v1/` and `/admin/v1/`, and never reuse an Ankh path.
- **CLI groups.** A module gives its admin command group as a clap
  `Subcommand` type and a runner on the `AdminClient` and the `GlobalArgs` of
  `ankh-cli`, so the group has the shared global flags. The leaf binary, such as `vadmin`
  or `rcli`, adds the group as a top-level variant beside the Ankh groups.
- **Sibling check.** Each module is in `SIBLING_CONSUMERS` of the Ankh xtask,
  so `cargo xtask check-siblings` runs its gates against the Ankh tree.

Current modules:

| Module | Schema version table | Routes | CLI group |
| --- | --- | --- | --- |
| `pinpoint` | `pinpoint_schema_version` | `PUT /api/v1/bug-reports/{report_id}` (`pinpoint_web::router`); `/admin/v1/bug-reports` and its subroutes (`pinpoint_web::admin_router`) | `bug-reports` (`pinpoint_cli::BugReportsCommand`, run with `run_bug_reports`) |

## Harness Contracts

Ankh tests run without depending on Restless or Verber. Harness code uses
config structs and injected clocks, UUID generators, token generators, mail
sinks, audit sinks, and hook recorders. Tests do not use sleeps to wait for
side effects.

Ankh local Postgres defaults to port `55435` and `../ankh/tmp/pgdata`.
`ankh_db::test_support::with_fresh_db` creates a unique database per call,
applies only Ankh schema, runs a caller-supplied seed callback, and drops the
database during teardown.

## Staged Test Gates

| Stage | `cargo xtask test` in `../ankh` must cover |
| --- | --- |
| 1 | Workspace/crate/package smoke tests and harness trait skeletons only. |
| 2 | Type/name/constant tests and `@ankh/types` generation freshness. |
| 3 | DB integration tests and fresh database helper tests. |
| 4 | Mail rendering, `RecordingMailer`, and `DevMailer` tests. |
| 5 | In-process public web/router tests. |
| 6 | In-process admin web/router tests. |
| 7 | CLI command tests against the in-process admin router. |
| 8 | Frontend unit tests and Ankh-only web harness smoke tests. |
| 9 | `ankh-xtask` orchestration tests. |

## Leaf-Owned Product Surfaces

Restless keeps channels, soundscapes, samples, API submission tokens, listener
tokens, Cloudflare edge logic, audio/player code, blob storage, product route
mounting, product CLI commands, frontend shell, player app, side nav,
soundscape editor, brand, testdata overlays, and edge/teststream/desktop/wasm
xtask commands.

Verber Web keeps product routes, product services, product schema, `vadmin`,
config paths, frontend shell, landing/vision/dashboard pages, brand assets,
theme, route targets, testdata overlays, xtask port choices, state directory
names, and product build steps.
