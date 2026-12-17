# Ankh integration contracts

Restless Murmur and Verber each run a separate account directory. A matching
email or username in the other product grants no access. Use the account UUID
as the stable identifier within one directory. Both products require a username.

## Change a shared interface

Keep `ankh`, `restless` and `verber-mono` beside one another. The two sites
use Cargo path dependencies and local frontend packages. The native clients
use `ankh-client`. [Pinpoint](pinpoint.md) lives in this workspace.

1. Change the operation and its tests in Ankh. Update all callers together.
   Keep the Rust wire types in `ankh-types`. Generate the TypeScript declarations
   for both sites and the shared packages. Run `ncode api` for each affected
   Rust project and review the snapshots.
2. Run `ncode tidy` and `ncode test` in Ankh. Prepare the sibling workspaces
   and CEF as described in [development setup](../DEV.md).
3. Run `cargo xtask check-siblings --strict`. It checks Restless, the Verber
   site, Box and Privacy in sequence. Test the production images separately.

## Assemble a product

Use [AnkhBuilder](../crates/ankh-web/src/builder/mod.rs) to configure the
directory, origins, mail, optional reports, signup question and organization
policy. The product supplies a [ProductAdapter](../crates/ankh-core/src/lib.rs).
Keep the account mutation, audit record and required product changes in the
same transaction. Capture revocation targets before deleting their source rows.
Queue work that must reach another service after commit.

Restless owns trials, workspace resources, namespace policy, edge generations,
sample storage and player behavior. Verber owns admission and Privacy grants.
Restless exposes organization management. Verber keeps operator access to
existing organizations. While old invitations remain valid, Verber allows
acceptance without issuing new invitations. Check the inventory again with
writers stopped before retiring the remaining routes.

Read `GET /api/v1/auth/capabilities` and `GET /admin/v1/capabilities` to
discover the features of the current service. The [public router](../crates/ankh-web/src/api/mod.rs)
and [operator router](../crates/ankh-web/src/admin/router.rs) define the methods
and paths. Use `@ankh/auth-react` for account pages and `@ankh/ui` for shared
controls. The product supplies the shell, navigation, branding and product copy.

## Migrate a directory

Run the product migrator with writers stopped. Use the
[shared runner](../crates/ankh-db/src/migration.rs) with the product schema,
topic seeds, optional reports and runtime role. It serializes migration,
checks the starting catalog and records each component version and checksum
in `schema_migrations`. The runtime role must pass the schema and privilege
checks before the service accepts traffic.

| Component | Previous version | Current version |
| --- | --- | --- |
| Ankh | 4 | 5 |
| Pinpoint | 1 | 2 |
| Restless | 26 | 27 |
| Verber | 3 | 4 |

The upgrade preserves account UUIDs, usernames, web sessions, operator access,
test devices and subscription history. People must sign in again on native
devices. Discard the old Pinpoint reports and attachments. Rerunning the
migration must preserve new device sessions and new reports. See the
[populated upgrade harness](../crates/ankh-db/src/test_support.rs) for the
fresh install, concurrent migrators, rollback and rerun checks.

## Authorize an account

Read `account_standing` for the state derived from `verified_at`, `waitlisted`
and `suspended_at`. Keep credentials separate from the contact address.
Bind sensitive requests to the displayed account and the relevant revisions.

| State | Browser access | Native sign-in |
| --- | --- | --- |
| `unverified` | Sign in and use routes that require only release. | Refuse |
| `unverified_waitlisted` | Sign in, verify and view the waitlist. | Refuse |
| `verified_waitlisted` | Sign in and view the waitlist. | Refuse |
| `active` | Use product features subject to product permissions. | Allow |
| `suspended` | Refuse sign-in. | Refuse |

Verification preserves the first verification time. A waitlisted account
must verify before release. Suspension revokes sessions. Verification during
suspension updates the underlying facts. Reinstatement clears the suspension
and leaves revoked sessions revoked. Restless does not start a trial on
reinstatement.

The [account routes](../crates/ankh-web/src/api/sensitive.rs) cover recent
proof, password and email changes, browser sessions, global logout and closure.
Use `GET /api/v1/account/closure` to preview blockers before requesting closure.
Transfer organization ownership first. Closure deletes reports and attachments.
Restless records work for edge revocation and sample cleanup.

Operator-created test users have kind `operator_test`. An operator may issue
a device session for an active test user. The operator device endpoint refuses
personal accounts. Keep these credentials out of logs and source control.

## Sign in from a native app

Use the [native client](../crates/ankh-client/src/lib.rs) and
[device routes](../crates/ankh-web/src/api/device_routes.rs) for the Restless
desktop player, Box and Privacy. The Restless browser player uses the browser
session.

1. Open a loopback listener, generate state and a PKCE verifier, then open
   `GET /api/v1/device/authorize` in the system browser with the S256 challenge.
2. The server binds a pending request to that browser. Resume the request
   after sign-in. Show the account and device at `/authorize-device`.
   Reading or reloading the request cannot grant access.
3. Confirm with a protected `POST /api/v1/device/authorize`. Cancellation
   uses `DELETE /api/v1/device/authorize/{request}`. A decision consumes the
   request across tabs.
4. Check the callback state and exchange the single-use code and verifier
   at `POST /api/v1/device/token`. Store the resulting bearer only after
   validating the response. Reopen the browser for a new attempt after expiry.
5. Sign out the current device with `DELETE /api/v1/device/session`.
   Browser settings list devices at `GET /api/v1/device-sessions` and revoke
   one with `DELETE /api/v1/device-sessions/{id}`.

The [defaults](../crates/ankh-constants/src/lib.rs) give a browser session
30 days, an operator token one day and a device grant ten minutes. A valid
device request renews the device session for 90 days. Restless limits each
account to ten active devices. Verber configures no device count limit.

Verber alone mounts the [temporary device login router](../crates/ankh-web/src/legacy.rs).
Installed Privacy Desktop builds use `POST /api/v1/device/login` after the one-time
device reset. The route shares website login limits, requires an active account and
issues a revocable device token. It accepts no browser origin and sets no cookie.
Remove this router after the next desktop update and user notice.

## Operate mail and background work

Account operations queue required mail. Check the delivery outcome before
retrying a user action. Use [operator commands](operators.md) to inspect jobs,
review failures and retry eligible work. Both `rcli` and `vadmin` bind their
credentials to the selected product and destination.

Use the [topic mail procedure](email-updates.md) to preview and approve the
audience. One reviewed send processes the batch. The server checks each
recipient and records each attempt. Review remaining work before resuming
an interrupted send. Preserve the author's message and append the unsubscribe
link for optional subscriptions.

The [preference routes](../crates/ankh-web/src/api/topics.rs) check the account,
address and observed subscription period on each edit. Reload on conflict.
A retired topic keeps its history.
