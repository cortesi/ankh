# Operator commands

Use `rcli` for Restless and `vadmin` for Verber. The examples use a local
Verber server. Give each operator a separate account and profile.

## Inspect a running process

A new task checks the runtime role, schema and configured operator before
opening traffic. The process refreshes database compatibility every ten
seconds using its own pool. A confirmed mismatch withdraws readiness at
once. An unavailable database leaves an existing task at most sixty seconds
from its last successful check. A later operator account change blocks
release approval without withdrawing the whole service.

Use the task's private checker with the configured operator identity. Check
the image digest independently. The local status report alone cannot
authorize a replacement.

| Command | Check |
| --- | --- |
| `/app/private-check live` | Fresh schema and operator checks, running workers and readiness. |
| `/app/private-check paused` | Fresh checks with the product worker pause set. |
| `/app/private-check staged` | Fresh checks before admission with no workers or in-flight activity. |
| `/app/private-check status` | Process activity and drain state only. |

A normal task retirement closes local admission and drains HTTP, worker
jobs and product resources together. It never changes the product pause.
Report unfinished external actions as uncertain and reconcile them before retrying.

## Verify a schema transition

Use the release's database administrator commands. Restless uses
`restless-dbadmin` and Verber uses the `db` command group.

1. Match `descriptor` to the approved binary, product and source revisions.
   Compare `ledger` with the approved starting rows and fingerprint.
2. For an expansion, verify that every active and rollback build accepts the
   target. Test under writes on a populated disposable database. Confirm that
   both versions retain their permissions and workers remain active.
3. Use the migration role and `migrate --online-from FINGERPRINT` only for
   reviewed additions. Keep workers running. The transaction limits lock waits
   to two seconds and individual statements to 30 seconds.
4. If the commit response is lost, reconnect and run the same approved command
   with the original fingerprint. Under the migration lock it rechecks both
   schema and permissions. It verifies an already committed target without
   replaying SQL. Only an intact predecessor permits a retry. Stop on any
   other state or verification failure.
5. Compare the final `ledger` to the target and verify runtime readiness on
   fresh connections. The compatibility build's strict `version` check still
   rejects changes beyond its own migration target.
6. Keep removal offline. Block it while any active tasks, workers, queued
   jobs, supported clients or rollback binary need the old representation.
   Verify the replacement rollback image, stop writers and follow the
   product's offline procedure.

## Rehearse product maintenance

Use only a disposable database. Set `DATABASE_URL` to its local operator
connection with an explicit non-default port. The example uses the database
role to authorize changes. The runtime role cannot change the product gate.

1. Verify Ankh 7 and check each running task's release descriptor. Require
   `control_acknowledgements` on every task. Match the registered writer IDs
   to the startup logs. An empty writer list alone cannot prove a safe stop.
2. Read the current generation and choose a new operation UUID. Save both
   before requesting a pause.

   ```sh
   cargo run -p ankh-db --example ankh-quiescence -- status
   cargo run -p ankh-db --example ankh-quiescence -- pause "$generation" "$operation"
   ```

3. Check `status` until the same operation reports `paused` and no missing
   writers. Confirm that no conflicting leases or unresolved deliveries
   remain. A disconnected writer has no automatic expiry. Fence the process
   and reconcile its work before removing a stale registration.
4. Run fresh private checks on all replacement tasks. Verify product
   prerequisites, worker state and provider restrictions. Use the generation
   returned by the pause and the same operation UUID to resume. Supply every
   verified replacement writer ID. The example assumes two writers.

   ```sh
   cargo run -p ankh-db --example ankh-quiescence -- resume "$paused_generation" "$operation" "$first_writer" "$second_writer"
   ```

5. Verify that the prior worker setting returned. Check traffic, job claims
   and product resources independently. After a lost response, read `status`
   and retry the same command with its original arguments. Stop if the
   generation or operation conflicts.

## Sign in and revoke access

```sh
vadmin --profile local auth login --base-url http://127.0.0.1:8081
vadmin --profile local auth whoami
```

Check the displayed destination and enter your credentials. Interactive login
requires no host confirmation. Use HTTPS outside loopback development.
The profile binds the token to the product, origin and base path. A new
destination or an older unbound profile requires a new login. Keep the
configuration private.

For unattended login and privileged commands, supply `--expect-host`.
Include the port only when it differs from the default for the URL scheme.
The CLI checks this option even in an interactive terminal. Send one password
line on a protected stream. Keep passwords out of arguments and logs.

```sh
vadmin --profile local auth login --email admin@example.com --password-stdin \
  --expect-host 127.0.0.1:8081 < "$PRIVATE_PASSWORD_FILE"
```

Use `auth revoke-others` to invalidate all other sessions for this operator.
Use `auth logout` to end the selected session. Logout clears the selected
local token even if the remote service is unavailable. If remote revocation
fails, sign in again and revoke the other sessions. Emergency password rotation
invalidates outstanding operator credentials.

For device or channel token creation, give `--token-out` a new path in a
private directory. Only that file receives the credential. Use the ID in
the command output for revocation.

## Review one account

```sh
vadmin --profile local users list --state verified_waitlisted --oldest-first --limit 50 --format json
vadmin --profile local users inspect USER
vadmin --profile local users release UUID --dry-run
```

Use `--cursor` with the same filter, limit and order for another page.
Use `--email` for substring search. Inspection accepts an exact email address
or UUID. Check the account, holds and effect before release. Keep signup answers
and account details private.

Run `users release UUID` and approve the displayed account to admit one user.
For unattended commands, supply `--expect-host HOST`. For an email target
also supply `--expect-id UUID`.
If the account or state changes, inspect it again before acting.

Verber grants Privacy only when the account leaves the waitlist. Use
`--no-privacy` to omit the grant. If the response is lost, use the displayed
operation ID, UUID, original state and Privacy choice for recovery. Check
the current decision with `users inspect UUID`.

## Investigate jobs

Use `jobs doctor` for worker pauses, expired leases, overdue work and uncertain
or quarantined submissions. Use `jobs list` and `jobs inspect ID` for the
attempt count, next attempt and reason. A notice ID means the operation queued
work. Check the job for the outcome.

Use `jobs retry ID` only after checking the target. The server checks the
ordering, limits and eligibility again. Request fresh account mail through
the original user flow. Resolve uncertain topic attempts with provider evidence
as described in [Email updates](email-updates.md).

On HTTP 503, wait for maintenance to finish. Keep the profile. Check the previous
operation before trying a write again.
