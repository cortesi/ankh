# Operator commands

Use `rcli` for Restless and `vadmin` for Verber. The examples use a local
Verber server. Give each operator a separate account and profile.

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
