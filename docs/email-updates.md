# Operate email updates

Run `vadmin updates doctor` for Verber Privacy or `rcli --profile prod updates doctor`
for Restless Murmur. Use a sysadmin profile for that product. Check the
host, product, sender and public link origin before you make changes.
Stop if any value is unexpected. `doctor` sends no mail.

Both products use the topic key `app-updates`. Each has its own accounts,
subscriptions, sender, mode and releases. Never transfer an audience or
approval between products. Publishing a release does not send email.

Run the examples **one command at a time**. Replace uppercase placeholders
with values from the selected product. Use `HOST` exactly as shown, including
any port. Read the current revision `N` before each mode change.

## Control sending

Start with release mail off. If you need to stop new submissions, read
`doctor` again and run the command for the affected product.

```sh
vadmin updates mode set off --revision N --confirm HOST
rcli --profile prod updates mode set off --revision N --confirm HOST
```

| Mode | What the service permits |
| --- | --- |
| `off` | Inspection, preference changes, preview and recovery |
| `test` | The same operations plus marked copies to the configured account |
| `live` | All operations, including confirmed subscriber sends |

A change affects all clients of the product. It cannot recall a message
already in flight. Raising the mode starts no work. A stale revision stops
a change or a send, even if another operator has restored the old mode.
Check who changed the mode and why before continuing. Verification,
password resets, invitations, settings and unsubscribe work in every mode.

Configure each server separately. Use `--mail ses` for production and
captured mail for development. A no-op transport cannot send topic mail.

| Server setting | Value |
| --- | --- |
| `UPDATES_TEST_USER_ID` | UUID of a verified, active user of this product. A sysadmin login alone cannot receive tests. |
| `UPDATES_MIN_INTERVAL_MS` | Positive milliseconds between submissions in this database, including tests and retries. |
| `UPDATES_MAX_ATTEMPTS` | Positive limit per subscriber per release, including the first submission. |

Set both limits explicitly. Allow for both products and leave capacity
for account mail within the regional quota. A missing or malformed value
in any of these settings blocks topic mail. Transactional mail continues.
Check `doctor` for missing settings, schema version, transport, limits
and the last mode change. Require `test_user_active` to be true. The configured
account controls only direct tests. It needs no subscription.

## Qualify one sender

Repeat at setup and after a change to the mail path. Hold routine releases
until the checks pass. These checks require operator observation.
A successful command alone does not qualify a sender.

1. In the infrastructure checkout, run `uv run ./infra.py mail diff --product verber`
   or `uv run ./infra.py mail diff --product restless`. Verify SES production
   access, region (Verber uses `us-east-1`), sender, DNS authentication,
   daily quota and send rate. Check that the service role can send only
   from its own identity.
2. Verify feedback forwarding and suppression for both bounces and complaints.
   Check the active configuration set as well as the account settings.
   Use the [SES mailbox simulator](https://docs.aws.amazon.com/ses/latest/dg/send-an-email-from-console.html)
   with the same sender and feedback settings. Confirm both notifications
   reach that product’s support route. A simulator bounce does not add an
   entry to the [suppression list](https://docs.aws.amazon.com/ses/latest/dg/sending-email-suppression-list.html).
3. Check one marked copy and one ordinary delivery as described below.
   Verify arrival in the intended mailbox. A direct test cannot qualify
   unsubscribe links because it contains no working link or list headers.
4. Test both unsubscribe actions on separate controlled subscriptions.
   Use the footer confirmation on one delivery. Use the mail client's
   unsubscribe action on another. Verify that each action ends only the
   original subscription. Never exercise these actions on a membership
   that must remain active.

## Manage the product catalog

Prefix each remaining example with `vadmin updates` for Verber or
`rcli --profile prod updates` for Restless Murmur. For example, run
`rcli --profile prod updates topics --all` to include retired keys.

```sh
topics
topics build-news
topic create build-news --label "Build news" --confirm HOST
topic edit build-news --label "Build announcements" --confirm HOST
```

Inspect the key before creating it. An unknown key returns 404. A duplicate,
retired key or blocked change returns 409. After a lost response, read the
key again before repeating any write.

Use up to 64 lowercase ASCII letters and digits in groups separated by
single hyphens. Choose a label of 1 to 100 characters for the admin list
and message footer. Correct the label only if the purpose stays the same.
A new purpose needs a new key and new enrollment. The last committed edit
wins. An identical edit leaves the timestamps unchanged.

Creation starts an empty topic. It adds no settings control, enrolls
nobody and sends no message. To retire a key, inspect its blocking release
IDs first. Resolve drafts and pending or in-flight deliveries, including
tests and work on cancelled releases. Only then run
`topic delete build-news --confirm HOST`.

**Retirement is permanent.** The key, prior releases, membership history
and unended subscriptions remain available for inspection. Eligibility
falls to zero. No new enrollment, send or retry can use this key.
Existing unsubscribe links and administrative unsubscribe still work.

### Which accounts receive mail?

| Topic | Membership | Live eligibility |
| --- | --- | --- |
| `users` (All users) | Every account, including suspended and waitlisted accounts. Membership follows account creation and deletion. | Every verified account at the frozen address, even if suspended or waitlisted. |
| Optional topic | One active subscription per account and topic. | An active, verified account at the subscribed address. The original subscription must still be active. |

Reserve `users` for essential account notices. It is read-only, has no
unsubscribe action and never appears in settings. Obtain explicit approval
of the notice and frozen audience before any live account broadcast.
Keep release news on optional topics.

Only `app-updates` appears in each product's settings. Verber enables
**Verber Privacy Updates** at `/app/settings` for new accounts and, on
upgrade, accounts without prior history. This includes accounts that cannot
yet receive optional mail. Restless Murmur keeps **App updates** at
`/settings` as an opt-in. Neither product displays other topics, even to
members. Login, verification and changes in access do not enroll users.

### Inspect or change an optional membership

```sh
user USER --topic TOPIC --history
subscribers TOPIC --state active
subscribers TOPIC --state ended
```

Use an account UUID or email for `USER`. Check the verified address and
each period's start, end, source and operator. Keep any request evidence
with the product. Ankh stores membership periods without form wording.

For a verified account that has never joined, run `subscribe USER_UUID TOPIC`
using the UUID from the lookup. Repeating an active enrollment changes
nothing. To end it, run
`unsubscribe USER TOPIC --subscription UUID --confirm TOPIC` with the active
subscription UUID. Pending deliveries for that subscription stop.
An admin cannot revive an ended period. Only a user with a product form
can rejoin. The new UUID protects that choice from old links and commands.

## Review destinations before any submission

Use `--dry-run` to inspect a draft while sending is off. It sends no
message, reserves no request or rate slot, and creates no personal link.
Read the complete result in a private terminal. Keep addresses, personal
links and review hashes out of logs and release notes.

Check the product host, operation, topic, ID, key, subject, mode and blockers.
Compare the count with **every** UUID, address and applicable subscription
ID. Check the preview exclusions and current exclusions separately. Stop on
a partial list, unexplained difference or unexpected destination. A mode
blocker is expected during review with sending off.

The `review` value binds this selection to the administrator, host, message,
operation and request. Pass it as `--review HASH` only after inspection.
A mode change alone does not change the checksum. For a marked copy, use the same account and
request UUID for review and submission. If the selection changes, inspect
a new dry run. A checksum cannot replace authorization or approval.

`--only-user UUID` requires exactly one matching destination. It never
filters a larger audience. Use it on both commands for a single-account
check. `--max-messages 1` limits submissions but cannot enforce identity.

## Check one mailbox in each product

Obtain authorization for the exact checks. Use Verber first, then Restless,
with separate account UUIDs, release keys, subject references and request
UUIDs. Verify the owner independently in each product. Compare the UUID
and address with the configured account on every running task.
Keep other sending clients stopped. **Restore off after each submission
and on every error.** Read `doctor` for a fresh revision before each change.

### Prepare a single optional membership

With sending off, inspect `topics users` and `topics test`. Here `test`
is an ordinary optional key. Create it only if absent. Check all current
members and the owner's history before enrolling anyone. Skip an already
correct enrollment. Stop on conflicting use, retirement, a prior opt-out
or any other member. Never remove another member to pass a check.

```sh
topic create test --label "Test" --confirm HOST
user OWNER_UUID --topic test --history
subscribers test --state active
subscribe OWNER_UUID test
subscribers test --state active
```

### Send one marked account check

Use harmless copy. The `--test-only` option on `users` freezes zero live
recipients. Use the returned draft ID for `A`. A direct test uses the
configured active, verified account independently of membership.

```sh
preview users --test-only --key KEY_A --subject "PRODUCT account notice check REF_A" --body users.md
doctor
mode set test --revision N --confirm HOST
test A --request UUID_A --only-user OWNER_UUID --dry-run
```

Require one matching owner destination and zero live recipients. If all
checks pass, use this dry run's review value.

```sh
test A --request UUID_A --only-user OWNER_UUID --review HASH_A
doctor
mode set off --revision N --confirm HOST
show A
recipients A --tests
discard A --confirm KEY_A
```

Verify one `[TEST]` copy, no unsubscribe action and zero live attempts.
Stop on uncertainty. Discard the draft before enabling live mode.

### Send one ordinary optional message

Use the returned ID for `B`. Skip a preliminary marked copy for this
single-mailbox check. Inspect the frozen audience while sending is off.

```sh
preview test --key KEY_B --subject "PRODUCT delivery check REF_B" --body test.md
show B
send B --confirm KEY_B --only-user OWNER_UUID --dry-run
```

Require one unended membership, one frozen row, one eligible destination
and zero exclusions. Check the exact owner UUID, address and subscription
ID. Review `releases` and `topics`. Require B to be the only open draft
and check for pending or unresolved work across all topics. Stop if any
check fails. Only after review and authorization run these commands.

```sh
doctor
mode set live --revision N --confirm HOST
send B --confirm KEY_B --only-user OWNER_UUID --review HASH_B --max-messages 1
doctor
mode set off --revision N --confirm HOST
show B
recipients B
```

Verify one live attempt without a test ID. Retain the release and
subscription. Search the intended mailbox by exact subject reference.
Check sender, recipient, product, timestamp and body. Require one matching
copy per reference. Check spam before reporting a missing message.
For the live copy, inspect the footer and a passing DKIM signature whose
`h=` list covers `List-Unsubscribe` and `List-Unsubscribe-Post`. Leave
the subscription intact. Reconcile both products separately. A provider
receipt cannot establish arrival.

## Send a routine release

Use a unique release key, single-line subject and Markdown file. Use
absolute HTTPS links without credentials. Images are unsupported. Raw
HTML appears as text. Use `--body -` to read standard input.

Include any signature or contact details in the Markdown. Ankh preserves
the source as plain text and renders HTML without the account email layout.
For optional topics, Ankh appends only the unsubscribe link. Account
notices have no automatic footer.

```sh
preview app-updates --key KEY --subject "PRODUCT VERSION" --body message.md
show ID --part text
show ID --part html
recipients ID
test ID --request UUID --dry-run
```

Check the frozen audience and rendered copies. Use `show ID --part markdown`
for the source. Review the marked copy's single destination. If correct,
enable test mode, submit the same request and restore off.

```sh
doctor
mode set test --revision N --confirm HOST
test ID --request UUID --review TEST_HASH
doctor
mode set off --revision N --confirm HOST
send ID --confirm KEY --dry-run
```

Inspect the received test, including its inert unsubscribe placeholder.
A subscribed operator can also receive the ordinary copy. To change content
or refresh membership, repeat preview with `--replace ID`. Review and test
the new ID from the beginning. Later joiners never enter a frozen set.

Stop on an empty audience. Obtain approval for this product, ID, key,
message and complete live list. Only then enable live mode.

```sh
doctor
mode set live --revision N --confirm HOST
send ID --confirm KEY --review LIVE_HASH
doctor
mode set off --revision N --confirm HOST
show ID
```

Reconcile submissions, skips and exclusions. SES can suppress delivery
after acceptance. A bounce or complaint does not change a preference
or justify a retry. Publishing or deploying the product never sends mail.

## Recover an interrupted send

Stop after a transport error. A disconnected client can leave a submission
running on the server. Inspect the release before continuing. These examples
use Verber. Use `rcli --profile prod` for the same operations on Restless.

```sh
vadmin updates releases --topic TOPIC --key KEY
vadmin updates show ID
vadmin updates recipients ID --state unknown
vadmin updates attempts RECIPIENT_ID
```

Use `releases` to recover a lost ID. Check the sender in `show`. Compare it
with the sender on each attempt. Inspect the attempt ID, deadline,
outcome, provider ID, error code and decision.
Separate tests from subscription counts. Anonymous counts survive account
deletion. An in-flight attempt becomes `unknown` after its deadline on the
database clock. A late response can still settle it. Acceptance proves
provider acceptance only.

**Without evidence, leave an unknown attempt open.** If evidence arrives,
choose exactly one action below. Use a reference to the evidence, without
personal links or raw provider errors. A final rejection cannot gain a retry
later.

| Evidence | Command |
| --- | --- |
| Verified acceptance | `vadmin updates resolve ATTEMPT_ID --outcome accepted --message-id PROVIDER_ID --evidence REF` |
| Permanent rejection | `vadmin updates resolve ATTEMPT_ID --outcome permanent --evidence REF` |
| Temporary rejection, close as failed | `vadmin updates resolve ATTEMPT_ID --outcome temporary --evidence REF` |
| Temporary rejection, request another attempt | `vadmin updates resolve ATTEMPT_ID --outcome temporary --evidence REF --retry --confirm KEY` |
| Provider already recorded a temporary rejection | `vadmin updates resolve ATTEMPT_ID --retry --confirm KEY` |

Resolution sends nothing. Only the latest eligible subscriber attempt
can return to pending, subject to the attempt limit. Inspect the queue.
After any interruption or explicit retry, run
`vadmin updates send ID --confirm KEY --dry-run` while off. Review all
remaining work and approval again. Retirement blocks retries.
Resume in live mode with `vadmin updates send ID --confirm KEY --review HASH`.
This continues the **whole release**. Add `--max-messages 1` to limit this
invocation to one provider submission. To stop permanently, run
`vadmin updates cancel ID --confirm KEY`. Cancellation skips pending
recipients and preserves late results.

For an interrupted test, inspect `vadmin updates recipients ID --tests`.
Inspect the recorded result first. A replay of the original reviewed request
returns its prior result. Never substitute a new UUID for a missing receipt. An unresolved test
blocks confirmation and replacement. After the deadline you can discard
the draft, preview a new one and test explicitly. A second copy may arrive.

## Use the CLI in scripts

Use `--profile`, `--config`, `--base-url` and `--trace-id` with the selected
product. Check the destination before sending credentials. Lists default
to 50 records. Use `--limit` and pass `next_cursor` unchanged to `--cursor`
with the same filters. For example, run
`rcli --profile prod updates subscribers app-updates --eligible no --limit 25 --format json`.

The default format is `table`. JSON results use one document on stdout.
Progress goes to stderr. Use `--quiet` to suppress progress. Protect
account lookup results and history.

A successful query exits zero even if the release has failures.
A send with pending, in-flight, failed or unknown recipients prints its
summary and exits nonzero. Check the
error code and inspect the release before any further operation.
