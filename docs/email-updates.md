# Operate email updates

Run `vadmin updates doctor` for Verber Privacy or `rcli updates doctor`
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
rcli updates mode set off --revision N --confirm HOST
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
in any of these settings blocks optional mail. Account mail continues.
Check `doctor` for missing settings, schema version, transport, limits
and the last mode change. Require `test_user_active` to be true. Verify
the test user's subscription separately.

## Qualify one sender

Repeat at setup and after a change to the mail path. Keep subscriber mail
off until the checks pass. These checks require operator observation.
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
3. Set `test` mode. Sign in as the configured user. In **Account → Settings →
   Email**, select **App updates** and save. Create a short `setup.md`
   message for the operator. Use a dedicated key, even with no subscribers.
   For example, on Restless run each command below separately.

   ```sh
   rcli updates doctor
   rcli updates mode set test --revision N --confirm HOST
   rcli updates preview app-updates --key murmur-setup --subject "Murmur mail check" --body setup.md
   rcli updates test ID
   ```

4. Check the received copy for the `[TEST]` prefix and the correct sender,
   links and footer. Inspect the original message. Require a passing DKIM
   signature whose `h=` list includes both `List-Unsubscribe` and
   `List-Unsubscribe-Post`.
5. Follow the footer link and confirm the unsubscribe. Verify the choice
   in settings. Subscribe again there. Run `rcli updates test ID` again
   with a **new** request ID. The first message’s links are now invalid.
   Use the mail client’s unsubscribe action on the second message.
   Check the result in settings, then subscribe again for release tests.
6. Discard the setup draft with `rcli updates discard ID --confirm murmur-setup`.
   For Verber, use `vadmin` throughout with a separate key such as
   `privacy-setup`. Record the results separately for each sender.
   Keep personal links and credentials out of the record.

## Check a subscription

Signup, waitlist release, access grants and downloads grant no consent.
Only an explicit choice in settings or a verified direct request permits
enrollment. Before the first Verber send, review both known direct requests
individually. They apply only to Verber Privacy. Start Restless without
imported subscribers.

```sh
vadmin updates topics app-updates
vadmin updates user USER --topic app-updates --history
```

Use the account UUID or email for `USER`. Require `verified` to be true.
Compare the displayed address with the request. Inspect all pages for later decisions. If the request
still applies, use the returned account UUID. Supply the actual
`YYYY-MM-DD` request date if known. Otherwise omit `--requested-on`.

```sh
vadmin updates subscribe USER_UUID app-updates --requested-on DATE
vadmin updates subscribers app-updates --state active --eligible yes
```

An active subscription and current eligibility are separate. Delivery
requires a verified, released, unsuspended account with the subscribed
address. The configured test user receives only marked tests. A deleted
account’s replacement starts unsubscribed. An address mismatch blocks
enrollment and delivery. The user can still opt out.

To end a subscription, copy its active ID from the lookup. For example,
on Restless run `rcli updates unsubscribe USER app-updates --subscription UUID --confirm app-updates`.
A stale ID cannot end a later subscription. Only the user can opt back in
through settings. A bounce or complaint leaves the choice unchanged.
Do not copy SES blocks into Ankh or retry because a bounce arrived.

## Review a published release

Use a distinct release key within the topic. Replace `VERSION` with the
published version. Prepare a single-line subject and a Markdown file.
Use absolute HTTPS links without credentials. Images are unsupported.
Raw HTML appears as text. Use `--body -` to read standard input.

### Verber Privacy

```sh
vadmin updates doctor
vadmin updates mode set test --revision N --confirm HOST
vadmin updates preview app-updates --key privacy-VERSION --subject "Verber Privacy VERSION" --body message.md
vadmin updates test ID
vadmin updates show ID --part text
vadmin updates show ID --part html
vadmin updates show ID
vadmin updates recipients ID
```

### Restless Murmur

```sh
rcli updates doctor
rcli updates mode set test --revision N --confirm HOST
rcli updates preview app-updates --key murmur-VERSION --subject "Restless Murmur VERSION" --body message.md
rcli updates test ID
rcli updates show ID --part text
rcli updates show ID --part html
rcli updates show ID
rcli updates recipients ID
```

Use the UUID from `preview` for `ID`. It identifies the draft and the
eventual release. Compare the received test with both rendered bodies.
Stored bodies use placeholder links. Inspect `--part markdown` for the
source. Check the host, sender, key, exclusions and frozen recipients.
Investigate unexpected counts. Preview counts reflect local eligibility.
SES can suppress delivery after acceptance.

If the audience is empty, stop. Discard the draft with `discard ID --confirm KEY`.
To change the copy or refresh membership, repeat the preview command
with `--replace ID`. Review and test the new ID from the beginning.
Later subscriptions never join a frozen audience.

### Obtain approval before enabling live mode

Obtain approval for the exact product, draft ID, key, message and audience.
If any check fails, hold the release. Run only the approved product’s
commands. Read the revision again before enabling live mode.

```sh
vadmin updates doctor
vadmin updates mode set live --revision N --confirm HOST
vadmin updates send ID --confirm privacy-VERSION
vadmin updates show ID
```

For an approved Restless release, use its own ID and revision.

```sh
rcli updates doctor
rcli updates mode set live --revision N --confirm HOST
rcli updates send ID --confirm murmur-VERSION
rcli updates show ID
```

Confirmation skips recipients who no longer qualify. If none remain,
it discards the draft and frees the key. Otherwise the key stays reserved
even after completion or cancellation. Check the final summary. Return
the product to `off` when the sending window ends.

## Recover an interrupted send

Stop after a transport error. A disconnected client can leave a submission
running on the server. Inspect the release before continuing. These examples
use Verber. Use `rcli` for the same operations on Restless.

```sh
vadmin updates releases --topic app-updates --key KEY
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
To resume an approved send in live mode, run `vadmin updates send ID --confirm KEY`.
This continues the **whole release**. Add `--max-messages 1` to limit this
invocation to one provider submission. To stop permanently, run
`vadmin updates cancel ID --confirm KEY`. Cancellation skips pending
recipients and preserves late results.

For an interrupted test, inspect `vadmin updates recipients ID --tests`.
Use `vadmin updates test ID --request UUID` with the original request UUID
to recover a recorded result. Never retry blindly. An unresolved test
blocks confirmation and replacement. After the deadline you can discard
the draft, preview a new one and test explicitly. A second copy may arrive.

## Use the CLI in scripts

Use `--profile`, `--config`, `--base-url` and `--trace-id` with the selected
product. Check the destination before sending credentials. Lists default
to 50 records. Use `--limit` and pass `next_cursor` unchanged to `--cursor`
with the same filters. For example, run
`rcli updates subscribers app-updates --eligible no --limit 25 --format json`.

The default format is `table`. JSON results use one document on stdout.
Progress and generated test request IDs go to stderr. Use `--quiet` to
suppress progress. Protect account lookup results and history.

A successful query exits zero even if the release has failures.
An empty confirmation exits zero. A send with pending, in-flight, failed
or unknown subscribers prints its summary and exits nonzero. Check the
error code and inspect the release before any further operation.
