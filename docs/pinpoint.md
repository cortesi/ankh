# Pinpoint

The Ankh workspace includes Pinpoint from revision `e74ee618a5aac0762552349ca3d7f0cc4de1cf8a`.
See [Pinpoint vocabulary](pinpoint-vocabulary.md).

pinpoint is the shared bug reporter of Verber and Restless Murmur. A person presses one "Report
bug" button, points at the item with the problem, and sees all the data of the bug report before
the submit. Redaction removes data about the person and the computer, and the preview marks each
redaction.

pinpoint holds the bundle format, the client, the server, and the CLI. It uses Ankh for accounts, sessions, the database, and the admin authentication. Enable the `reports` feature in each Ankh server and CLI crate. Each product supplies its own context through one client trait.

## Crates

- `pinpoint-types`: the bug report bundle format, the manifest, and the consent record of each
  part.
- `pinpoint-redact`: the redaction of the text parts and the pointer, with a mark for each
  redaction.
- `pinpoint-egui`: the bug report sheet in egui, point mode with its overlay, the screenshot part
  with its crop and blur tools, the state machine of the sheet, and the client trait that a product
  implements.
- `pinpoint-picker`: the picker script that a host runs in embedded web content in point mode.
- `ankh_db::reports` owns the report tables, metadata queries, and triage transitions.
- `ankh_web::reports::BugReports` mounts the device upload and sysadmin routes.
  Enable reporting with `.bug_reports(BugReports::default())` in the product builder.
  The `reports` feature alone leaves these routes off.
- `ankh_cli::reports`: the `bug-reports` admin command group on `ankh-cli`, the triage interface of the
  agent of the owner. A product CLI adds `BugReportsCommand` as a top-level group, and runs it with
  `run_bug_reports` and a `LinkFn` that derives the report links of the product from the metadata
  map.
- `ankh_testdata::reports`: deterministic bug reports for the tests and the demo stack.

## The `bug-reports` command group

Each command calls one admin route. With `--format json`, it prints the JSON of the route.

| Command | Effect |
| --- | --- |
| `bug-reports list [--state new\|triaged\|archived] [--limit N] [--cursor C]` | One page of bug reports, the newest first. |
| `bug-reports show ID` | The bug report: its manifest, metadata map, parts, sender, triage state and note, and the report links of the product, as `links`. |
| `bug-reports part ID PART [-o FILE]` | The bytes of one part, to the file or to stdout. |
| `bug-reports triage ID [triage\|archive\|reopen]` | Apply a triage event. The default is `triage`. A refused event fails with the error code of the 409, such as `not_new`. |
| `bug-reports note ID TEXT`, `bug-reports note ID --clear` | Set or clear the triage note. |
| `bug-reports delete ID --expect-host HOST` | Delete the bug report and its parts, after a confirmation. |

## Submission and storage

The sheet shows the encoded size. The 8 MiB limit includes the manifest and
all frame lengths. Review the preview again after each edit. If the report
is too large, crop the screenshot, remove attachments or save a local copy.

The outbox checks the file size and the approved manifest before it uploads
a queued report. A changed file, an oversized report or HTTP 413 pauses that
entry. Export copies the exact file. Only Delete removes it. Sign-in and
Retry leave these entries paused and allow other reports to proceed.

The server accepts at most eight concurrent uploads and verifies every frame.
The default hourly limits are 20 new reports per account and 500 per service.
The server locks the user and checks the device again in the transaction that
writes the report and its parts. A retry must match both account and manifest.

Postgres stores the bytes in `bug_report_parts.content`. A sysadmin can download
one part at a time. Lists and triage use metadata. Deleting a report removes its
parts. Deleting the account removes all its reports and parts.

The `pinpoint` component of `schema_migrations` records the storage version.
An upgrade from the verified version 1 schema discards all legacy reports
and parts once. A fresh database installs version 2 directly. The migration
uses a temporary reference schema for the comparison, so the migration role
needs permission to create a schema. Keep the legacy object store through
release verification. No current application needs access to it.

## The draft assistant

A product can offer a draft assistant, such as an agent that talks a bug report through with the
person and proposes its text. `ReportHost::draft_assistant` returns the offer: absent, unavailable
with a reason, or offered with the model of the assistant. The typed path stays available in each
case.

- "Talk it through with the agent" opens the agent path. The first time, the sheet shows the agent
  notice: the model provider receives the local context and the audit records, and the
  conversation costs tokens of the person. No turn starts before the person confirms it.
- The sheet asks the host to run each turn with `Effect::Ask`, and to stop a turn with
  `Effect::StopAgent`. The host gives each effect to its `DraftAssistant`, polls it on each frame,
  and applies each result with `Event::from`. No call blocks the frame.
- A `DraftAssistant` gets a `Turn`: the message of the person, the text of the draft, and the
  kinds. It returns a `Reply`: a message for the transcript and an optional `Proposal`, a text
  and a kind. It gets no handle to the sheet, and a reply changes only the conversation. So the
  assistant cannot select a part, change a consent record, save, or submit.
- "Use this text" is an event of the person. It puts the proposal into the text field, sets a
  known proposed kind, and records `Author::Agent` with the model as the author of the text.
- An edit of the person keeps the agent as the author, so a text that started as a proposal stays
  marked as the text of the agent. When the person clears the text, the author returns to
  `Author::Person`.
- `ScriptedAssistant` replies from a fixed list, for tests and gallery scenes.
