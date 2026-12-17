---
description: Approved terms and meanings of pinpoint.
---

# Pinpoint Vocabulary

This file defines the approved terms of pinpoint. Keep identifiers, commands, paths, and labels
exact.

| Approved term | Class | Approved meaning | Permitted variants |
| --- | --- | --- | --- |
| account line | Technical noun | The line of the sheet that names the account of a submit, such as "Sent as name@example.com". While the person is signed out, it states that the person can save the file but must sign in to submit. When the product cannot submit, it states the reason of the product. | account lines. |
| admin route | Technical noun | A route of the admin API of triage, under `/admin/v1/bug-reports`. It needs the bearer token of a sysadmin of Ankh. | admin routes. |
| binary part | Technical noun | A part without a byte preview, to which redaction does not apply, such as a full SQLite file. The person confirms it separately. | binary parts. |
| blur | Technical noun | A region of a screenshot part in which each block of pixels shows only the mean color of the block, so no text there stays readable. | blurs; verb: blur. |
| bug report | Technical noun | A report of a problem that a person sends to the owner of a product. It holds the text, the pointer, the versions, and the optional parts that the person selects. | bug reports. |
| bug report bundle | Technical noun | The versioned file of one bug report: the manifest and the parts. The preview, the saved file, and the upload read the same bundle. | bundle, bundles. |
| bug report sheet | Technical noun | The modal sheet in which the person writes a bug report, selects its parts, reads the preview, and saves or loads a file. | sheet, sheets. |
| candidate part | Technical noun | A part that the product captured at the press of "Report bug". A required candidate part is always in the bundle. The person selects each optional one. | candidate parts. |
| captured context | Technical noun | The data that the product captures at the press of "Report bug": the candidate parts, the pointer, and the redaction context. | None. |
| client trait | Technical noun | The trait that a product implements to give pinpoint its captured context, its kinds, its account line, and its metadata map. | None. |
| consent record | Technical noun | The record in the manifest of how a part entered the bundle: by default, or by a selection of the person. | consent records. |
| crop | Technical noun | The rectangle of a screenshot that its part holds. | crops; verb: crop. |
| device session | Technical noun | The Ankh session of a device, with a bearer token. A submit sends the token of the device session of the person. | device sessions. |
| domain part | Technical noun | The optional part that holds the domain of the item. While the person has not selected it, redaction removes the domain terms and the query values of the pointer. | None. |
| domain term | Technical noun | A string that names the domain of the item, such as `example.com`. | domain terms. |
| draft | Technical noun | The bug report that the person edits in the sheet, before a save or a submit. | drafts. |
| agent notice | Technical noun | The notice of the sheet before the first turn of the draft assistant: the model provider receives the local context and the audit records, and the conversation costs tokens of the person. The person confirms it. | None. |
| agent path | Technical noun | The path of the sheet in which the person talks a bug report through with the draft assistant, as an alternative to typing the text. It ends in the same sheet. | None. |
| draft assistant | Technical noun | An optional agent of the product that talks a bug report through with the person, and proposes the text and the kind of a draft. It returns only a message and a proposal, so it cannot select a part or submit. | draft assistants. |
| effect | Technical noun | An operation that the sheet asks the host to run, such as the save of a file. The host applies its result to the sheet as an event. | effects. |
| embedded target | Technical noun | A target that is an embedded page, such as a web view. The page outlines its own items, and the product resolves a pick of it to an item of the page. | embedded targets. |
| item excerpt | Technical noun | The optional part that holds the data of the item with the problem, after redaction. | item excerpts. |
| kind | Technical noun | The class of a bug report, such as an app bug or an idea. The product defines the kinds. | kinds. |
| manifest | Technical noun | The index of a bundle: the format version, the hash and the consent record of each part, the author of the text, and the metadata map. | manifests. |
| manifest hash | Technical noun | The SHA-256 of the manifest JSON. The manifest holds the hash of each part, so the manifest hash identifies the bundle. | None. |
| manual redaction | Technical noun | A redaction of each occurrence of a text that the person selects in a part. | manual redactions. |
| mark | Technical noun | The record of one redaction in the redacted text: the category, the byte range, and the token, such as `[home]`. | marks. |
| metadata map | Technical noun | A map of strings in the manifest, where a product stores its own links, such as a rule ID. | None. |
| offline queue | Technical noun | The local list of the bug reports that the person submitted and the server has not received. Each entry has a queue state. | queue. |
| optional part | Technical noun | A part that is off until the person selects it. | optional parts. |
| part | Technical noun | One unit of data of a bug report, such as the text, the pointer, a screenshot, or the logs. | parts. |
| pick | Technical noun | What the person selects in point mode: a target or an element with an address, by a click, or a region, by a drag. In embedded web content, the reply of the picker holds its address, its kind, its label, and its bounds. | picks; verb: pick. |
| picker | Technical noun | The script of `pinpoint-picker` that a host runs in embedded web content in point mode. It dims the page, outlines the element with an address under the pointer, and replies with the pick of a click or a drag, or with a cancel at Escape. | pickers. |
| point mode | Technical noun | The mode in which the sheet hides, the window dims, and the person points at the item with the problem. | None. |
| pointer | Technical noun | The part that holds the address of the item with the problem. | pointers. |
| queue state | Technical noun | The state of one entry of the offline queue: queued, uploading, sent, paused, or failed. | queue states. |
| queued badge | Technical noun | The mark of a bug report in the offline queue, in the list of the sheet. | queued badges. |
| re-confirmation | Technical noun | The confirmation of the person that the offline queue sends its paused entries with the current device session. | None; verb: confirm again. |
| recapture | Technical noun | The context that the product captures again at a pick, or at the press of "Report bug": a new pointer, the parts that replace parts of the same ID, and metadata entries. | recaptures. |
| proposal | Technical noun | The text and the optional kind that the draft assistant proposes. Only the person puts it into the draft. | proposals. |
| receipt | Technical noun | The reply of the server to an upload: the report ID, the time of receipt, and the manifest hash. | receipts. |
| redaction | Technical noun | The removal of data about the person or the computer from a part, with a mark at its place. | redactions. |
| redaction context | Technical noun | The data about the person and the computer that redaction removes: the home directories, the local user names, the literal secrets, and the state of the domain part. | None. |
| report ID | Technical noun | The UUID that the client makes for a bug report. The upload uses it as its idempotency key. | report IDs. |
| report link | Technical noun | A reference that the admin command group derives from the metadata map of a bug report, such as the rule of a wrong finding. The product supplies the derivation. | report links. |
| required part | Technical noun | A part that is always in the bundle, such as the text, the pointer, or the versions. | required parts. |
| screenshot part | Technical noun | A binary part that holds the PNG of the crop of a captured image of the window, with its blurs. | screenshot parts, screenshot. |
| sender label | Technical noun | A label of the sender of a bug report that does not identify the person, such as the platform of the device session. | sender labels. |
| sent list | Technical noun | The local list of the bug reports that the server received, with their receipts. | None. |
| submit | Technical noun | The upload of a bug report to the server, with the device session of the person. A submit needs an account. | submits; verb: submit. |
| target | Technical noun | An item of the window that the person can point at in point mode, with a stable address, a role, a label, and its bounds. | targets. |
| transcript | Technical noun | The messages of the person and of the draft assistant in the agent path, with the failed and the stopped turns. | transcripts. |
| triage event | Technical noun | An event of the owner that changes the triage state: triage, archive, or reopen. The triage state machine refuses an event that does not apply to the state. | triage events. |
| triage note | Technical noun | The note of the owner on a bug report, such as links to plans or issues. Only the owner reads it. | triage notes. |
| triage state | Technical noun | The state of a bug report on the server: new, triaged, or archived. | triage states. |
| turn | Technical noun | One message of the person to the draft assistant, and its reply. | turns. |
| upload limit | Technical noun | The largest encoded bundle that the server accepts. | None. |
