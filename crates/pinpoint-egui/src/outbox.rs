//! The outbox: the driver of the offline queue. It stores each submitted bug
//! report, uploads the queued ones with the transport of the host, and applies
//! each outcome to the queue.
//!
//! The transport and the store are traits, so the outbox builds for each
//! target. [`native`](crate::native) gives the HTTP transport and the queue
//! directory of a native host.

use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use pinpoint_types::{
    Bundle, ReportId,
    api::{RefusalCode, SubmitReceipt, SubmitRefusal, UPLOAD_LIMIT},
};
use thiserror::Error;

#[cfg(not(target_arch = "wasm32"))]
use crate::native::QueueDir;
use crate::queue::{Binding, Entry, EntryState, Queue, QueueError, QueueEvent};

/// The device session of the person, as the host holds it.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCredential {
    /// The ID of the device session.
    pub session_id: String,
    /// The account of the device session, such as `name@example.com`.
    pub account: String,
    /// The bearer token of the device session.
    pub token: String,
}

impl DeviceCredential {
    /// Returns the binding of a queue entry to this device session.
    fn binding(&self) -> Binding {
        Binding {
            session_id: self.session_id.clone(),
            account: self.account.clone(),
        }
    }
}

impl fmt::Debug for DeviceCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCredential")
            .field("session_id", &self.session_id)
            .field("account", &self.account)
            .field("token", &"[redacted]")
            .finish()
    }
}

/// The source of the device session of the person. The host implements it,
/// for example from its sign-in.
pub trait CredentialSource {
    /// Returns the current device session, or `None` while the person is
    /// signed out.
    fn credential(&self) -> Option<DeviceCredential>;
}

/// One upload for the transport.
#[derive(Clone, PartialEq, Eq)]
pub struct Upload {
    /// The report ID.
    pub report_id: ReportId,
    /// The bearer token of the device session.
    pub token: String,
    /// The encoded bundle.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for Upload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upload")
            .field("report_id", &self.report_id)
            .field("token", &"[redacted]")
            .field("size", &self.bytes.len())
            .finish()
    }
}

/// The outcome of one upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadOutcome {
    /// The server holds the bug report.
    Received(SubmitReceipt),
    /// The server refused the bundle.
    Refused(SubmitRefusal),
    /// The server refused the device session with a `401`.
    Unauthorized,
    /// The transport did not reach the server, or the server failed.
    Unreachable(String),
}

/// The transport of the uploads. An upload runs outside the frame of the
/// host: [`Transport::start`] starts it, and [`Transport::poll`] returns its
/// outcome when it ends.
pub trait Transport {
    /// Starts an upload.
    fn start(&mut self, upload: Upload);

    /// Returns the outcome of an upload that ended, if one did.
    fn poll(&mut self) -> Option<(ReportId, UploadOutcome)>;
}

/// The store of the queue: the entries and the bundle of each entry that the
/// server has not received.
pub trait QueueStore {
    /// Reads the stored entries.
    fn load(&self) -> Result<Vec<Entry>, String>;

    /// Replaces the stored entries.
    fn save(&self, entries: &[Entry]) -> Result<(), String>;

    /// Stores the bundle of an entry.
    fn write_bundle(&self, report_id: ReportId, bytes: &[u8]) -> Result<(), String>;

    /// Check the stored length before allocating memory for an upload.
    fn bundle_size(&self, report_id: ReportId) -> Result<u64, String>;

    /// Reads at most the upload limit plus one byte.
    fn read_bundle(&self, report_id: ReportId) -> Result<Vec<u8>, String>;

    /// Deletes the bundle of an entry. The delete of a missing bundle
    /// succeeds.
    fn remove_bundle(&self, report_id: ReportId) -> Result<(), String>;
}

/// A failure of the outbox.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OutboxError {
    /// The queue refused the operation.
    #[error(transparent)]
    Queue(#[from] QueueError),
    /// The store failed.
    #[error("the queue store failed: {0}")]
    Store(String),
    /// A submit needs a device session: pinpoint sends no anonymous bug report.
    #[error("sign in to submit a bug report")]
    NoAccount,
}

/// A bundle that the person submitted from the sheet.
#[derive(Clone, PartialEq, Eq)]
pub struct Submission {
    /// The report ID.
    pub report_id: ReportId,
    /// The kind of the bug report.
    pub kind: String,
    /// The manifest hash of the bundle.
    pub manifest_sha256: String,
    /// The encoded bundle.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for Submission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Submission")
            .field("report_id", &self.report_id)
            .field("kind", &self.kind)
            .field("size", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// The outbox: the queue, its store, and the transport.
///
/// # Completion
///
/// The transport owns each upload, and the outbox applies its outcome at the
/// next [`Outbox::poll`]. The outbox starts one upload at a time.
///
/// An upload that does not reach the server stalls the outbox: it starts no
/// upload until a signal of the person or the host, such as a new submit, a
/// confirmation, or [`Outbox::retry`]. So an offline host does not try again
/// in each frame.
///
/// # Store
///
/// The outbox saves the entries after each change. The bundle of an entry
/// stays in the store until the server receives it, refuses it, or the person
/// deletes the entry.
#[derive(Debug)]
pub struct Outbox<S, T> {
    /// The queue and the list of sent bug reports.
    queue: Queue,
    /// The store of the queue.
    store: S,
    /// The transport of the uploads.
    transport: T,
    /// The device session of the last poll: `None` before the first poll, and
    /// `Some(None)` while the person is signed out.
    session: Option<Option<String>>,
    /// The entry that uploads now.
    uploading: Option<ReportId>,
    /// Whether the last upload did not reach the server.
    stalled: bool,
}

impl<S: QueueStore, T: Transport> Outbox<S, T> {
    /// Opens the outbox on the stored entries. An entry that was uploading is
    /// queued again.
    pub fn open(store: S, transport: T) -> Result<Self, OutboxError> {
        let entries = store.load().map_err(OutboxError::Store)?;
        Ok(Self {
            queue: Queue::restore(entries),
            store,
            transport,
            session: None,
            uploading: None,
            stalled: false,
        })
    }

    /// Returns the entries, in submit order: the queued bug reports and the
    /// sent ones.
    pub fn entries(&self) -> &[Entry] {
        self.queue.entries()
    }

    /// Returns whether the last upload did not reach the server, so the
    /// outbox waits for [`Outbox::retry`].
    pub const fn stalled(&self) -> bool {
        self.stalled
    }

    /// Queues a submitted bundle with the device session of the person.
    pub fn submit(
        &mut self,
        credential: Option<&DeviceCredential>,
        submission: &Submission,
    ) -> Result<(), OutboxError> {
        let credential = credential.ok_or(OutboxError::NoAccount)?;
        if self.queue.entry(submission.report_id).is_some() {
            return Err(QueueError::Duplicate(submission.report_id).into());
        }
        self.store
            .write_bundle(submission.report_id, &submission.bytes)
            .map_err(OutboxError::Store)?;
        let size = u64::try_from(submission.bytes.len()).expect("a usize fits in a u64");
        self.queue.enqueue(
            submission.report_id,
            submission.kind.clone(),
            submission.manifest_sha256.clone(),
            size,
            credential.binding(),
        )?;
        self.stalled = false;
        self.save()
    }

    /// Confirms a paused entry again with the current device session.
    pub fn confirm(
        &mut self,
        report_id: ReportId,
        credential: Option<&DeviceCredential>,
    ) -> Result<(), OutboxError> {
        let credential = credential.ok_or(OutboxError::NoAccount)?;
        self.queue
            .apply(report_id, QueueEvent::Confirm(credential.binding()))?;
        self.stalled = false;
        self.save()
    }

    /// Deletes an entry that the server has not received, and its bundle.
    pub fn delete(&mut self, report_id: ReportId) -> Result<(), OutboxError> {
        self.queue.delete(report_id)?;
        self.save()?;
        self.store
            .remove_bundle(report_id)
            .map_err(OutboxError::Store)
    }

    /// Lets the outbox start uploads again after an upload that did not reach
    /// the server.
    pub const fn retry(&mut self) {
        self.stalled = false;
    }

    /// Applies the outcome of an ended upload, pauses the entries of an ended
    /// device session, and starts the next upload. The host calls it on each
    /// frame with the current device session.
    pub fn poll(&mut self, credential: Option<&DeviceCredential>) -> Result<(), OutboxError> {
        let session = credential.map(|credential| credential.session_id.clone());
        if self.session.as_ref() != Some(&session) {
            let paused = self.queue.session_changed(session.as_deref());
            self.session = Some(session);
            if !paused.is_empty() {
                self.save()?;
            }
        }
        if let Some((report_id, outcome)) = self.transport.poll() {
            self.finish(report_id, outcome)?;
        }
        match credential {
            Some(credential) if self.uploading.is_none() && !self.stalled => self.start(credential),
            _ => Ok(()),
        }
    }

    /// Applies the outcome of an upload.
    fn finish(&mut self, report_id: ReportId, outcome: UploadOutcome) -> Result<(), OutboxError> {
        if self.uploading == Some(report_id) {
            self.uploading = None;
        }
        let current = self.session.as_ref().and_then(Option::as_deref);
        let same_session = matches!(
            self.queue.entry(report_id).map(|entry| &entry.state),
            Some(EntryState::Uploading { binding }) if Some(binding.session_id.as_str()) == current
        );
        let (event, done) = match outcome {
            UploadOutcome::Received(receipt) => (QueueEvent::Received(receipt), true),
            UploadOutcome::Refused(refusal) => {
                self.stalled = refusal.code.retryable();
                let done = !self.stalled && refusal.code != RefusalCode::TooLarge;
                (QueueEvent::Refused(refusal), done)
            }
            UploadOutcome::Unauthorized => (QueueEvent::Unauthorized, false),
            UploadOutcome::Unreachable(_) => {
                self.stalled = true;
                (QueueEvent::Unreachable, false)
            }
        };
        let unauthorized = event == QueueEvent::Unauthorized;
        if let Err(error) = self.queue.apply(report_id, event) {
            // A receipt for another bundle: keep the bundle, and wait for the
            // person.
            if error == QueueError::ReceiptMismatch {
                self.queue.apply(report_id, QueueEvent::Unreachable)?;
                self.stalled = true;
            }
            self.save()?;
            return Err(error.into());
        }
        if !same_session {
            // A delayed retry or 401 belongs to the previous sign-in.
            self.queue.session_changed(current);
            self.stalled = false;
        } else if unauthorized {
            // The device session is no longer valid: pause the other entries
            // of the session too, until the person confirms them again.
            self.queue.session_changed(None);
        }
        self.save()?;
        if done {
            self.store
                .remove_bundle(report_id)
                .map_err(OutboxError::Store)?;
        }
        Ok(())
    }

    /// Starts the upload of the next queued entry of the device session.
    fn start(&mut self, credential: &DeviceCredential) -> Result<(), OutboxError> {
        while let Some(report_id) = self.queue.next_upload(&credential.session_id) {
            let entry = self.queue.entry(report_id).expect("next upload is queued");
            let oversize = entry.size > UPLOAD_LIMIT
                || self
                    .store
                    .bundle_size(report_id)
                    .map_err(OutboxError::Store)?
                    > UPLOAD_LIMIT;
            let bytes = if oversize {
                Vec::new()
            } else {
                self.store
                    .read_bundle(report_id)
                    .map_err(OutboxError::Store)?
            };
            let pause = if oversize || bytes.len() as u64 > UPLOAD_LIMIT {
                Some(QueueEvent::Refused(SubmitRefusal {
                    code: RefusalCode::TooLarge,
                    message: "The report exceeds the upload limit.".into(),
                }))
            } else if entry.size != bytes.len() as u64
                || !Bundle::decode(&bytes).is_ok_and(|bundle| {
                    bundle.manifest().report_id == report_id
                        && bundle.manifest_sha256() == entry.manifest_sha256
                        && bundle.encode() == bytes
                })
            {
                Some(QueueEvent::Changed)
            } else {
                None
            };
            self.queue.apply(
                report_id,
                QueueEvent::Start {
                    session_id: credential.session_id.clone(),
                },
            )?;
            if let Some(event) = pause {
                self.queue.apply(report_id, event)?;
                self.save()?;
                continue;
            }
            self.save()?;
            self.uploading = Some(report_id);
            self.transport.start(Upload {
                report_id,
                token: credential.token.clone(),
                bytes,
            });
            break;
        }
        Ok(())
    }

    /// Saves the entries.
    fn save(&self) -> Result<(), OutboxError> {
        self.store
            .save(self.queue.entries())
            .map_err(OutboxError::Store)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<T> Outbox<QueueDir, T> {
    /// Export an unsent bundle byte for byte. The queue keeps the original.
    pub fn export(&self, id: ReportId, path: &Path) -> Result<(), OutboxError> {
        self.store.export(id, path).map_err(OutboxError::Store)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_arch = "wasm32"))]
    use std::fs;
    use std::{
        cell::RefCell,
        collections::{BTreeMap, VecDeque},
        rc::Rc,
    };

    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    use super::*;
    use crate::queue::PauseReason;

    /// A store in memory.
    #[derive(Debug, Default, Clone)]
    struct MemoryStore {
        /// The saved entries.
        entries: Rc<RefCell<Vec<Entry>>>,
        /// The bundles.
        bundles: Rc<RefCell<BTreeMap<ReportId, Vec<u8>>>>,
    }

    impl QueueStore for MemoryStore {
        fn load(&self) -> Result<Vec<Entry>, String> {
            Ok(self.entries.borrow().clone())
        }

        fn save(&self, entries: &[Entry]) -> Result<(), String> {
            *self.entries.borrow_mut() = entries.to_vec();
            Ok(())
        }

        fn write_bundle(&self, report_id: ReportId, bytes: &[u8]) -> Result<(), String> {
            self.bundles.borrow_mut().insert(report_id, bytes.to_vec());
            Ok(())
        }

        fn bundle_size(&self, report_id: ReportId) -> Result<u64, String> {
            Ok(self.bundles.borrow()[&report_id].len() as u64)
        }

        fn read_bundle(&self, report_id: ReportId) -> Result<Vec<u8>, String> {
            self.bundles
                .borrow()
                .get(&report_id)
                .cloned()
                .ok_or_else(|| "missing".into())
        }

        fn remove_bundle(&self, report_id: ReportId) -> Result<(), String> {
            self.bundles.borrow_mut().remove(&report_id);
            Ok(())
        }
    }

    /// A transport that records each upload, and returns the outcomes that a
    /// test pushes.
    #[derive(Debug, Default, Clone)]
    struct FakeTransport {
        /// The started uploads.
        started: Rc<RefCell<Vec<Upload>>>,
        /// The outcomes to return.
        outcomes: Rc<RefCell<VecDeque<(ReportId, UploadOutcome)>>>,
    }

    impl Transport for FakeTransport {
        fn start(&mut self, upload: Upload) {
            self.started.borrow_mut().push(upload);
        }

        fn poll(&mut self) -> Option<(ReportId, UploadOutcome)> {
            self.outcomes.borrow_mut().pop_front()
        }
    }

    /// Returns the credential of device session `id`.
    fn credential(id: &str) -> DeviceCredential {
        DeviceCredential {
            session_id: id.into(),
            account: "name@example.com".into(),
            token: format!("token-{id}"),
        }
    }

    /// Returns the submission of report `index`.
    fn submission(index: u128) -> Submission {
        use pinpoint_types::{Author, BundleBuilder, KindId};
        let bundle = BundleBuilder::new(
            ReportId::from_uuid(Uuid::from_u128(index)),
            KindId::new("app_bug"),
            Author::Person,
        )
        .build()
        .unwrap();
        Submission {
            report_id: ReportId::from_uuid(Uuid::from_u128(index)),
            kind: "app_bug".into(),
            manifest_sha256: bundle.manifest_sha256(),
            bytes: bundle.encode(),
        }
    }

    /// Returns the receipt of report `index`.
    fn receipt(index: u128) -> SubmitReceipt {
        SubmitReceipt {
            report_id: ReportId::from_uuid(Uuid::from_u128(index)),
            received_at: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            manifest_sha256: submission(index).manifest_sha256,
        }
    }

    /// An outbox on a memory store and a fake transport.
    type TestOutbox = Outbox<MemoryStore, FakeTransport>;

    /// Opens an outbox, and returns it with its store and its transport.
    fn outbox() -> (TestOutbox, MemoryStore, FakeTransport) {
        let store = MemoryStore::default();
        let transport = FakeTransport::default();
        let outbox = Outbox::open(store.clone(), transport.clone()).unwrap();
        (outbox, store, transport)
    }

    /// Returns the state of the entry of report `index`.
    fn state(outbox: &TestOutbox, index: u128) -> EntryState {
        outbox
            .queue
            .entry(ReportId::from_uuid(Uuid::from_u128(index)))
            .unwrap()
            .state
            .clone()
    }

    #[test]
    fn a_submit_uploads_and_keeps_the_receipt() {
        let (mut outbox, store, transport) = outbox();
        let s1 = credential("s1");
        outbox.submit(Some(&s1), &submission(1)).unwrap();
        outbox.poll(Some(&s1)).unwrap();
        let started = transport.started.borrow().clone();
        assert_eq!(started.len(), 1);
        assert_eq!(started[0].token, "token-s1");
        assert!(matches!(state(&outbox, 1), EntryState::Uploading { .. }));
        transport
            .outcomes
            .borrow_mut()
            .push_back((submission(1).report_id, UploadOutcome::Received(receipt(1))));
        outbox.poll(Some(&s1)).unwrap();
        assert!(matches!(state(&outbox, 1), EntryState::Sent { .. }));
        assert!(store.bundles.borrow().is_empty());
        assert_eq!(store.entries.borrow().len(), 1);
    }

    #[test]
    fn a_submit_without_an_account_is_refused() {
        let (mut outbox, store, _) = outbox();
        assert_eq!(
            outbox.submit(None, &submission(1)),
            Err(OutboxError::NoAccount)
        );
        assert!(store.bundles.borrow().is_empty());
    }

    #[test]
    fn an_offline_submit_waits_for_a_signal_and_then_retries_with_the_same_key() {
        let (mut outbox, _, transport) = outbox();
        let s1 = credential("s1");
        outbox.submit(Some(&s1), &submission(1)).unwrap();
        outbox.poll(Some(&s1)).unwrap();
        transport.outcomes.borrow_mut().push_back((
            submission(1).report_id,
            UploadOutcome::Unreachable("offline".into()),
        ));
        outbox.poll(Some(&s1)).unwrap();
        assert!(outbox.stalled());
        assert!(matches!(state(&outbox, 1), EntryState::Queued { .. }));
        outbox.poll(Some(&s1)).unwrap();
        assert_eq!(transport.started.borrow().len(), 1);
        outbox.retry();
        outbox.poll(Some(&s1)).unwrap();
        let started = transport.started.borrow().clone();
        assert_eq!(started.len(), 2);
        assert_eq!(started[1].report_id, started[0].report_id);
        assert_eq!(started[1].bytes, started[0].bytes);
    }

    #[test]
    fn an_expired_token_pauses_the_queue_until_the_person_confirms() {
        let (mut outbox, _, transport) = outbox();
        let s1 = credential("s1");
        outbox.submit(Some(&s1), &submission(1)).unwrap();
        outbox.submit(Some(&s1), &submission(2)).unwrap();
        outbox.poll(Some(&s1)).unwrap();
        transport
            .outcomes
            .borrow_mut()
            .push_back((submission(1).report_id, UploadOutcome::Unauthorized));
        outbox.poll(Some(&s1)).unwrap();
        assert!(matches!(
            state(&outbox, 1),
            EntryState::Paused {
                reason: PauseReason::Unauthorized,
                ..
            }
        ));
        assert!(matches!(
            state(&outbox, 2),
            EntryState::Paused {
                reason: PauseReason::SessionEnded,
                ..
            }
        ));
        assert_eq!(transport.started.borrow().len(), 1);
        let s2 = credential("s2");
        outbox.poll(Some(&s2)).unwrap();
        assert_eq!(transport.started.borrow().len(), 1);
        outbox.confirm(submission(1).report_id, Some(&s2)).unwrap();
        outbox.poll(Some(&s2)).unwrap();
        let started = transport.started.borrow().clone();
        assert_eq!(started.len(), 2);
        assert_eq!(started[1].token, "token-s2");
    }

    #[test]
    fn an_old_401_does_not_pause_the_new_session() {
        let (mut outbox, _, transport) = outbox();
        let old = credential("s1");
        let new = credential("s2");
        outbox.submit(Some(&old), &submission(1)).unwrap();
        outbox.poll(Some(&old)).unwrap();
        outbox.submit(Some(&new), &submission(2)).unwrap();
        transport
            .outcomes
            .borrow_mut()
            .push_back((submission(1).report_id, UploadOutcome::Unauthorized));
        outbox.poll(Some(&new)).unwrap();
        assert!(matches!(
            state(&outbox, 1),
            EntryState::Paused {
                reason: PauseReason::Unauthorized,
                ..
            }
        ));
        assert!(matches!(state(&outbox, 2), EntryState::Uploading { .. }));
        assert_eq!(transport.started.borrow()[1].token, new.token);
    }

    #[test]
    fn a_sign_out_pauses_the_queue_and_a_reopen_keeps_it() {
        let (mut outbox, store, transport) = outbox();
        let s1 = credential("s1");
        outbox.submit(Some(&s1), &submission(1)).unwrap();
        outbox.poll(None).unwrap();
        assert!(matches!(state(&outbox, 1), EntryState::Paused { .. }));
        outbox.poll(Some(&s1)).unwrap();
        assert!(transport.started.borrow().is_empty());
        let reopened = Outbox::open(store, FakeTransport::default()).unwrap();
        assert!(matches!(
            reopened.entries()[0].state,
            EntryState::Paused { .. }
        ));
    }

    #[test]
    fn a_refused_bundle_fails_and_the_person_deletes_it() {
        let (mut outbox, store, transport) = outbox();
        let s1 = credential("s1");
        outbox.submit(Some(&s1), &submission(1)).unwrap();
        outbox.poll(Some(&s1)).unwrap();
        let refusal = SubmitRefusal {
            code: RefusalCode::PartMismatch,
            message: "no".into(),
        };
        transport
            .outcomes
            .borrow_mut()
            .push_back((submission(1).report_id, UploadOutcome::Refused(refusal)));
        outbox.poll(Some(&s1)).unwrap();
        assert!(matches!(state(&outbox, 1), EntryState::Failed { .. }));
        outbox.delete(submission(1).report_id).unwrap();
        assert!(outbox.entries().is_empty());
        assert!(store.entries.borrow().is_empty());
    }

    #[test]
    fn a_413_keeps_the_bundle_and_continues_the_queue() {
        let (mut outbox, store, transport) = outbox();
        let user = credential("s1");
        for id in [1, 2] {
            outbox.submit(Some(&user), &submission(id)).unwrap();
        }
        outbox.poll(Some(&user)).unwrap();
        let first = submission(1);
        transport.outcomes.borrow_mut().push_back((
            first.report_id,
            UploadOutcome::Refused(SubmitRefusal {
                code: RefusalCode::TooLarge,
                message: "too large".into(),
            }),
        ));
        outbox.poll(Some(&user)).unwrap();
        assert!(matches!(
            state(&outbox, 1),
            EntryState::Paused {
                reason: PauseReason::TooLarge,
                ..
            }
        ));
        assert_eq!(store.bundles.borrow()[&first.report_id], first.bytes);
        assert!(outbox.confirm(first.report_id, Some(&user)).is_err());
        assert!(matches!(state(&outbox, 2), EntryState::Uploading { .. }));
    }

    #[test]
    fn edits_and_duplicate_submissions_do_not_replace_reviewed_bytes() {
        let (mut outbox, store, transport) = outbox();
        let user = credential("s1");
        let mut first = submission(1);
        outbox.submit(Some(&user), &first).unwrap();
        first.bytes[0] ^= 1;
        assert!(outbox.submit(Some(&user), &first).is_err());
        assert_eq!(
            store.bundles.borrow()[&first.report_id],
            submission(1).bytes
        );
        store.write_bundle(first.report_id, &first.bytes).unwrap();
        outbox.poll(Some(&user)).unwrap();
        assert!(transport.started.borrow().is_empty());
        assert!(matches!(
            state(&outbox, 1),
            EntryState::Paused {
                reason: PauseReason::Changed,
                ..
            }
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn oversized_legacy_file_pauses_without_upload_and_exports_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let store = QueueDir::open(root.path().join("queue")).unwrap();
        let transport = FakeTransport::default();
        let user = credential("s1");
        let mut first = submission(1);
        first.bytes = vec![42; 9 * 1024 * 1024];
        let mut outbox = Outbox::open(store.clone(), transport.clone()).unwrap();
        outbox.submit(Some(&user), &first).unwrap();
        outbox.submit(Some(&user), &submission(2)).unwrap();
        let mut outbox = Outbox::open(store.clone(), transport.clone()).unwrap();
        outbox.poll(Some(&user)).unwrap();
        assert!(matches!(
            outbox.entries()[0].state,
            EntryState::Paused {
                reason: PauseReason::TooLarge,
                ..
            }
        ));
        assert_eq!(transport.started.borrow().len(), 1);
        assert_eq!(
            transport.started.borrow()[0].report_id,
            submission(2).report_id
        );
        let export = root.path().join("export.pinpoint");
        outbox.export(first.report_id, &export).unwrap();
        assert_eq!(fs::read(export).unwrap(), first.bytes);
        assert_eq!(
            store.bundle_size(first.report_id).unwrap(),
            first.bytes.len() as u64
        );
        outbox.delete(first.report_id).unwrap();
        assert!(store.bundle_size(first.report_id).is_err());
    }
}
