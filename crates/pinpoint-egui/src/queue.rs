//! The offline queue: the bug reports that the person submitted, until the
//! server receives them. The module is pure: it does no I/O, and reads no
//! clock.

use pinpoint_types::{
    ReportId,
    api::{RefusalCode, SubmitReceipt, SubmitRefusal},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The device session that a queue entry goes out with: the session ID and
/// the account. The token stays with the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    /// The ID of the device session.
    pub session_id: String,
    /// The account of the device session, such as `name@example.com`.
    pub account: String,
}

/// The queue state of one entry.
///
/// # States
///
/// A submit adds an entry in [`EntryState::Queued`], bound to the device
/// session of the person. The queue uploads a queued entry only while the
/// device session of the host is the bound session. An upload ends in
/// [`EntryState::Sent`], back in [`EntryState::Queued`] when the server cannot
/// be reached, in [`EntryState::Paused`] on a `401`, a `413`, or a changed
/// bundle, or in [`EntryState::Failed`] on a refusal of the bundle. A sign-out,
/// or another device session, pauses each queued entry. Only a confirmation of
/// the person with the current device session queues a paused entry again.
///
/// # Invariants
///
/// - [`transition`] is the only function that changes a state.
/// - A refused event leaves the state unchanged.
/// - An entry uploads only with the device session of its binding.
///
/// # Owner
///
/// The host owns the queue and its store, and applies each event through
/// [`Queue::apply`]. An upload is an operation of the transport of the host,
/// which returns its outcome as an event. After a restart, an entry that was
/// uploading is queued again: the server keeps one bug report for each report
/// ID, so the second upload makes no second bug report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EntryState {
    /// The entry waits for an upload with the device session of its binding.
    Queued {
        /// The device session of the upload.
        binding: Binding,
    },
    /// The transport uploads the entry.
    Uploading {
        /// The device session of the upload.
        binding: Binding,
    },
    /// The server received the bug report.
    Sent {
        /// The account that sent the bug report.
        account: String,
        /// The receipt of the server.
        receipt: SubmitReceipt,
    },
    /// The entry waits until the person confirms the upload again.
    Paused {
        /// The account of the last binding.
        account: String,
        /// Why the entry waits.
        reason: PauseReason,
    },
    /// The server refused the bundle. A retry of the same bundle cannot
    /// succeed.
    Failed {
        /// The account of the upload.
        account: String,
        /// The refusal of the server.
        refusal: SubmitRefusal,
    },
}

/// Why a queue entry waits for a confirmation of the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseReason {
    /// The person signed out, or signed in with another device session.
    SessionEnded,
    /// The server refused the device session with a `401`.
    Unauthorized,
    /// The bundle exceeds the upload limit or the server returned 413.
    TooLarge,
    /// The saved bytes no longer match the reviewed bundle.
    Changed,
}

/// An event of the host, the transport, or the person for one queue entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueEvent {
    /// The host starts the upload with the current device session.
    Start {
        /// The ID of the current device session.
        session_id: String,
    },
    /// The server received the bug report.
    Received(SubmitReceipt),
    /// The transport did not reach the server, or the server failed. The
    /// entry waits for the next attempt.
    Unreachable,
    /// The server refused the device session with a `401`.
    Unauthorized,
    /// The server refused the bundle.
    Refused(SubmitRefusal),
    /// The local file differs from the approved bundle.
    Changed,
    /// The device session of the entry ended: a sign-out, or another session.
    SessionEnded,
    /// The person confirmed the upload with the current device session.
    Confirm(Binding),
}

/// A refusal of a queue event, or of a queue operation. The queue is
/// unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum QueueError {
    /// The queue holds no entry with the report ID.
    #[error("the queue holds no bug report {0}")]
    Unknown(ReportId),
    /// The queue holds an entry with the report ID already.
    #[error("the queue holds bug report {0} already")]
    Duplicate(ReportId),
    /// The entry is not queued.
    #[error("the bug report is not queued")]
    NotQueued,
    /// The entry is not uploading.
    #[error("the bug report is not uploading")]
    NotUploading,
    /// The entry is not paused.
    #[error("the bug report is not paused")]
    NotPaused,
    /// The entry is bound to another device session.
    #[error("the bug report is bound to another device session")]
    OtherSession,
    /// The receipt names another bundle than the entry.
    #[error("the receipt names another bundle")]
    ReceiptMismatch,
    /// The local file needs a new review before submission.
    #[error("export the report and review it before submitting again")]
    ReviewRequired,
    /// The entry uploads, so the person cannot delete it.
    #[error("the bug report uploads now")]
    Uploading,
    /// The entry was sent. It stays in the list of sent bug reports.
    #[error("the bug report was sent")]
    Sent,
}

/// One entry of the queue: a bug report and its queue state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The report ID.
    pub report_id: ReportId,
    /// The kind of the bug report, as the list shows it.
    pub kind: String,
    /// The manifest hash of the bundle. A receipt must name it.
    pub manifest_sha256: String,
    /// The byte size of the encoded bundle.
    pub size: u64,
    /// The queue state.
    pub state: EntryState,
}

/// Applies a queue event to the state of an entry with this manifest hash,
/// and returns the next state.
pub fn transition(
    state: &EntryState,
    manifest_sha256: &str,
    event: QueueEvent,
) -> Result<EntryState, QueueError> {
    match (state, event) {
        (EntryState::Queued { binding }, QueueEvent::Start { session_id }) => {
            if binding.session_id == session_id {
                Ok(EntryState::Uploading {
                    binding: binding.clone(),
                })
            } else {
                Err(QueueError::OtherSession)
            }
        }
        (EntryState::Queued { binding }, QueueEvent::SessionEnded) => Ok(EntryState::Paused {
            account: binding.account.clone(),
            reason: PauseReason::SessionEnded,
        }),
        (EntryState::Uploading { binding }, QueueEvent::Received(receipt)) => {
            if receipt.manifest_sha256 == manifest_sha256 {
                Ok(EntryState::Sent {
                    account: binding.account.clone(),
                    receipt,
                })
            } else {
                Err(QueueError::ReceiptMismatch)
            }
        }
        (EntryState::Uploading { binding }, QueueEvent::Unreachable) => Ok(EntryState::Queued {
            binding: binding.clone(),
        }),
        (EntryState::Uploading { binding }, QueueEvent::Unauthorized) => Ok(EntryState::Paused {
            account: binding.account.clone(),
            reason: PauseReason::Unauthorized,
        }),
        (EntryState::Uploading { binding }, QueueEvent::Refused(refusal)) => {
            if refusal.code == RefusalCode::TooLarge {
                Ok(EntryState::Paused {
                    account: binding.account.clone(),
                    reason: PauseReason::TooLarge,
                })
            } else if refusal.code.retryable() {
                Ok(EntryState::Queued {
                    binding: binding.clone(),
                })
            } else {
                Ok(EntryState::Failed {
                    account: binding.account.clone(),
                    refusal,
                })
            }
        }
        (EntryState::Uploading { binding }, QueueEvent::Changed) => Ok(EntryState::Paused {
            account: binding.account.clone(),
            reason: PauseReason::Changed,
        }),
        (
            EntryState::Paused {
                reason: PauseReason::TooLarge | PauseReason::Changed,
                ..
            },
            QueueEvent::Confirm(_),
        ) => Err(QueueError::ReviewRequired),
        (EntryState::Paused { .. }, QueueEvent::Confirm(binding)) => {
            Ok(EntryState::Queued { binding })
        }
        (EntryState::Queued { .. }, QueueEvent::Confirm(_)) => Err(QueueError::NotPaused),
        (
            EntryState::Queued { .. },
            QueueEvent::Received(_)
            | QueueEvent::Unreachable
            | QueueEvent::Unauthorized
            | QueueEvent::Changed
            | QueueEvent::Refused(_),
        ) => Err(QueueError::NotUploading),
        (
            EntryState::Uploading { .. },
            QueueEvent::Start { .. } | QueueEvent::SessionEnded | QueueEvent::Confirm(_),
        ) => Err(QueueError::Uploading),
        (EntryState::Paused { .. }, QueueEvent::Start { .. } | QueueEvent::SessionEnded) => {
            Err(QueueError::NotQueued)
        }
        (
            EntryState::Paused { .. } | EntryState::Failed { .. },
            QueueEvent::Received(_)
            | QueueEvent::Unreachable
            | QueueEvent::Unauthorized
            | QueueEvent::Changed
            | QueueEvent::Refused(_),
        ) => Err(QueueError::NotUploading),
        (EntryState::Failed { .. }, QueueEvent::Start { .. } | QueueEvent::SessionEnded) => {
            Err(QueueError::NotQueued)
        }
        (EntryState::Failed { .. }, QueueEvent::Confirm(_)) => Err(QueueError::NotPaused),
        (EntryState::Sent { .. }, _) => Err(QueueError::Sent),
    }
}

/// The offline queue and the list of sent bug reports, in submit order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Queue {
    /// The entries, in submit order.
    entries: Vec<Entry>,
}

impl Queue {
    /// Makes a queue of stored entries. An entry that was uploading when the
    /// host stopped is queued again.
    pub fn restore(entries: Vec<Entry>) -> Self {
        let entries = entries
            .into_iter()
            .map(|mut entry| {
                if let EntryState::Uploading { binding } = &entry.state {
                    entry.state = EntryState::Queued {
                        binding: binding.clone(),
                    };
                }
                entry
            })
            .collect();
        Self { entries }
    }

    /// Returns the entries, in submit order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Returns the entry with this report ID.
    pub fn entry(&self, report_id: ReportId) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|entry| entry.report_id == report_id)
    }

    /// Adds a queued entry. Refuses a report ID that the queue holds.
    pub fn enqueue(
        &mut self,
        report_id: ReportId,
        kind: String,
        manifest_sha256: String,
        size: u64,
        binding: Binding,
    ) -> Result<(), QueueError> {
        if self.entry(report_id).is_some() {
            return Err(QueueError::Duplicate(report_id));
        }
        self.entries.push(Entry {
            report_id,
            kind,
            manifest_sha256,
            size,
            state: EntryState::Queued { binding },
        });
        Ok(())
    }

    /// Applies an event to one entry, and returns its new state.
    pub fn apply(
        &mut self,
        report_id: ReportId,
        event: QueueEvent,
    ) -> Result<&EntryState, QueueError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.report_id == report_id)
            .ok_or(QueueError::Unknown(report_id))?;
        entry.state = transition(&entry.state, &entry.manifest_sha256, event)?;
        Ok(&entry.state)
    }

    /// Returns the first queued entry that the device session `session_id`
    /// can upload.
    pub fn next_upload(&self, session_id: &str) -> Option<ReportId> {
        self.entries
            .iter()
            .find(|entry| {
                matches!(&entry.state, EntryState::Queued { binding } if binding.session_id == session_id)
            })
            .map(|entry| entry.report_id)
    }

    /// Pauses each queued entry that is not bound to the current device
    /// session, such as after a sign-out (`None`), and returns their report
    /// IDs.
    pub fn session_changed(&mut self, current: Option<&str>) -> Vec<ReportId> {
        let mut paused = Vec::new();
        for entry in &mut self.entries {
            if let EntryState::Queued { binding } = &entry.state
                && Some(binding.session_id.as_str()) != current
            {
                entry.state = transition(
                    &entry.state,
                    &entry.manifest_sha256,
                    QueueEvent::SessionEnded,
                )
                .expect("a queued entry accepts the end of its session");
                paused.push(entry.report_id);
            }
        }
        paused
    }

    /// Deletes an entry that the server has not received. Refuses an entry
    /// that uploads, and an entry of the list of sent bug reports.
    pub fn delete(&mut self, report_id: ReportId) -> Result<Entry, QueueError> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.report_id == report_id)
            .ok_or(QueueError::Unknown(report_id))?;
        match self.entries[index].state {
            EntryState::Uploading { .. } => Err(QueueError::Uploading),
            EntryState::Sent { .. } => Err(QueueError::Sent),
            EntryState::Queued { .. } | EntryState::Paused { .. } | EntryState::Failed { .. } => {
                Ok(self.entries.remove(index))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    use super::*;

    /// The manifest hash of the test entries.
    const HASH: &str = "aa";

    /// Returns the binding of device session `id`.
    fn binding(id: &str) -> Binding {
        Binding {
            session_id: id.into(),
            account: "name@example.com".into(),
        }
    }

    /// Returns a receipt for a manifest hash.
    fn receipt(hash: &str) -> SubmitReceipt {
        SubmitReceipt {
            report_id: ReportId::from_uuid(Uuid::from_u128(1)),
            received_at: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            manifest_sha256: hash.into(),
        }
    }

    /// Returns a refusal with a code.
    fn refusal(code: RefusalCode) -> SubmitRefusal {
        SubmitRefusal {
            code,
            message: "no".into(),
        }
    }

    /// The kind of a state, for the transition table.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum StateKind {
        Queued,
        Uploading,
        Sent,
        Paused,
        Failed,
    }

    impl StateKind {
        /// Each state kind, in table order.
        const ALL: [Self; 5] = [
            Self::Queued,
            Self::Uploading,
            Self::Sent,
            Self::Paused,
            Self::Failed,
        ];

        /// Returns the kind of a state.
        const fn of(state: &EntryState) -> Self {
            match state {
                EntryState::Queued { .. } => Self::Queued,
                EntryState::Uploading { .. } => Self::Uploading,
                EntryState::Sent { .. } => Self::Sent,
                EntryState::Paused { .. } => Self::Paused,
                EntryState::Failed { .. } => Self::Failed,
            }
        }

        /// Returns a state of this kind, bound to session `s1`.
        fn state(self) -> EntryState {
            let account = "name@example.com".to_owned();
            match self {
                Self::Queued => EntryState::Queued {
                    binding: binding("s1"),
                },
                Self::Uploading => EntryState::Uploading {
                    binding: binding("s1"),
                },
                Self::Sent => EntryState::Sent {
                    account,
                    receipt: receipt(HASH),
                },
                Self::Paused => EntryState::Paused {
                    account,
                    reason: PauseReason::SessionEnded,
                },
                Self::Failed => EntryState::Failed {
                    account,
                    refusal: refusal(RefusalCode::PartMismatch),
                },
            }
        }
    }

    /// The kind of an event, for the transition table.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EventKind {
        Start,
        StartOther,
        Received,
        ReceivedOther,
        Unreachable,
        Unauthorized,
        Refused,
        RateLimited,
        TooLarge,
        Changed,
        SessionEnded,
        Confirm,
    }

    impl EventKind {
        /// Each event kind, in table order.
        const ALL: [Self; 12] = [
            Self::Start,
            Self::StartOther,
            Self::Received,
            Self::ReceivedOther,
            Self::Unreachable,
            Self::Unauthorized,
            Self::Refused,
            Self::RateLimited,
            Self::TooLarge,
            Self::Changed,
            Self::SessionEnded,
            Self::Confirm,
        ];

        /// Returns an event of this kind.
        fn event(self) -> QueueEvent {
            match self {
                Self::Start => QueueEvent::Start {
                    session_id: "s1".into(),
                },
                Self::StartOther => QueueEvent::Start {
                    session_id: "s2".into(),
                },
                Self::Received => QueueEvent::Received(receipt(HASH)),
                Self::ReceivedOther => QueueEvent::Received(receipt("bb")),
                Self::Unreachable => QueueEvent::Unreachable,
                Self::Unauthorized => QueueEvent::Unauthorized,
                Self::Refused => QueueEvent::Refused(refusal(RefusalCode::PartMismatch)),
                Self::TooLarge => QueueEvent::Refused(refusal(RefusalCode::TooLarge)),
                Self::Changed => QueueEvent::Changed,
                Self::RateLimited => QueueEvent::Refused(refusal(RefusalCode::RateLimited)),
                Self::SessionEnded => QueueEvent::SessionEnded,
                Self::Confirm => QueueEvent::Confirm(binding("s2")),
            }
        }
    }

    /// The transition table: one row for each state kind, in
    /// [`StateKind::ALL`] order, with one cell for each event kind, in
    /// [`EventKind::ALL`] order.
    ///
    /// The columns: Start, StartOther, Received, ReceivedOther, Unreachable,
    /// Unauthorized, Refused, RateLimited, TooLarge, Changed, SessionEnded,
    /// Confirm. An upper-case code is the next state, and a lower-case code is
    /// a refusal.
    const TABLE: [(StateKind, &str); 5] = [
        (StateKind::Queued, "U o n n n n n n n n P p"),
        (StateKind::Uploading, "u u S m Q P F Q P P u u"),
        (StateKind::Sent, "s s s s s s s s s s s s"),
        (StateKind::Paused, "q q n n n n n n n n q Q"),
        (StateKind::Failed, "q q n n n n n n n n q p"),
    ];

    /// Decodes one cell of [`TABLE`].
    fn outcome(code: &str) -> Result<StateKind, QueueError> {
        match code {
            "Q" => Ok(StateKind::Queued),
            "U" => Ok(StateKind::Uploading),
            "S" => Ok(StateKind::Sent),
            "P" => Ok(StateKind::Paused),
            "F" => Ok(StateKind::Failed),
            "o" => Err(QueueError::OtherSession),
            "n" => Err(QueueError::NotUploading),
            "p" => Err(QueueError::NotPaused),
            "q" => Err(QueueError::NotQueued),
            "u" => Err(QueueError::Uploading),
            "m" => Err(QueueError::ReceiptMismatch),
            "s" => Err(QueueError::Sent),
            _ => panic!("unknown table code {code}"),
        }
    }

    #[test]
    fn transition_table() {
        assert_eq!(TABLE.map(|(state, _)| state), StateKind::ALL);
        for (state, row) in TABLE {
            let cells: Vec<&str> = row.split_whitespace().collect();
            assert_eq!(cells.len(), EventKind::ALL.len(), "row {state:?}");
            for (event, code) in EventKind::ALL.into_iter().zip(cells) {
                let got = transition(&state.state(), HASH, event.event());
                assert_eq!(
                    got.map(|state| StateKind::of(&state)),
                    outcome(code),
                    "{state:?} on {event:?}"
                );
            }
        }
    }

    /// Returns a queue with one entry, bound to session `s1`.
    fn queue() -> (Queue, ReportId) {
        let id = ReportId::from_uuid(Uuid::from_u128(1));
        let mut queue = Queue::default();
        queue
            .enqueue(id, "app_bug".into(), HASH.into(), 10, binding("s1"))
            .unwrap();
        (queue, id)
    }

    #[test]
    fn the_queue_uploads_only_with_the_bound_session() {
        let (mut queue, id) = queue();
        assert_eq!(queue.next_upload("s2"), None);
        assert_eq!(queue.next_upload("s1"), Some(id));
        assert_eq!(
            queue.enqueue(id, "x".into(), HASH.into(), 1, binding("s1")),
            Err(QueueError::Duplicate(id))
        );
        assert_eq!(queue.session_changed(Some("s1")), Vec::<ReportId>::new());
        assert_eq!(queue.session_changed(Some("s2")), vec![id]);
        assert_eq!(queue.next_upload("s2"), None);
        queue.apply(id, QueueEvent::Confirm(binding("s2"))).unwrap();
        assert_eq!(queue.next_upload("s2"), Some(id));
    }

    #[test]
    fn a_restore_queues_an_interrupted_upload_again() {
        let (mut queue, id) = queue();
        queue
            .apply(
                id,
                QueueEvent::Start {
                    session_id: "s1".into(),
                },
            )
            .unwrap();
        let restored = Queue::restore(queue.entries().to_vec());
        assert_eq!(restored.next_upload("s1"), Some(id));
    }

    #[test]
    fn the_person_deletes_an_entry_that_was_not_sent() {
        let (mut queue, id) = queue();
        let start = QueueEvent::Start {
            session_id: "s1".into(),
        };
        queue.apply(id, start).unwrap();
        assert_eq!(queue.delete(id), Err(QueueError::Uploading));
        queue
            .apply(id, QueueEvent::Received(receipt(HASH)))
            .unwrap();
        assert_eq!(queue.delete(id), Err(QueueError::Sent));
        let (mut queue, id) = self::queue();
        assert_eq!(queue.delete(id).unwrap().report_id, id);
        assert!(queue.entries().is_empty());
    }
}
