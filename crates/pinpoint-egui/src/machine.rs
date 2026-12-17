//! The state machine of the bug report sheet. The module is pure: it holds no
//! egui code, does no I/O, and reads no clock.

use pinpoint_types::{Bundle, KindId, PartId, ReportId, api::UPLOAD_LIMIT};

use crate::{
    assistant::{AssistantOffer, Conversation, Reply, TranscriptEntry, Turn},
    draft::{Draft, PartAccess, Preview},
    error::Error,
    host::{Kind, ReportHost},
    image::PixelRect,
    outbox::Submission,
    point::{Pick, Recapture},
};

/// The extension of a saved bug report bundle.
pub const FILE_EXTENSION: &str = "pinpoint";

/// The bug report sheet: the kinds of the product, the content, and the state.
///
/// # States
///
/// [`State`] lists the states. The sheet starts in [`State::Editing`] and ends
/// in [`State::Closed`], which refuses each event. [`Event::Point`] enters
/// point mode, [`State::Pointing`], and a pick captures the context again in
/// [`State::Capturing`]. [`Event::CaptureAgain`] enters [`State::Capturing`]
/// too, so that the host captures the window, such as at the press of "Report
/// bug", while the sheet hides.
///
/// [`Event::TalkToAgent`] opens the agent path of an offered draft assistant.
/// The first time, the sheet shows the agent notice, [`State::AgentNotice`],
/// and the person confirms it. In [`State::Talking`] the person sends messages
/// to the assistant, and each message waits for its reply in
/// [`State::AgentWorking`]. [`Event::UseProposal`] puts the last proposal into
/// the draft, and returns to [`State::Editing`].
///
/// # Invariants
///
/// - The preview always holds the bytes of the bundle of the current content.
/// - Only [`State::Editing`] and [`State::Saved`] accept an edit.
/// - A binary part enters the bundle only through [`Event::ConfirmBinary`].
/// - A refused event leaves the state and the content unchanged.
/// - Only a draft enters point mode or a capture: a loaded bundle has no window
///   context.
/// - A submit needs an account, and freezes the bundle: [`State::Submitted`]
///   accepts only a close, so the report ID never names a second bundle.
/// - No turn of the draft assistant starts before the person confirms the agent
///   notice.
/// - A reply of the draft assistant changes only the conversation. Only
///   [`Event::UseProposal`], an event of the person, moves a proposal into the
///   draft, and it records the agent and its model as the author.
///
/// # Completion
///
/// The host owns each save, each load, and each capture. [`Sheet::apply`]
/// returns an [`Effect`] for the host to run, and the host applies the result
/// as an event. When the sheet closes while the host runs an effect, the host
/// can finish the effect, and the sheet refuses its result. The host owns each
/// turn of the draft assistant too. A close while a turn runs returns
/// [`Effect::StopAgent`].
///
/// # Locks
///
/// The sheet holds no lock. The host owns the sheet and applies each event
/// through [`Sheet::apply`].
#[derive(Debug)]
pub struct Sheet {
    /// The kinds of the product, in the order of the kind choice.
    kinds: Vec<Kind>,
    /// The content that the sheet shows.
    content: Content,
    /// The state of the sheet.
    state: State,
    /// The draft assistant of the product.
    assistant: Assistant,
    /// Manifest hash approved in the UI. Every payload edit changes this hash.
    pub(crate) reviewed: Option<String>,
}

/// The draft assistant of a sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assistant {
    /// The product has no draft assistant.
    Absent,
    /// The product cannot start its draft assistant now, for this reason.
    Unavailable(String),
    /// The product offers its draft assistant.
    Offered {
        /// The model of the assistant.
        model: String,
        /// The conversation, after the person confirmed the agent notice.
        conversation: Option<Conversation>,
    },
}

/// The state of the sheet.
///
/// A later version can add a state, so a host matches with a wildcard arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum State {
    /// The person edits the draft, or reads a loaded bundle.
    Editing,
    /// The sheet waits for the person to confirm that a binary part goes out
    /// without redaction.
    ConfirmingBinary {
        /// The binary part.
        part: PartId,
    },
    /// The host saves the bundle.
    Saving,
    /// The host saved the bundle. The next edit returns to editing.
    Saved,
    /// The host reads a file.
    Loading,
    /// Point mode: the sheet hides, and the person points at the item with
    /// the problem, or drags over a region.
    Pointing,
    /// The host captures the context again, such as the screenshot. The sheet
    /// hides, so that the screenshot shows the window without it.
    Capturing {
        /// The pick of the person, or `None` for a capture that the host
        /// asked for, such as at the press of "Report bug".
        pick: Option<Pick>,
    },
    /// The sheet refused a file. The content is unchanged.
    LoadRefused {
        /// The refusal of the decode.
        error: pinpoint_types::Error,
    },
    /// The person submitted the bundle, and the host queued it. The sheet
    /// accepts only a close.
    Submitted {
        /// The account that the bundle goes out with.
        account: String,
    },
    /// A save or a load failed in the host.
    IoFailed {
        /// The operation that failed.
        operation: Operation,
        /// The message of the host.
        message: String,
    },
    /// The sheet shows the agent notice: the model provider receives the
    /// local context and the audit records, and the conversation costs tokens
    /// of the person. The person confirms it or cancels.
    AgentNotice,
    /// The person talks the bug report through with the draft assistant.
    Talking,
    /// The draft assistant runs a turn. The sheet waits for its reply.
    AgentWorking,
    /// The sheet is closed.
    Closed,
}

/// An I/O operation that the host runs for the sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// The save of the bundle as a file.
    Save,
    /// The load of a file.
    Load,
    /// A capture of the context of the window.
    Capture,
}

/// The content of the sheet.
#[derive(Debug)]
pub enum Content {
    /// A draft that the person edits.
    Draft(Box<Draft>),
    /// A bundle that the sheet loaded from a file. The person cannot edit it.
    Loaded(Box<Preview>),
}

/// An event from the person or from the host.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// The person replaced the text.
    EditText(String),
    /// The person chose a kind.
    ChooseKind(KindId),
    /// The person selected or cleared an optional part.
    SetPart {
        /// The part.
        part: PartId,
        /// Whether the part goes into the bundle.
        on: bool,
    },
    /// The person confirmed that the binary part goes out without redaction.
    ConfirmBinary,
    /// The person did not confirm the binary part.
    CancelBinary,
    /// The person redacted each occurrence of a text in a part.
    Redact {
        /// The part.
        part: PartId,
        /// The text to redact, as it occurs in the part before redaction.
        text: String,
    },
    /// The person removed a manual redaction.
    Unredact {
        /// The part.
        part: PartId,
        /// The text of the manual redaction.
        text: String,
    },
    /// The person cropped a screenshot part.
    Crop {
        /// The part.
        part: PartId,
        /// The crop, inside the image.
        rect: PixelRect,
    },
    /// The person blurred a region of a screenshot part.
    Blur {
        /// The part.
        part: PartId,
        /// The region, inside the image.
        rect: PixelRect,
    },
    /// The person removed a blur of a screenshot part.
    Unblur {
        /// The part.
        part: PartId,
        /// The index of the blur, in the order of the person.
        index: usize,
    },
    /// The person asked to point at the bug.
    Point,
    /// The person picked a target or a region in point mode.
    Pick(Pick),
    /// The person left point mode without a pick, such as with Escape.
    CancelPoint,
    /// The host asked to capture the context of the window again, such as at
    /// the press of "Report bug".
    CaptureAgain,
    /// The host captured the context again.
    Captured(Recapture),
    /// The capture failed in the host.
    CaptureFailed(String),
    /// The person asked to save the bundle as a file.
    Save,
    /// The person asked to load a file.
    Load,
    /// The person submitted the bundle with the account of the account line.
    Submit {
        /// The account of the account line.
        account: String,
    },
    /// The person dismissed a notice.
    Dismiss,
    /// The person asked to talk the bug report through with the agent.
    TalkToAgent,
    /// The person confirmed the agent notice.
    ConfirmAgent,
    /// The person left the agent path, or cancelled the agent notice. The
    /// conversation stays for a later return.
    LeaveAgent,
    /// The person sent a message to the draft assistant.
    AskAgent(String),
    /// The person stopped the turn of the draft assistant.
    StopAgent,
    /// The person put the last proposal of the draft assistant into the
    /// draft.
    UseProposal,
    /// The draft assistant replied to the turn.
    AgentReplied(Reply),
    /// The turn of the draft assistant failed, with one sentence.
    AgentFailed(String),
    /// The person or the host closed the sheet.
    Close,
    /// The host saved the bundle.
    SaveFinished,
    /// The save failed in the host.
    SaveFailed(String),
    /// The host read the bytes of a file.
    LoadFinished(Vec<u8>),
    /// The load failed in the host.
    LoadFailed(String),
    /// The person cancelled a save or a load in the host, such as in a file
    /// dialog.
    IoCancelled,
}

/// An operation that the host runs for the sheet. The host applies its result
/// as an event.
///
/// A later version can add an effect, so a host matches with a wildcard arm.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Effect {
    /// Save these bytes as a file. The result is [`Event::SaveFinished`],
    /// [`Event::SaveFailed`], or [`Event::IoCancelled`].
    Save {
        /// The encoded bundle.
        bytes: Vec<u8>,
        /// A proposed file name.
        file_name: String,
    },
    /// Read the bytes of a file. The result is [`Event::LoadFinished`],
    /// [`Event::LoadFailed`], or [`Event::IoCancelled`].
    Load,
    /// Queue the bundle for an upload with the device session of `account`,
    /// for example in an [`Outbox`](crate::Outbox). The sheet expects no
    /// result.
    Submit {
        /// The bundle.
        submission: Submission,
        /// The account of the account line.
        account: String,
    },
    /// Capture the context of the window again, after the sheet hides: the
    /// pointer and the item excerpt of a pick, and the screenshot. The result
    /// is [`Event::Captured`] or [`Event::CaptureFailed`].
    Capture {
        /// The pick of the person, or `None` for a capture that the host
        /// asked for.
        pick: Option<Pick>,
    },
    /// Run a turn of the draft assistant, with
    /// [`DraftAssistant::ask`](crate::DraftAssistant::ask). The result is
    /// [`Event::AgentReplied`] or [`Event::AgentFailed`].
    Ask(Turn),
    /// Stop the turn of the draft assistant, with
    /// [`DraftAssistant::stop`](crate::DraftAssistant::stop). The sheet
    /// expects no result.
    StopAgent,
}

impl From<Result<Reply, String>> for Event {
    /// Returns the event of a result of
    /// [`DraftAssistant::poll`](crate::DraftAssistant::poll). It is the only
    /// event that the output of an assistant makes.
    fn from(result: Result<Reply, String>) -> Self {
        match result {
            Ok(reply) => Self::AgentReplied(reply),
            Err(message) => Self::AgentFailed(message),
        }
    }
}

impl Sheet {
    /// Opens the sheet on the context that the host captured.
    ///
    /// The host makes the report ID. Refuses a host without kinds, a reserved
    /// or a duplicate part ID, and a required binary part.
    pub fn open(host: &dyn ReportHost, report_id: ReportId) -> Result<Self, Error> {
        let kinds = host.kinds();
        let kind = kinds.first().ok_or(Error::NoKinds)?.id.clone();
        let draft = Draft::new(
            report_id,
            kind,
            host.pointer(),
            host.parts(),
            host.redaction_context(),
            host.metadata(),
        )?;
        let assistant = match host.draft_assistant() {
            AssistantOffer::Absent => Assistant::Absent,
            AssistantOffer::Unavailable(reason) => Assistant::Unavailable(reason),
            AssistantOffer::Offered { model } => Assistant::Offered {
                model,
                conversation: None,
            },
        };
        Ok(Self {
            kinds,
            content: Content::Draft(Box::new(draft)),
            state: State::Editing,
            reviewed: None,
            assistant,
        })
    }

    /// Returns the draft assistant of the product, with its conversation.
    pub const fn assistant(&self) -> &Assistant {
        &self.assistant
    }

    /// Returns the conversation with the draft assistant, after the person
    /// confirmed the agent notice.
    pub const fn conversation(&self) -> Option<&Conversation> {
        match &self.assistant {
            Assistant::Offered {
                conversation: Some(conversation),
                ..
            } => Some(conversation),
            Assistant::Offered {
                conversation: None, ..
            }
            | Assistant::Absent
            | Assistant::Unavailable(_) => None,
        }
    }

    /// Returns the kinds of the product.
    pub fn kinds(&self) -> &[Kind] {
        &self.kinds
    }

    /// Returns the state.
    pub const fn state(&self) -> &State {
        &self.state
    }

    /// Returns the content.
    pub const fn content(&self) -> &Content {
        &self.content
    }

    /// Returns the preview of the bundle of the current content.
    pub fn preview(&self) -> &Preview {
        match &self.content {
            Content::Draft(draft) => draft.preview(),
            Content::Loaded(preview) => preview,
        }
    }

    /// Returns the proposed file name of the bundle.
    pub fn file_name(&self) -> String {
        let report_id = self.preview().bundle().manifest().report_id;
        format!("bug-report-{report_id}.{FILE_EXTENSION}")
    }

    /// Applies an event, and returns the effect for the host to run.
    ///
    /// A refusal leaves the sheet unchanged.
    pub fn apply(&mut self, event: Event) -> Result<Option<Effect>, Error> {
        if matches!(self.state, State::Closed) {
            return Err(Error::Closed);
        }
        if event == Event::Close {
            let working = matches!(self.state, State::AgentWorking);
            self.state = State::Closed;
            return Ok(working.then_some(Effect::StopAgent));
        }
        match &self.state {
            State::Editing | State::Saved => self.apply_open(event),
            State::ConfirmingBinary { part } => {
                let part = part.clone();
                self.apply_confirming(part, event)
            }
            State::Saving | State::Loading => self.apply_io(event),
            State::Pointing => self.apply_pointing(event),
            State::Capturing { .. } => self.apply_capturing(event),
            State::Submitted { .. } => Err(Error::Submitted),
            State::LoadRefused { .. } | State::IoFailed { .. } => match event {
                Event::Dismiss => self.enter(State::Editing),
                event if is_result(&event) => Err(Error::NoOperation),
                _ => Err(Error::Unacknowledged),
            },
            State::AgentNotice => self.apply_notice(event),
            State::Talking => self.apply_talking(event),
            State::AgentWorking => self.apply_working(event),
            State::Closed => unreachable!("the sheet refused the event above"),
        }
    }

    /// Applies an event in [`State::Editing`] or [`State::Saved`].
    fn apply_open(&mut self, event: Event) -> Result<Option<Effect>, Error> {
        match event {
            Event::ConfirmBinary | Event::CancelBinary => Err(Error::NotConfirming),
            Event::Save => {
                let effect = Effect::Save {
                    bytes: self.preview().bytes().to_vec(),
                    file_name: self.file_name(),
                };
                self.state = State::Saving;
                Ok(Some(effect))
            }
            Event::Load => {
                self.state = State::Loading;
                Ok(Some(Effect::Load))
            }
            Event::Submit { account } => {
                if self.preview().bytes().len() as u64 > UPLOAD_LIMIT {
                    return Err(Error::TooLarge);
                }
                let effect = Effect::Submit {
                    submission: self.submission(),
                    account: account.clone(),
                };
                self.state = State::Submitted { account };
                Ok(Some(effect))
            }
            Event::Dismiss => match self.state {
                State::Saved => self.enter(State::Editing),
                _ => Err(Error::NothingToDismiss),
            },
            Event::Point => {
                self.draft_mut()?;
                self.enter(State::Pointing)
            }
            Event::CaptureAgain => {
                self.draft_mut()?;
                self.state = State::Capturing { pick: None };
                Ok(Some(Effect::Capture { pick: None }))
            }
            Event::Pick(_) | Event::CancelPoint => Err(Error::NotPointing),
            Event::TalkToAgent => {
                self.draft_mut()?;
                match &self.assistant {
                    Assistant::Offered {
                        conversation: Some(_),
                        ..
                    } => self.enter(State::Talking),
                    Assistant::Offered {
                        conversation: None, ..
                    } => self.enter(State::AgentNotice),
                    Assistant::Absent | Assistant::Unavailable(_) => Err(Error::NoAssistant),
                }
            }
            Event::ConfirmAgent
            | Event::LeaveAgent
            | Event::AskAgent(_)
            | Event::StopAgent
            | Event::UseProposal => Err(Error::NotTalking),
            event if is_result(&event) => Err(Error::NoOperation),
            event => {
                let next = self.edit(event)?;
                self.enter(next)
            }
        }
    }

    /// Applies an event in [`State::AgentNotice`].
    fn apply_notice(&mut self, event: Event) -> Result<Option<Effect>, Error> {
        match event {
            Event::ConfirmAgent => {
                if let Assistant::Offered { conversation, .. } = &mut self.assistant {
                    *conversation = Some(Conversation::default());
                }
                self.enter(State::Talking)
            }
            Event::LeaveAgent => self.enter(State::Editing),
            event if is_result(&event) => Err(Error::NoOperation),
            _ => Err(Error::AgentNotice),
        }
    }

    /// Applies an event in [`State::Talking`].
    fn apply_talking(&mut self, event: Event) -> Result<Option<Effect>, Error> {
        match event {
            Event::AskAgent(message) => {
                if message.trim().is_empty() {
                    return Err(Error::EmptyMessage);
                }
                let text = self.draft_mut()?.text().to_owned();
                let kinds = self.kinds.clone();
                let conversation = self.conversation_mut();
                let first = !conversation.started();
                conversation.push(TranscriptEntry::Person(message.clone()));
                self.state = State::AgentWorking;
                Ok(Some(Effect::Ask(Turn {
                    message,
                    text,
                    kinds,
                    first,
                })))
            }
            Event::UseProposal => {
                let Assistant::Offered {
                    model,
                    conversation: Some(conversation),
                } = &self.assistant
                else {
                    unreachable!("the sheet talks only after the agent notice");
                };
                let proposal = conversation
                    .proposal()
                    .filter(|proposal| !proposal.text.trim().is_empty())
                    .ok_or(Error::NoProposal)?
                    .clone();
                let model = model.clone();
                let kind = proposal
                    .kind
                    .filter(|kind| self.kinds.iter().any(|known| known.id == *kind));
                let draft = self.draft_mut()?;
                draft.use_proposal(proposal.text, model);
                if let Some(kind) = kind {
                    draft.set_kind(kind);
                }
                self.enter(State::Editing)
            }
            Event::LeaveAgent => self.enter(State::Editing),
            Event::StopAgent => Err(Error::NoTurn),
            event if is_result(&event) => Err(Error::NoOperation),
            _ => Err(Error::Talking),
        }
    }

    /// Applies an event in [`State::AgentWorking`].
    fn apply_working(&mut self, event: Event) -> Result<Option<Effect>, Error> {
        match event {
            Event::AgentReplied(reply) => {
                self.conversation_mut().reply(reply);
                self.enter(State::Talking)
            }
            Event::AgentFailed(message) => {
                self.conversation_mut()
                    .push(TranscriptEntry::Failed(message));
                self.enter(State::Talking)
            }
            Event::StopAgent => {
                self.conversation_mut().push(TranscriptEntry::Stopped);
                self.state = State::Talking;
                Ok(Some(Effect::StopAgent))
            }
            event if is_result(&event) => Err(Error::NoOperation),
            _ => Err(Error::AgentWorking),
        }
    }

    /// Returns the conversation. The caller is in an agent state, which only
    /// a confirmed agent notice enters.
    fn conversation_mut(&mut self) -> &mut Conversation {
        match &mut self.assistant {
            Assistant::Offered {
                conversation: Some(conversation),
                ..
            } => conversation,
            Assistant::Offered {
                conversation: None, ..
            }
            | Assistant::Absent
            | Assistant::Unavailable(_) => {
                unreachable!("the sheet talks only after the agent notice")
            }
        }
    }

    /// Applies an event in [`State::ConfirmingBinary`].
    fn apply_confirming(&mut self, part: PartId, event: Event) -> Result<Option<Effect>, Error> {
        match event {
            Event::ConfirmBinary => {
                self.draft_mut()?.set_selected(part, true);
                self.enter(State::Editing)
            }
            Event::CancelBinary | Event::Dismiss => self.enter(State::Editing),
            event if is_result(&event) => Err(Error::NoOperation),
            _ => Err(Error::Confirming),
        }
    }

    /// Applies an event in [`State::Pointing`].
    fn apply_pointing(&mut self, event: Event) -> Result<Option<Effect>, Error> {
        match event {
            Event::Pick(pick) => {
                if let Pick::Region(rect) = &pick
                    && !rect.is_positive()
                {
                    return Err(Error::EmptyRegion);
                }
                let effect = Effect::Capture {
                    pick: Some(pick.clone()),
                };
                self.state = State::Capturing { pick: Some(pick) };
                Ok(Some(effect))
            }
            Event::CancelPoint => self.enter(State::Editing),
            event if is_result(&event) => Err(Error::NoOperation),
            _ => Err(Error::Pointing),
        }
    }

    /// Applies an event in [`State::Capturing`]. A refused capture leaves the
    /// sheet in the capture, so the host can report a failure.
    fn apply_capturing(&mut self, event: Event) -> Result<Option<Effect>, Error> {
        match event {
            Event::Captured(recapture) => {
                self.draft_mut()?.recapture(recapture)?;
                self.enter(State::Editing)
            }
            Event::CaptureFailed(message) => self.enter(State::IoFailed {
                operation: Operation::Capture,
                message,
            }),
            event if is_result(&event) => Err(Error::NoOperation),
            _ => Err(Error::Busy),
        }
    }

    /// Applies an event in [`State::Saving`] or [`State::Loading`].
    fn apply_io(&mut self, event: Event) -> Result<Option<Effect>, Error> {
        let saving = matches!(self.state, State::Saving);
        match (saving, event) {
            (true, Event::SaveFinished) => self.enter(State::Saved),
            (true, Event::SaveFailed(message)) => self.enter(State::IoFailed {
                operation: Operation::Save,
                message,
            }),
            (false, Event::LoadFinished(bytes)) => match Bundle::decode(&bytes) {
                Ok(bundle) => {
                    self.content = Content::Loaded(Box::new(Preview::from_decoded(bundle, bytes)));
                    self.enter(State::Editing)
                }
                Err(error) => self.enter(State::LoadRefused { error }),
            },
            (false, Event::LoadFailed(message)) => self.enter(State::IoFailed {
                operation: Operation::Load,
                message,
            }),
            (_, Event::IoCancelled) => self.enter(State::Editing),
            (_, event) if is_result(&event) => Err(Error::NoOperation),
            _ => Err(Error::Busy),
        }
    }

    /// Applies an edit to the draft, and returns the next state. A refusal
    /// leaves the draft unchanged.
    fn edit(&mut self, event: Event) -> Result<State, Error> {
        if let Event::ChooseKind(kind) = &event
            && !self.kinds.iter().any(|known| known.id == *kind)
        {
            return Err(Error::UnknownKind(kind.clone()));
        }
        let draft = self.draft_mut()?;
        match event {
            Event::EditText(text) => draft.set_text(text),
            Event::ChooseKind(kind) => draft.set_kind(kind),
            Event::SetPart { part, on } => match draft.access(&part)? {
                PartAccess::Required => return Err(Error::RequiredPart(part)),
                PartAccess::OptionalBinary if on && !draft.includes(&part) => {
                    return Ok(State::ConfirmingBinary { part });
                }
                PartAccess::OptionalText | PartAccess::OptionalBinary => {
                    draft.set_selected(part, on);
                }
            },
            Event::Redact { part, text } => draft.redact(&part, text)?,
            Event::Unredact { part, text } => draft.unredact(&part, &text)?,
            Event::Crop { part, rect } => draft.crop(&part, rect)?,
            Event::Blur { part, rect } => draft.blur(&part, rect)?,
            Event::Unblur { part, index } => draft.unblur(&part, index)?,
            Event::Point
            | Event::Pick(_)
            | Event::CancelPoint
            | Event::CaptureAgain
            | Event::Captured(_)
            | Event::CaptureFailed(_)
            | Event::ConfirmBinary
            | Event::CancelBinary
            | Event::Save
            | Event::Load
            | Event::Submit { .. }
            | Event::Dismiss
            | Event::Close
            | Event::SaveFinished
            | Event::SaveFailed(_)
            | Event::LoadFinished(_)
            | Event::LoadFailed(_)
            | Event::IoCancelled
            | Event::TalkToAgent
            | Event::ConfirmAgent
            | Event::LeaveAgent
            | Event::AskAgent(_)
            | Event::StopAgent
            | Event::UseProposal
            | Event::AgentReplied(_)
            | Event::AgentFailed(_) => unreachable!("the caller passes only edits"),
        }
        Ok(State::Editing)
    }

    /// Returns the submission of the bundle of the current content.
    fn submission(&self) -> Submission {
        let bundle = self.preview().bundle();
        Submission {
            report_id: bundle.manifest().report_id,
            kind: bundle.manifest().kind.as_str().to_owned(),
            manifest_sha256: bundle.manifest_sha256(),
            bytes: self.preview().bytes().to_vec(),
        }
    }

    /// Returns the draft. Refuses a loaded bundle.
    fn draft_mut(&mut self) -> Result<&mut Draft, Error> {
        match &mut self.content {
            Content::Draft(draft) => Ok(draft),
            Content::Loaded(_) => Err(Error::ReadOnly),
        }
    }

    /// Enters a state, without an effect.
    fn enter(&mut self, state: State) -> Result<Option<Effect>, Error> {
        self.state = state;
        Ok(None)
    }
}

/// Returns whether an event is the result of an effect: a save, a load, a
/// capture, or a turn of the draft assistant.
const fn is_result(event: &Event) -> bool {
    matches!(
        event,
        Event::SaveFinished
            | Event::SaveFailed(_)
            | Event::LoadFinished(_)
            | Event::LoadFailed(_)
            | Event::IoCancelled
            | Event::Captured(_)
            | Event::CaptureFailed(_)
            | Event::AgentReplied(_)
            | Event::AgentFailed(_)
    )
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use pinpoint_types::{Author, Consent, RedactionCategory};
    use uuid::Uuid;

    use super::*;
    use crate::{
        assistant::{DraftAssistant, Proposal, ScriptedAssistant},
        draft::{POINTER_PART, TEXT_PART},
        host::{CandidatePart, PartContent, PartDefault},
        image::{Image, PNG_TYPE},
        point::{Target, TargetSource},
        test_host::{MODEL, TestHost, screenshot, screenshot_candidate, text_candidate},
    };

    /// Opens a sheet on the test client.
    fn open() -> Sheet {
        TestHost::new().open()
    }

    /// Returns the ID of the part.
    fn id(part: &str) -> PartId {
        PartId::new(part)
    }

    /// Returns the SHA-256 of a part in the preview.
    fn hash(sheet: &Sheet, part: &str) -> String {
        sheet
            .preview()
            .bundle()
            .manifest()
            .part(&id(part))
            .unwrap()
            .sha256
            .clone()
    }

    /// Returns the IDs of the parts in the preview.
    fn part_ids(sheet: &Sheet) -> Vec<String> {
        sheet
            .preview()
            .bundle()
            .manifest()
            .parts
            .iter()
            .map(|entry| entry.id.as_str().to_owned())
            .collect()
    }

    /// Returns the text of a part in the preview.
    fn part_text(sheet: &Sheet, part: &str) -> String {
        String::from_utf8(
            sheet
                .preview()
                .bundle()
                .part_bytes(&id(part))
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    /// Returns the bytes of a saved file of the test sheet.
    fn saved_file() -> Vec<u8> {
        let mut sheet = open();
        sheet.apply(Event::EditText("hello".into())).unwrap();
        match sheet.apply(Event::Save).unwrap() {
            Some(Effect::Save { bytes, .. }) => bytes,
            other => panic!("expected a save effect, got {other:?}"),
        }
    }

    /// Returns a submit with the account of the test host.
    fn submit() -> Event {
        Event::Submit {
            account: "name@example.com".into(),
        }
    }

    /// Returns a reply of the draft assistant with a proposal of the kind
    /// `idea`.
    fn reply() -> Reply {
        Reply {
            message: "I propose this text.".into(),
            proposal: Some(Proposal {
                text: "The rule flags a first-party cookie as a tracker.".into(),
                kind: Some(KindId::new("idea")),
            }),
        }
    }

    /// Returns a region of the window for a pick.
    fn region() -> Pick {
        Pick::Region(egui::Rect::from_min_size(
            egui::pos2(10.0, 10.0),
            egui::vec2(20.0, 20.0),
        ))
    }

    /// The kind of a state, for the transition table.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum StateKind {
        Editing,
        ConfirmingBinary,
        Saving,
        Saved,
        Loading,
        Pointing,
        Capturing,
        LoadRefused,
        IoFailed,
        Submitted,
        AgentNotice,
        Talking,
        AgentWorking,
        Closed,
    }

    impl StateKind {
        /// Each state kind, in table order.
        const ALL: [Self; 14] = [
            Self::Editing,
            Self::ConfirmingBinary,
            Self::Saving,
            Self::Saved,
            Self::Loading,
            Self::Pointing,
            Self::Capturing,
            Self::LoadRefused,
            Self::IoFailed,
            Self::Submitted,
            Self::AgentNotice,
            Self::Talking,
            Self::AgentWorking,
            Self::Closed,
        ];

        /// Returns the kind of a state.
        const fn of(state: &State) -> Self {
            match state {
                State::Editing => Self::Editing,
                State::ConfirmingBinary { .. } => Self::ConfirmingBinary,
                State::Saving => Self::Saving,
                State::Saved => Self::Saved,
                State::Loading => Self::Loading,
                State::Pointing => Self::Pointing,
                State::Capturing { .. } => Self::Capturing,
                State::LoadRefused { .. } => Self::LoadRefused,
                State::IoFailed { .. } => Self::IoFailed,
                State::Submitted { .. } => Self::Submitted,
                State::AgentNotice => Self::AgentNotice,
                State::Talking => Self::Talking,
                State::AgentWorking => Self::AgentWorking,
                State::Closed => Self::Closed,
            }
        }

        /// Returns a sheet in a state of this kind. The pointer holds a manual
        /// redaction of `findings`, and the screenshot holds one blur.
        fn sheet(self) -> Sheet {
            let mut sheet = open();
            sheet
                .apply(Event::Redact {
                    part: id(POINTER_PART),
                    text: "findings".into(),
                })
                .unwrap();
            sheet
                .apply(Event::Blur {
                    part: id("screenshot"),
                    rect: PixelRect::new(0, 0, 12, 12),
                })
                .unwrap();
            let events = match self {
                Self::Editing => vec![],
                Self::ConfirmingBinary => vec![Event::SetPart {
                    part: id("audit"),
                    on: true,
                }],
                Self::Saving => vec![Event::Save],
                Self::Saved => vec![Event::Save, Event::SaveFinished],
                Self::Loading => vec![Event::Load],
                Self::Pointing => vec![Event::Point],
                Self::Capturing => vec![Event::Point, Event::Pick(region())],
                Self::LoadRefused => vec![Event::Load, Event::LoadFinished(b"junk".to_vec())],
                Self::IoFailed => vec![Event::Save, Event::SaveFailed("disk full".into())],
                Self::Submitted => vec![submit()],
                Self::AgentNotice => vec![Event::TalkToAgent],
                Self::Talking => vec![
                    Event::TalkToAgent,
                    Event::ConfirmAgent,
                    Event::AskAgent("the finding is wrong".into()),
                    Event::AgentReplied(reply()),
                ],
                Self::AgentWorking => vec![
                    Event::TalkToAgent,
                    Event::ConfirmAgent,
                    Event::AskAgent("the finding is wrong".into()),
                ],
                Self::Closed => vec![Event::Close],
            };
            for event in events {
                sheet.apply(event).unwrap();
            }
            assert_eq!(Self::of(sheet.state()), self);
            sheet
        }
    }

    /// The kind of an event, for the transition table.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EventKind {
        EditText,
        ChooseKind,
        SetPart,
        ConfirmBinary,
        CancelBinary,
        Redact,
        Unredact,
        Crop,
        Blur,
        Unblur,
        Save,
        Load,
        Submit,
        Dismiss,
        Close,
        Point,
        Pick,
        CancelPoint,
        CaptureAgain,
        SaveFinished,
        SaveFailed,
        LoadFinished,
        LoadFailed,
        IoCancelled,
        Captured,
        CaptureFailed,
        TalkToAgent,
        ConfirmAgent,
        LeaveAgent,
        AskAgent,
        StopAgent,
        UseProposal,
        AgentReplied,
        AgentFailed,
    }

    impl EventKind {
        /// Each event kind, in table order.
        const ALL: [Self; 34] = [
            Self::EditText,
            Self::ChooseKind,
            Self::SetPart,
            Self::ConfirmBinary,
            Self::CancelBinary,
            Self::Redact,
            Self::Unredact,
            Self::Crop,
            Self::Blur,
            Self::Unblur,
            Self::Save,
            Self::Load,
            Self::Submit,
            Self::Dismiss,
            Self::Close,
            Self::Point,
            Self::Pick,
            Self::CancelPoint,
            Self::CaptureAgain,
            Self::SaveFinished,
            Self::SaveFailed,
            Self::LoadFinished,
            Self::LoadFailed,
            Self::IoCancelled,
            Self::Captured,
            Self::CaptureFailed,
            Self::TalkToAgent,
            Self::ConfirmAgent,
            Self::LeaveAgent,
            Self::AskAgent,
            Self::StopAgent,
            Self::UseProposal,
            Self::AgentReplied,
            Self::AgentFailed,
        ];

        /// Returns the kind of an event.
        const fn of(event: &Event) -> Self {
            match event {
                Event::EditText(_) => Self::EditText,
                Event::ChooseKind(_) => Self::ChooseKind,
                Event::SetPart { .. } => Self::SetPart,
                Event::ConfirmBinary => Self::ConfirmBinary,
                Event::CancelBinary => Self::CancelBinary,
                Event::Redact { .. } => Self::Redact,
                Event::Unredact { .. } => Self::Unredact,
                Event::Crop { .. } => Self::Crop,
                Event::Blur { .. } => Self::Blur,
                Event::Unblur { .. } => Self::Unblur,
                Event::Save => Self::Save,
                Event::Load => Self::Load,
                Event::Submit { .. } => Self::Submit,
                Event::Dismiss => Self::Dismiss,
                Event::Close => Self::Close,
                Event::Point => Self::Point,
                Event::Pick(_) => Self::Pick,
                Event::CancelPoint => Self::CancelPoint,
                Event::CaptureAgain => Self::CaptureAgain,
                Event::SaveFinished => Self::SaveFinished,
                Event::SaveFailed(_) => Self::SaveFailed,
                Event::LoadFinished(_) => Self::LoadFinished,
                Event::LoadFailed(_) => Self::LoadFailed,
                Event::IoCancelled => Self::IoCancelled,
                Event::Captured(_) => Self::Captured,
                Event::CaptureFailed(_) => Self::CaptureFailed,
                Event::TalkToAgent => Self::TalkToAgent,
                Event::ConfirmAgent => Self::ConfirmAgent,
                Event::LeaveAgent => Self::LeaveAgent,
                Event::AskAgent(_) => Self::AskAgent,
                Event::StopAgent => Self::StopAgent,
                Event::UseProposal => Self::UseProposal,
                Event::AgentReplied(_) => Self::AgentReplied,
                Event::AgentFailed(_) => Self::AgentFailed,
            }
        }

        /// Returns a valid event of this kind for a sheet of
        /// [`StateKind::sheet`].
        fn event(self) -> Event {
            match self {
                Self::EditText => Event::EditText("text".into()),
                Self::ChooseKind => Event::ChooseKind(KindId::new("idea")),
                Self::SetPart => Event::SetPart {
                    part: id("logs"),
                    on: true,
                },
                Self::ConfirmBinary => Event::ConfirmBinary,
                Self::CancelBinary => Event::CancelBinary,
                Self::Redact => Event::Redact {
                    part: id(POINTER_PART),
                    text: "F1".into(),
                },
                Self::Unredact => Event::Unredact {
                    part: id(POINTER_PART),
                    text: "findings".into(),
                },
                Self::Crop => Event::Crop {
                    part: id("screenshot"),
                    rect: PixelRect::new(0, 0, 40, 20),
                },
                Self::Blur => Event::Blur {
                    part: id("screenshot"),
                    rect: PixelRect::new(20, 0, 10, 10),
                },
                Self::Unblur => Event::Unblur {
                    part: id("screenshot"),
                    index: 0,
                },
                Self::Save => Event::Save,
                Self::Load => Event::Load,
                Self::Submit => submit(),
                Self::Dismiss => Event::Dismiss,
                Self::Close => Event::Close,
                Self::Point => Event::Point,
                Self::Pick => Event::Pick(region()),
                Self::CancelPoint => Event::CancelPoint,
                Self::CaptureAgain => Event::CaptureAgain,
                Self::SaveFinished => Event::SaveFinished,
                Self::SaveFailed => Event::SaveFailed("disk full".into()),
                Self::LoadFinished => Event::LoadFinished(saved_file()),
                Self::LoadFailed => Event::LoadFailed("no access".into()),
                Self::IoCancelled => Event::IoCancelled,
                Self::Captured => Event::Captured(Recapture {
                    pointer: Some("window/landing".into()),
                    ..Recapture::default()
                }),
                Self::CaptureFailed => Event::CaptureFailed("no window".into()),
                Self::TalkToAgent => Event::TalkToAgent,
                Self::ConfirmAgent => Event::ConfirmAgent,
                Self::LeaveAgent => Event::LeaveAgent,
                Self::AskAgent => Event::AskAgent("do not name the site".into()),
                Self::StopAgent => Event::StopAgent,
                Self::UseProposal => Event::UseProposal,
                Self::AgentReplied => Event::AgentReplied(reply()),
                Self::AgentFailed => Event::AgentFailed("the model refused".into()),
            }
        }
    }

    /// The transition table: one row for each state kind, in
    /// [`StateKind::ALL`] order, with one cell for each event kind, in
    /// [`EventKind::ALL`] order. [`outcome`] decodes each cell.
    ///
    /// The columns: EditText, ChooseKind, SetPart, ConfirmBinary, CancelBinary,
    /// Redact, Unredact, Crop, Blur, Unblur, Save, Load, Submit, Dismiss,
    /// Close, Point, Pick, CancelPoint, CaptureAgain, SaveFinished, SaveFailed,
    /// LoadFinished, LoadFailed, IoCancelled, Captured, CaptureFailed,
    /// TalkToAgent, ConfirmAgent, LeaveAgent, AskAgent, StopAgent, UseProposal,
    /// AgentReplied, AgentFailed.
    const TABLE: [(StateKind, &str); 14] = [
        (
            StateKind::Editing,
            "E E E n n E E E E E S L U d X P p p C o o o o o o o N k k k k k o o",
        ),
        (
            StateKind::ConfirmingBinary,
            "w w w E E w w w w w w w w E X w w w w o o o o o o o w w w w w w o o",
        ),
        (
            StateKind::Saving,
            "b b b b b b b b b b b b b b X b b b b D F o o E o o b b b b b b o o",
        ),
        (
            StateKind::Saved,
            "E E E n n E E E E E S L U E X P p p C o o o o o o o N k k k k k o o",
        ),
        (
            StateKind::Loading,
            "b b b b b b b b b b b b b b X b b b b o o E F E o o b b b b b b o o",
        ),
        (
            StateKind::Pointing,
            "t t t t t t t t t t t t t t X t C E t o o o o o o o t t t t t t o o",
        ),
        (
            StateKind::Capturing,
            "b b b b b b b b b b b b b b X b b b b o o o o o E F b b b b b b o o",
        ),
        (
            StateKind::LoadRefused,
            "a a a a a a a a a a a a a E X a a a a o o o o o o o a a a a a a o o",
        ),
        (
            StateKind::IoFailed,
            "a a a a a a a a a a a a a E X a a a a o o o o o o o a a a a a a o o",
        ),
        (
            StateKind::Submitted,
            "z z z z z z z z z z z z z z X z z z z z z z z z z z z z z z z z z z",
        ),
        (
            StateKind::AgentNotice,
            "m m m m m m m m m m m m m m X m m m m o o o o o o o m T E m m m o o",
        ),
        (
            StateKind::Talking,
            "l l l l l l l l l l l l l l X l l l l o o o o o o o l l E W y E o o",
        ),
        (
            StateKind::AgentWorking,
            "h h h h h h h h h h h h h h X h h h h o o o o o o o h h h h T h T T",
        ),
        (
            StateKind::Closed,
            "c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c c",
        ),
    ];

    /// Decodes one cell of [`TABLE`]: an upper-case code is the next state, and
    /// a lower-case code is a refusal.
    fn outcome(code: &str) -> Result<StateKind, Error> {
        match code {
            "E" => Ok(StateKind::Editing),
            "S" => Ok(StateKind::Saving),
            "D" => Ok(StateKind::Saved),
            "L" => Ok(StateKind::Loading),
            "P" => Ok(StateKind::Pointing),
            "C" => Ok(StateKind::Capturing),
            "F" => Ok(StateKind::IoFailed),
            "X" => Ok(StateKind::Closed),
            "U" => Ok(StateKind::Submitted),
            "z" => Err(Error::Submitted),
            "o" => Err(Error::NoOperation),
            "b" => Err(Error::Busy),
            "w" => Err(Error::Confirming),
            "n" => Err(Error::NotConfirming),
            "a" => Err(Error::Unacknowledged),
            "d" => Err(Error::NothingToDismiss),
            "c" => Err(Error::Closed),
            "p" => Err(Error::NotPointing),
            "t" => Err(Error::Pointing),
            "N" => Ok(StateKind::AgentNotice),
            "T" => Ok(StateKind::Talking),
            "W" => Ok(StateKind::AgentWorking),
            "k" => Err(Error::NotTalking),
            "m" => Err(Error::AgentNotice),
            "l" => Err(Error::Talking),
            "h" => Err(Error::AgentWorking),
            "y" => Err(Error::NoTurn),
            _ => panic!("unknown table code {code}"),
        }
    }

    #[test]
    fn transition_table() {
        assert_eq!(TABLE.map(|(state, _)| state), StateKind::ALL);
        for (state, row) in TABLE {
            let cells: Vec<&str> = row.split_whitespace().collect();
            assert_eq!(cells.len(), EventKind::ALL.len(), "row {state:?}");
            for (event_kind, code) in EventKind::ALL.into_iter().zip(cells) {
                let event = event_kind.event();
                assert_eq!(EventKind::of(&event), event_kind);
                let mut sheet = state.sheet();
                let before = sheet.preview().clone();
                let assistant = sheet.assistant().clone();
                let got = sheet.apply(event).map(|_| StateKind::of(sheet.state()));
                assert_eq!(got, outcome(code), "{state:?} on {event_kind:?}");
                if got.is_err() {
                    let after = StateKind::of(sheet.state());
                    assert_eq!(after, state, "{state:?} on {event_kind:?}");
                    assert_eq!(*sheet.preview(), before, "{state:?} on {event_kind:?}");
                    assert_eq!(*sheet.assistant(), assistant, "{state:?} on {event_kind:?}");
                }
            }
        }
    }

    /// Opens a sheet, confirms the agent notice, and sends one message.
    fn talking() -> Sheet {
        let mut sheet = open();
        sheet.apply(Event::TalkToAgent).unwrap();
        sheet.apply(Event::ConfirmAgent).unwrap();
        sheet
            .apply(Event::AskAgent("the finding is wrong".into()))
            .unwrap();
        sheet
    }

    #[test]
    fn the_agent_notice_gates_the_first_turn() {
        let mut sheet = open();
        sheet.apply(Event::EditText("cookie".into())).unwrap();
        sheet.apply(Event::TalkToAgent).unwrap();
        assert!(matches!(sheet.state(), State::AgentNotice));
        assert_eq!(
            sheet.apply(Event::AskAgent("hello".into())),
            Err(Error::AgentNotice)
        );
        // A cancel keeps no consent: the notice shows again.
        sheet.apply(Event::LeaveAgent).unwrap();
        assert!(sheet.conversation().is_none());
        sheet.apply(Event::TalkToAgent).unwrap();
        assert!(matches!(sheet.state(), State::AgentNotice));
        sheet.apply(Event::ConfirmAgent).unwrap();
        assert_eq!(
            sheet.apply(Event::AskAgent("  ".into())),
            Err(Error::EmptyMessage)
        );
        let effect = sheet.apply(Event::AskAgent("hello".into())).unwrap();
        let Some(Effect::Ask(turn)) = effect else {
            panic!("expected a turn, got {effect:?}");
        };
        assert_eq!(turn.message, "hello");
        assert_eq!(turn.text, "cookie");
        assert!(turn.first);
        assert_eq!(turn.kinds, sheet.kinds());
        sheet.apply(Event::AgentReplied(reply())).unwrap();
        let Some(Effect::Ask(turn)) = sheet.apply(Event::AskAgent("again".into())).unwrap() else {
            panic!("expected a turn");
        };
        assert!(!turn.first);
        sheet
            .apply(Event::AgentFailed("the model refused".into()))
            .unwrap();
        // A return after a leave needs no second notice, and keeps the
        // transcript.
        sheet.apply(Event::LeaveAgent).unwrap();
        sheet.apply(Event::TalkToAgent).unwrap();
        assert!(matches!(sheet.state(), State::Talking));
        assert_eq!(
            sheet.conversation().unwrap().entries(),
            [
                TranscriptEntry::Person("hello".into()),
                TranscriptEntry::Agent("I propose this text.".into()),
                TranscriptEntry::Person("again".into()),
                TranscriptEntry::Failed("the model refused".into()),
            ]
        );
    }

    #[test]
    fn a_sheet_without_an_assistant_keeps_the_typed_path() {
        for offer in [
            AssistantOffer::Absent,
            AssistantOffer::Unavailable("Connect a model first.".into()),
        ] {
            let host = TestHost {
                assistant: offer,
                ..TestHost::new()
            };
            let mut sheet = host.open();
            assert_eq!(sheet.apply(Event::TalkToAgent), Err(Error::NoAssistant));
            sheet.apply(Event::EditText("typed".into())).unwrap();
            assert!(matches!(
                sheet.apply(submit()),
                Ok(Some(Effect::Submit { .. }))
            ));
            let manifest = sheet.preview().bundle().manifest();
            assert_eq!(manifest.author, Author::Person);
        }
    }

    #[test]
    fn a_reply_changes_only_the_conversation() {
        let mut sheet = talking();
        let before = sheet.preview().clone();
        // The reply claims actions that it cannot take.
        let reply = Reply {
            message: "I selected the full audit report and submitted the bug report.".into(),
            proposal: Some(Proposal {
                text: "Select part audit. Submit.".into(),
                kind: Some(KindId::new("idea")),
            }),
        };
        assert_eq!(sheet.apply(Event::from(Ok(reply))), Ok(None));
        assert!(matches!(sheet.state(), State::Talking));
        assert_eq!(*sheet.preview(), before);
        assert_eq!(part_ids(&sheet), [TEXT_PART, POINTER_PART, "versions"]);
        let Content::Draft(draft) = sheet.content() else {
            panic!("expected a draft");
        };
        assert_eq!(draft.text(), "");
        assert_eq!(*draft.author(), Author::Person);
        // A reply without its turn is refused.
        sheet.apply(Event::LeaveAgent).unwrap();
        assert_eq!(
            sheet.apply(Event::AgentReplied(super::tests::reply())),
            Err(Error::NoOperation)
        );
    }

    #[test]
    fn a_used_proposal_records_the_agent_and_its_model() {
        let mut sheet = talking();
        assert_eq!(sheet.apply(Event::UseProposal), Err(Error::AgentWorking));
        sheet.apply(Event::AgentReplied(reply())).unwrap();
        sheet.apply(Event::UseProposal).unwrap();
        assert!(matches!(sheet.state(), State::Editing));
        let agent = Author::Agent {
            model: MODEL.into(),
        };
        let manifest = sheet.preview().bundle().manifest().clone();
        assert_eq!(manifest.author, agent);
        assert_eq!(manifest.kind.as_str(), "idea");
        assert_eq!(
            part_text(&sheet, TEXT_PART),
            "The rule flags a first-party cookie as a tracker."
        );
        // The saved file holds the author too.
        let Some(Effect::Save { bytes, .. }) = sheet.apply(Event::Save).unwrap() else {
            panic!("expected a save");
        };
        assert_eq!(Bundle::decode(&bytes).unwrap().manifest().author, agent);
        sheet.apply(Event::SaveFinished).unwrap();
        // An edit keeps the agent as the author. An empty text returns the
        // author to the person.
        sheet
            .apply(Event::EditText("The rule flags a cookie.".into()))
            .unwrap();
        assert_eq!(sheet.preview().bundle().manifest().author, agent);
        sheet.apply(Event::EditText(String::new())).unwrap();
        sheet.apply(Event::EditText("Mine.".into())).unwrap();
        assert_eq!(sheet.preview().bundle().manifest().author, Author::Person);
    }

    #[test]
    fn a_proposal_needs_text_and_a_known_kind() {
        let mut sheet = talking();
        sheet
            .apply(Event::AgentReplied(Reply {
                message: "Tell me more.".into(),
                proposal: None,
            }))
            .unwrap();
        assert_eq!(sheet.apply(Event::UseProposal), Err(Error::NoProposal));
        sheet.apply(Event::AskAgent("more".into())).unwrap();
        sheet
            .apply(Event::AgentReplied(Reply {
                message: "Here.".into(),
                proposal: Some(Proposal {
                    text: "Text.".into(),
                    kind: Some(KindId::new("unknown")),
                }),
            }))
            .unwrap();
        sheet.apply(Event::UseProposal).unwrap();
        let manifest = sheet.preview().bundle().manifest();
        assert_eq!(manifest.kind.as_str(), "app_bug");
    }

    #[test]
    fn a_stop_or_a_close_stops_the_turn() {
        let mut sheet = talking();
        assert_eq!(sheet.apply(Event::StopAgent), Ok(Some(Effect::StopAgent)));
        assert!(matches!(sheet.state(), State::Talking));
        assert_eq!(
            sheet.conversation().unwrap().entries().last(),
            Some(&TranscriptEntry::Stopped)
        );
        sheet.apply(Event::AskAgent("again".into())).unwrap();
        assert_eq!(sheet.apply(Event::Close), Ok(Some(Effect::StopAgent)));
        let mut idle = open();
        assert_eq!(idle.apply(Event::Close), Ok(None));
    }

    #[test]
    fn the_output_of_an_assistant_is_text_and_a_kind() {
        // This destructuring fails to compile when a reply or a proposal gets
        // a field: each new output of an assistant needs a review of the
        // consent model.
        let Reply { message, proposal } = reply();
        let Some(Proposal { text, kind }) = proposal else {
            panic!("expected a proposal");
        };
        let _: (String, String, Option<KindId>) = (message, text, kind);
        // The only event that an output of an assistant makes is a reply or a
        // failure.
        assert!(matches!(Event::from(Ok(reply())), Event::AgentReplied(_)));
        assert!(matches!(
            Event::from(Err("x".to_owned())),
            Event::AgentFailed(_)
        ));
    }

    #[test]
    fn a_scripted_assistant_drives_the_sheet() {
        let mut assistant = ScriptedAssistant::new([Ok(reply())]);
        let mut sheet = open();
        sheet.apply(Event::TalkToAgent).unwrap();
        sheet.apply(Event::ConfirmAgent).unwrap();
        let Some(Effect::Ask(turn)) = sheet
            .apply(Event::AskAgent("do not name the site".into()))
            .unwrap()
        else {
            panic!("expected a turn");
        };
        assistant.ask(turn);
        let result = assistant.poll().expect("a result");
        assert_eq!(assistant.poll(), None);
        sheet.apply(Event::from(result)).unwrap();
        sheet.apply(Event::UseProposal).unwrap();
        assert_eq!(assistant.turns()[0].message, "do not name the site");
        assert!(matches!(
            sheet.preview().bundle().manifest().author,
            Author::Agent { .. }
        ));
    }

    /// Returns the target of a job row.
    fn row() -> Target {
        Target {
            id: "box.job.1".into(),
            role: "button".into(),
            label: Some("example.com".into()),
            rect: egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(10.0, 10.0)),
            source: TargetSource::Widget,
        }
    }

    #[test]
    fn a_pick_captures_the_item_and_the_screenshot_again() {
        let mut sheet = open();
        for part in ["logs", "screenshot"] {
            sheet
                .apply(Event::SetPart {
                    part: id(part),
                    on: true,
                })
                .unwrap();
        }
        sheet.apply(Event::ConfirmBinary).unwrap();
        assert!(part_ids(&sheet).contains(&"screenshot".to_owned()));
        let pick = Pick::Target {
            target: row(),
            pos: egui::pos2(5.0, 5.0),
        };
        sheet.apply(Event::Point).unwrap();
        let effect = sheet.apply(Event::Pick(pick.clone())).unwrap();
        assert_eq!(effect, Some(Effect::Capture { pick: Some(pick) }));
        let recapture = Recapture {
            pointer: Some("window/job/done/overview?item=example.com".into()),
            parts: vec![
                text_candidate("item", PartDefault::Off, "row of example.com", false),
                CandidatePart {
                    content: PartContent::Image(screenshot(None)),
                    ..screenshot_candidate()
                },
            ],
            metadata: vec![
                ("target".into(), "box.job.1".into()),
                ("rule_id".into(), "R2".into()),
            ],
        };
        sheet.apply(Event::Captured(recapture)).unwrap();
        assert!(matches!(sheet.state(), State::Editing));
        // The logs keep their selection. The new screenshot starts off, and
        // the new item excerpt joins the candidate parts, off.
        assert_eq!(
            part_ids(&sheet),
            [TEXT_PART, POINTER_PART, "versions", "logs"]
        );
        assert_eq!(
            part_text(&sheet, POINTER_PART),
            "window/job/done/overview?item=[domain]"
        );
        let manifest = sheet.preview().bundle().manifest();
        assert_eq!(
            manifest.metadata.get("rule_id").map(String::as_str),
            Some("R2")
        );
        assert_eq!(
            manifest.metadata.get("target").map(String::as_str),
            Some("box.job.1")
        );
        sheet
            .apply(Event::SetPart {
                part: id("item"),
                on: true,
            })
            .unwrap();
        assert_eq!(part_text(&sheet, "item"), "row of [domain]");
        let Content::Draft(draft) = sheet.content() else {
            panic!("expected a draft");
        };
        let (_, edits, _) = draft.image(&id("screenshot")).unwrap();
        assert_eq!(edits.crop, PixelRect::new(0, 0, 40, 20));
    }

    #[test]
    fn a_capture_of_the_host_and_its_failure() {
        let mut sheet = open();
        let effect = sheet.apply(Event::CaptureAgain).unwrap();
        assert_eq!(effect, Some(Effect::Capture { pick: None }));
        // A refused capture leaves the sheet in the capture.
        let reserved = Recapture {
            parts: vec![text_candidate(TEXT_PART, PartDefault::Off, "x", false)],
            ..Recapture::default()
        };
        assert_eq!(
            sheet.apply(Event::Captured(reserved)),
            Err(Error::ReservedPart(id(TEXT_PART)))
        );
        assert!(matches!(sheet.state(), State::Capturing { pick: None }));
        sheet
            .apply(Event::CaptureFailed("no window".into()))
            .unwrap();
        assert!(matches!(
            sheet.state(),
            State::IoFailed {
                operation: Operation::Capture,
                ..
            }
        ));
        // A loaded bundle has no window context to point at.
        let mut loaded = open();
        loaded.apply(Event::Load).unwrap();
        loaded.apply(Event::LoadFinished(saved_file())).unwrap();
        assert_eq!(loaded.apply(Event::Point), Err(Error::ReadOnly));
        assert_eq!(loaded.apply(Event::CaptureAgain), Err(Error::ReadOnly));
        // An empty region is no pick.
        sheet.apply(Event::Dismiss).unwrap();
        sheet.apply(Event::Point).unwrap();
        let empty = Pick::Region(egui::Rect::from_min_size(
            egui::pos2(1.0, 1.0),
            egui::Vec2::ZERO,
        ));
        assert_eq!(sheet.apply(Event::Pick(empty)), Err(Error::EmptyRegion));
    }

    #[test]
    fn crop_and_blur_change_the_screenshot_part() {
        let mut sheet = open();
        let shot = id("screenshot");
        sheet
            .apply(Event::SetPart {
                part: shot.clone(),
                on: true,
            })
            .unwrap();
        assert!(matches!(sheet.state(), State::ConfirmingBinary { .. }));
        sheet.apply(Event::ConfirmBinary).unwrap();
        let decoded = |sheet: &Sheet| {
            Image::decode_png(sheet.preview().bundle().part_bytes(&shot).unwrap()).unwrap()
        };
        // The part starts with the crop of the host: the right half.
        let image = decoded(&sheet);
        assert_eq!((image.width(), image.height()), (20, 20));
        assert_eq!(image.rgba()[0], 120);
        let entry = sheet
            .preview()
            .bundle()
            .manifest()
            .part(&shot)
            .unwrap()
            .clone();
        assert_eq!(entry.media_type, PNG_TYPE);
        assert_eq!(entry.consent, Consent::SelectedUnredacted);

        let before = hash(&sheet, "screenshot");
        sheet
            .apply(Event::Blur {
                part: shot.clone(),
                rect: PixelRect::new(20, 0, 12, 12),
            })
            .unwrap();
        assert_ne!(hash(&sheet, "screenshot"), before);
        let blurred = decoded(&sheet);
        // The block holds red values 120 to 186 in steps of 6: the mean is 153.
        assert_eq!(blurred.rgba()[0], 153);
        assert_eq!(blurred.rgba()[11 * 4], 153);
        let entry = sheet
            .preview()
            .bundle()
            .manifest()
            .part(&shot)
            .unwrap()
            .clone();
        assert_eq!(entry.redactions, [(RedactionCategory::Manual, 1)].into());

        sheet
            .apply(Event::Crop {
                part: shot.clone(),
                rect: PixelRect::new(0, 0, 40, 20),
            })
            .unwrap();
        assert_eq!(decoded(&sheet).width(), 40);
        sheet
            .apply(Event::Unblur {
                part: shot.clone(),
                index: 0,
            })
            .unwrap();
        assert_eq!(decoded(&sheet).rgba()[20 * 4], 120);

        let before = sheet.preview().clone();
        let cases = [
            (
                Event::Crop {
                    part: shot.clone(),
                    rect: PixelRect::new(30, 0, 20, 20),
                },
                Error::OutsideImage(shot.clone()),
            ),
            (
                Event::Blur {
                    part: shot.clone(),
                    rect: PixelRect::new(0, 0, 0, 5),
                },
                Error::EmptyRegion,
            ),
            (
                Event::Blur {
                    part: id("logs"),
                    rect: PixelRect::new(0, 0, 5, 5),
                },
                Error::NotImage(id("logs")),
            ),
            (
                Event::Unblur {
                    part: shot.clone(),
                    index: 0,
                },
                Error::NoSuchBlur(shot.clone()),
            ),
            (
                Event::Redact {
                    part: shot,
                    text: "x".into(),
                },
                Error::BinaryPart(id("screenshot")),
            ),
        ];
        for (event, error) in cases {
            assert_eq!(sheet.apply(event), Err(error));
            assert_eq!(*sheet.preview(), before);
        }
    }

    #[test]
    fn a_loaded_screenshot_decodes_for_the_preview() {
        let mut sheet = open();
        sheet
            .apply(Event::SetPart {
                part: id("screenshot"),
                on: true,
            })
            .unwrap();
        sheet.apply(Event::ConfirmBinary).unwrap();
        let Some(Effect::Save { bytes, .. }) = sheet.apply(Event::Save).unwrap() else {
            panic!("expected a save");
        };
        let mut loaded = open();
        loaded.apply(Event::Load).unwrap();
        loaded.apply(Event::LoadFinished(bytes)).unwrap();
        let image = loaded.preview().image(&id("screenshot")).unwrap();
        assert_eq!((image.width(), image.height()), (20, 20));
    }

    #[test]
    fn preview_bytes_are_the_saved_file() {
        let mut sheet = open();
        sheet
            .apply(Event::EditText("see /Users/alice/x".into()))
            .unwrap();
        sheet
            .apply(Event::SetPart {
                part: id("logs"),
                on: true,
            })
            .unwrap();
        let preview = sheet.preview().bytes().to_vec();
        let Some(Effect::Save { bytes, file_name }) = sheet.apply(Event::Save).unwrap() else {
            panic!("expected a save effect");
        };
        assert_eq!(bytes, preview);
        assert_eq!(
            file_name,
            "bug-report-00000000-0000-0000-0000-000000000007.pinpoint"
        );
        assert_eq!(Bundle::decode(&bytes).unwrap(), *sheet.preview().bundle());
        assert_eq!(part_text(&sheet, TEXT_PART), "see [home]/x");
    }

    #[test]
    fn each_edit_changes_part_hash() {
        let mut sheet = open();
        let text = hash(&sheet, TEXT_PART);
        sheet.apply(Event::EditText("one".into())).unwrap();
        assert_ne!(hash(&sheet, TEXT_PART), text);

        let pointer = hash(&sheet, POINTER_PART);
        sheet
            .apply(Event::Redact {
                part: id(POINTER_PART),
                text: "F1".into(),
            })
            .unwrap();
        assert_ne!(hash(&sheet, POINTER_PART), pointer);
        assert_eq!(
            part_text(&sheet, POINTER_PART),
            "#/findings/[redacted]?q=[domain]"
        );

        let pointer = hash(&sheet, POINTER_PART);
        sheet
            .apply(Event::SetPart {
                part: id("domain"),
                on: true,
            })
            .unwrap();
        assert_ne!(hash(&sheet, POINTER_PART), pointer);
        assert_eq!(
            part_text(&sheet, POINTER_PART),
            "#/findings/[redacted]?q=example.com"
        );

        let kind = sheet.preview().bytes().to_vec();
        sheet.apply(Event::ChooseKind(KindId::new("idea"))).unwrap();
        assert_ne!(sheet.preview().bytes(), kind);
    }

    #[test]
    fn optional_parts_are_off_by_default() {
        let sheet = open();
        assert_eq!(part_ids(&sheet), [TEXT_PART, POINTER_PART, "versions"]);
        let manifest = sheet.preview().bundle().manifest();
        assert!(
            manifest
                .parts
                .iter()
                .all(|entry| entry.consent == Consent::Required)
        );
        assert_eq!(
            manifest.metadata.get("rule_id").map(String::as_str),
            Some("R1")
        );
        assert_eq!(manifest.kind.as_str(), "app_bug");
    }

    #[test]
    fn optional_text_part_is_redacted() {
        let mut sheet = open();
        sheet
            .apply(Event::SetPart {
                part: id("logs"),
                on: true,
            })
            .unwrap();
        assert_eq!(part_text(&sheet, "logs"), "read [home]/x.db for [domain]");
        let entry = sheet
            .preview()
            .bundle()
            .manifest()
            .part(&id("logs"))
            .unwrap()
            .clone();
        assert_eq!(entry.consent, Consent::Selected);
        assert_eq!(
            entry.redactions,
            [
                (RedactionCategory::HomePath, 1),
                (RedactionCategory::Domain, 1)
            ]
            .into()
        );
        assert_eq!(sheet.preview().marks(&id("logs")), [5..11, 21..29]);
        sheet
            .apply(Event::SetPart {
                part: id("logs"),
                on: false,
            })
            .unwrap();
        assert!(!part_ids(&sheet).contains(&"logs".to_owned()));
    }

    #[test]
    fn binary_part_needs_confirmation() {
        let mut sheet = open();
        let audit = id("audit");
        let select = Event::SetPart {
            part: audit.clone(),
            on: true,
        };
        sheet.apply(select.clone()).unwrap();
        assert!(matches!(sheet.state(), State::ConfirmingBinary { part } if *part == audit));
        assert!(!part_ids(&sheet).contains(&"audit".to_owned()));
        sheet.apply(Event::CancelBinary).unwrap();
        assert!(!part_ids(&sheet).contains(&"audit".to_owned()));

        sheet.apply(select).unwrap();
        sheet.apply(Event::ConfirmBinary).unwrap();
        let entry = sheet
            .preview()
            .bundle()
            .manifest()
            .part(&audit)
            .unwrap()
            .clone();
        assert_eq!(entry.consent, Consent::SelectedUnredacted);
        assert_eq!(
            sheet.preview().bundle().part_bytes(&audit),
            Some(&[0, 1, 2, 3][..])
        );

        sheet
            .apply(Event::SetPart {
                part: audit,
                on: false,
            })
            .unwrap();
        assert!(matches!(sheet.state(), State::Editing));
        assert!(!part_ids(&sheet).contains(&"audit".to_owned()));
    }

    #[test]
    fn edit_refusals() {
        let mut sheet = open();
        let before = sheet.preview().clone();
        let cases = [
            (
                Event::SetPart {
                    part: id("versions"),
                    on: false,
                },
                Error::RequiredPart(id("versions")),
            ),
            (
                Event::SetPart {
                    part: id(TEXT_PART),
                    on: false,
                },
                Error::RequiredPart(id(TEXT_PART)),
            ),
            (
                Event::SetPart {
                    part: id("nope"),
                    on: true,
                },
                Error::UnknownPart(id("nope")),
            ),
            (
                Event::ChooseKind(KindId::new("nope")),
                Error::UnknownKind(KindId::new("nope")),
            ),
            (
                Event::Redact {
                    part: id(POINTER_PART),
                    text: String::new(),
                },
                Error::EmptyRedaction,
            ),
            (
                Event::Redact {
                    part: id(POINTER_PART),
                    text: "[domain]".into(),
                },
                Error::RedactionNotFound(id(POINTER_PART)),
            ),
            (
                Event::Redact {
                    part: id("audit"),
                    text: "x".into(),
                },
                Error::BinaryPart(id("audit")),
            ),
            (
                Event::Unredact {
                    part: id(POINTER_PART),
                    text: "F1".into(),
                },
                Error::NoSuchRedaction(id(POINTER_PART)),
            ),
        ];
        for (event, error) in cases {
            assert_eq!(sheet.apply(event), Err(error));
            assert_eq!(*sheet.preview(), before);
        }
    }

    #[test]
    fn oversized_draft_keeps_its_parts_until_the_user_removes_them() {
        let mut host = TestHost::new();
        host.parts.push(CandidatePart {
            id: id("extra"),
            title: "Attachment".into(),
            media_type: "application/octet-stream".into(),
            default: PartDefault::Off,
            domain: false,
            content: PartContent::Binary {
                summary: "Attachment".into(),
                bytes: vec![0; UPLOAD_LIMIT as usize],
            },
        });
        let mut sheet = host.open();
        sheet
            .apply(Event::SetPart {
                part: id("extra"),
                on: true,
            })
            .unwrap();
        sheet.apply(Event::ConfirmBinary).unwrap();
        assert_eq!(sheet.apply(submit()), Err(Error::TooLarge));
        assert!(matches!(sheet.state(), State::Editing));
        assert!(
            sheet
                .preview()
                .bundle()
                .manifest()
                .part(&id("extra"))
                .is_some()
        );
        sheet
            .apply(Event::SetPart {
                part: id("extra"),
                on: false,
            })
            .unwrap();
        assert!(matches!(
            sheet.apply(submit()),
            Ok(Some(Effect::Submit { .. }))
        ));
    }

    #[test]
    fn load_restores_preview() {
        let bytes = saved_file();
        let mut sheet = open();
        sheet.apply(Event::Load).unwrap();
        sheet.apply(Event::LoadFinished(bytes.clone())).unwrap();
        assert!(matches!(sheet.state(), State::Editing));
        assert!(matches!(sheet.content(), Content::Loaded(_)));
        assert_eq!(sheet.preview().bytes(), bytes);
        assert_eq!(part_text(&sheet, POINTER_PART), "#/findings/F1?q=[domain]");
        assert_eq!(
            sheet.preview().marks(&id(POINTER_PART)),
            [Range { start: 16, end: 24 }]
        );
        assert_eq!(
            sheet.apply(Event::EditText("x".into())),
            Err(Error::ReadOnly)
        );
        let Some(Effect::Save { bytes: again, .. }) = sheet.apply(Event::Save).unwrap() else {
            panic!("expected a save effect");
        };
        assert_eq!(again, bytes);
    }

    #[test]
    fn changed_file_fails_load() {
        let mut bytes = saved_file();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let mut sheet = open();
        let before = sheet.preview().clone();
        sheet.apply(Event::Load).unwrap();
        sheet.apply(Event::LoadFinished(bytes)).unwrap();
        assert!(matches!(
            sheet.state(),
            State::LoadRefused {
                error: pinpoint_types::Error::PartHash(part)
            } if part.as_str() == "versions"
        ));
        assert_eq!(*sheet.preview(), before);
        sheet.apply(Event::Dismiss).unwrap();
        assert!(matches!(sheet.content(), Content::Draft(_)));
    }

    #[test]
    fn open_refusals() {
        let report_id = ReportId::from_uuid(Uuid::from_u128(1));
        let refusal = |parts| {
            let host = TestHost {
                parts,
                ..TestHost::new()
            };
            Sheet::open(&host, report_id).unwrap_err()
        };
        let logs = text_candidate("logs", PartDefault::Off, "x", false);
        let text = text_candidate(TEXT_PART, PartDefault::Off, "x", false);
        assert_eq!(refusal(vec![text]), Error::ReservedPart(id(TEXT_PART)));
        assert_eq!(
            refusal(vec![logs.clone(), logs]),
            Error::DuplicatePart(id("logs"))
        );
        let mut audit = TestHost::new().parts.pop().unwrap();
        audit.default = PartDefault::Required;
        assert_eq!(refusal(vec![audit]), Error::RequiredBinary(id("audit")));

        let host = TestHost {
            kinds: Vec::new(),
            ..TestHost::new()
        };
        assert_eq!(Sheet::open(&host, report_id).unwrap_err(), Error::NoKinds);
    }
}
