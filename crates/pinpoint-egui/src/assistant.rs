//! The draft assistant: an optional agent of the product that talks a bug
//! report through with the person, and proposes its text and its kind.
//!
//! The assistant sees only a [`Turn`], and returns only a [`Reply`]: a message
//! for the transcript and an optional [`Proposal`]. It gets no handle to the
//! sheet, and the sheet makes no event from a reply other than
//! [`Event::AgentReplied`](crate::Event::AgentReplied), which changes only the
//! transcript. So an assistant cannot select a part, change a consent record,
//! put text into the draft, save, or submit. Only the person moves a proposal
//! into the draft, with "Use this text".

use std::collections::VecDeque;

use pinpoint_types::KindId;

use crate::host::Kind;

/// Whether the product offers a draft assistant, as the sheet shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AssistantOffer {
    /// The product has no draft assistant. The sheet shows no agent path.
    #[default]
    Absent,
    /// The product has a draft assistant, but cannot start it now, such as
    /// without a model connection. The reason is one sentence, such as
    /// `Connect a model to talk it through with the agent.`
    Unavailable(String),
    /// The product can start its draft assistant.
    Offered {
        /// The model of the assistant, such as `chatgpt:gpt-6.2-sol`. The
        /// notice names it, and the bundle records it as the author when the
        /// person uses a proposal.
        model: String,
    },
}

/// One message of the person to the draft assistant, with the state of the
/// draft that the assistant can read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Turn {
    /// The message of the person, such as a description of the problem or a
    /// limit, such as "do not name the site".
    pub message: String,
    /// The text of the draft, before redaction. It is empty until the person
    /// types or uses a proposal.
    pub text: String,
    /// The kinds of the product. A proposal names one of them, or none.
    pub kinds: Vec<Kind>,
    /// Whether this turn starts the conversation. The product starts its
    /// assistant at the first turn, and keeps it for the later turns.
    pub first: bool,
}

/// The reply of a draft assistant to one turn. It is the whole output of an
/// assistant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The message of the assistant to the person, for the transcript.
    pub message: String,
    /// The proposed text and kind, if the assistant proposes a text in this
    /// reply.
    pub proposal: Option<Proposal>,
}

/// The text and the kind that a draft assistant proposes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// The proposed text.
    pub text: String,
    /// The proposed kind, if the assistant proposes one. The sheet ignores a
    /// kind that is not a kind of the product.
    pub kind: Option<KindId>,
}

/// A draft assistant that the host runs for the sheet.
///
/// The sheet asks for a turn with [`Effect::Ask`](crate::Effect::Ask), and
/// stops a turn with [`Effect::StopAgent`](crate::Effect::StopAgent). The
/// host gives each effect to its assistant, polls the assistant on each frame,
/// and applies each result to the sheet with [`Event::from`]. No method blocks:
/// the assistant runs a turn on a thread or a task of its own.
///
/// The methods take no handle to the sheet, and a [`Reply`] holds only text
/// and a kind. So the type system keeps the assistant out of the parts, the
/// consent records, the save, and the submit.
pub trait DraftAssistant {
    /// Starts a turn, and returns at once. The reply arrives through
    /// [`DraftAssistant::poll`].
    fn ask(&mut self, turn: Turn);

    /// Stops the current turn. After a stop, [`DraftAssistant::poll`] returns
    /// no result of the stopped turn.
    fn stop(&mut self);

    /// Returns the result of the current turn when it is ready, and `None`
    /// while it runs or when no turn runs. A failure is one sentence for the
    /// transcript.
    fn poll(&mut self) -> Option<Result<Reply, String>>;
}

/// The conversation of the person and the draft assistant in one sheet.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Conversation {
    /// The entries, in order.
    entries: Vec<TranscriptEntry>,
    /// The last proposal of the assistant.
    proposal: Option<Proposal>,
}

/// One entry of the transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptEntry {
    /// A message of the person.
    Person(String),
    /// A message of the assistant.
    Agent(String),
    /// A turn failed, with its reason.
    Failed(String),
    /// The person stopped a turn.
    Stopped,
}

impl Conversation {
    /// Returns the entries of the transcript, in order.
    pub fn entries(&self) -> &[TranscriptEntry] {
        &self.entries
    }

    /// Returns the last proposal of the assistant.
    pub const fn proposal(&self) -> Option<&Proposal> {
        self.proposal.as_ref()
    }

    /// Returns whether the person sent a message.
    pub(crate) fn started(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| matches!(entry, TranscriptEntry::Person(_)))
    }

    /// Adds an entry.
    pub(crate) fn push(&mut self, entry: TranscriptEntry) {
        self.entries.push(entry);
    }

    /// Adds a reply. A reply without a proposal keeps the last proposal. The
    /// caller removes a kind that is not a kind of the product.
    pub(crate) fn reply(&mut self, reply: Reply) {
        self.entries.push(TranscriptEntry::Agent(reply.message));
        if let Some(proposal) = reply.proposal {
            self.proposal = Some(proposal);
        }
    }
}

/// A draft assistant that replies with a fixed list of results, in order, for
/// tests and gallery scenes. Each turn takes the next result, and the result
/// is ready at the next poll. When the list is empty, a turn runs until the
/// person stops it, so a scene can show a working agent.
#[derive(Debug, Clone, Default)]
pub struct ScriptedAssistant {
    /// The results of the later turns, in order.
    script: VecDeque<Result<Reply, String>>,
    /// The result of the current turn, until a poll takes it.
    ready: Option<Result<Reply, String>>,
    /// The turns that the assistant received, in order.
    turns: Vec<Turn>,
}

impl ScriptedAssistant {
    /// Returns an assistant that gives these results, in order.
    pub fn new(script: impl IntoIterator<Item = Result<Reply, String>>) -> Self {
        Self {
            script: script.into_iter().collect(),
            ready: None,
            turns: Vec::new(),
        }
    }

    /// Returns the turns that the assistant received, in order.
    pub fn turns(&self) -> &[Turn] {
        &self.turns
    }
}

impl DraftAssistant for ScriptedAssistant {
    fn ask(&mut self, turn: Turn) {
        self.turns.push(turn);
        self.ready = self.script.pop_front();
    }

    fn stop(&mut self) {
        self.ready = None;
    }

    fn poll(&mut self) -> Option<Result<Reply, String>> {
        self.ready.take()
    }
}
