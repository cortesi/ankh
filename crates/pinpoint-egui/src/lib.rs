//! The bug report sheet of `pinpoint`.
//!
//! A product implements [`ReportHost`] to give the sheet its captured context:
//! the candidate parts, the kinds, the pointer, the redaction context, the
//! account line, and the metadata map. [`Sheet::open`] reads the capture once.
//!
//! [`Sheet`] is a pure state machine. Each [`Event`] goes through
//! [`Sheet::apply`]. Each edit builds the bundle again, so [`Sheet::preview`]
//! always holds the bytes of the current bundle. A save or a load is an
//! [`Effect`] that the host runs. The host applies the result as an event.
//!
//! [`show`] draws the sheet with plain `egui` in a `Ui` that the host gives,
//! and returns the effects of the frame. In point mode the sheet hides, and
//! [`show_point`] draws the overlay of point mode over the window: it dims the
//! window, outlines the [`Target`] under the pointer, and turns a click or a
//! drag into a [`Pick`]. The host captures the context of a pick again, such
//! as the item excerpt and the screenshot, and applies it as a [`Recapture`].
//! Each interactive widget has a stable ID salt from [`ids`]. On a native
//! target, [`native`] runs the file I/O of an effect.
//!
//! A product can offer a [`DraftAssistant`], such as an agent, through
//! [`ReportHost::draft_assistant`]. After the person confirms the agent
//! notice, the sheet asks the host to run each turn as an [`Effect::Ask`]. The
//! assistant returns only a message and a [`Proposal`], so it cannot select a
//! part or submit.

mod assistant;
mod draft;
mod error;
mod host;
pub mod ids;
mod image;
mod machine;
#[cfg(not(target_arch = "wasm32"))]
pub mod native;
mod outbox;
mod overlay;
mod point;
mod queue;
mod reports;
#[cfg(test)]
mod test_host;
mod view;

pub use assistant::{
    AssistantOffer, Conversation, DraftAssistant, Proposal, Reply, ScriptedAssistant,
    TranscriptEntry, Turn,
};
pub use draft::{Draft, POINTER_PART, PartAccess, Preview, TEXT_PART};
pub use error::Error;
pub use host::{CandidatePart, Kind, PartContent, PartDefault, ReportHost, SubmitAccount};
pub use image::{Image, ImageEdits, ImageWarning, PNG_TYPE, PixelRect, Rendered, Screenshot};
pub use machine::{Assistant, Content, Effect, Event, FILE_EXTENSION, Operation, Sheet, State};
pub use outbox::{
    CredentialSource, DeviceCredential, Outbox, OutboxError, QueueStore, Submission, Transport,
    Upload, UploadOutcome,
};
pub use overlay::{Hover, PointOutput, show_point};
pub use point::{Pick, Recapture, Target, TargetSource, target_at};
pub use queue::{
    Binding, Entry, EntryState, PauseReason, Queue, QueueError, QueueEvent, transition,
};
pub use reports::{ReportAction, show_reports};
pub use view::{SheetOutput, SheetWidget, show};
