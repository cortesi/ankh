//! The error type of `pinpoint-egui`.

use pinpoint_types::{KindId, PartId};
use thiserror::Error;

/// A refusal to open the sheet, or to apply an event to it.
///
/// A refused event leaves the sheet unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    /// The product gave no kind.
    #[error("the product gave no kind of bug report")]
    NoKinds,
    /// A candidate part uses an ID that the sheet reserves for its own parts.
    #[error("part ID {0} is reserved for the sheet")]
    ReservedPart(PartId),
    /// Two candidate parts have the same ID.
    #[error("two candidate parts have the ID {0}")]
    DuplicatePart(PartId),
    /// A binary part is required. Each binary part needs a separate
    /// confirmation, so it is always optional.
    #[error("binary part {0} cannot be required")]
    RequiredBinary(PartId),
    /// The sheet is closed.
    #[error("the sheet is closed")]
    Closed,
    /// The person submitted the bundle, so the sheet accepts only a close.
    #[error("the bug report was submitted")]
    Submitted,
    /// The encoded bundle is too large. Edits and export remain available.
    #[error("the encoded bug report exceeds 8 MiB")]
    TooLarge,
    /// A save, a load, or a capture runs.
    #[error("a save, a load, or a capture runs")]
    Busy,
    /// The sheet is in point mode, which accepts only a pick, a cancel, and a
    /// close.
    #[error("the sheet is in point mode")]
    Pointing,
    /// The sheet is not in point mode.
    #[error("the sheet is not in point mode")]
    NotPointing,
    /// The sheet waits for the confirmation of a binary part.
    #[error("the sheet waits for the confirmation of a binary part")]
    Confirming,
    /// No binary part waits for a confirmation.
    #[error("no binary part waits for a confirmation")]
    NotConfirming,
    /// An I/O result arrived without its save, load, or capture.
    #[error("no save, load, or capture waits for this result")]
    NoOperation,
    /// A failure notice waits for the person to dismiss it.
    #[error("dismiss the failure notice first")]
    Unacknowledged,
    /// The sheet shows no notice to dismiss.
    #[error("the sheet shows no notice")]
    NothingToDismiss,
    /// The sheet shows a loaded bundle, which the person cannot edit.
    #[error("a loaded bug report cannot be edited")]
    ReadOnly,
    /// The kind is not a kind of the product.
    #[error("unknown kind {0}")]
    UnknownKind(KindId),
    /// The part is not a part of the bug report.
    #[error("unknown part {0}")]
    UnknownPart(PartId),
    /// The part is a required part, which is always in the bundle.
    #[error("part {0} is required")]
    RequiredPart(PartId),
    /// The part is a binary part, to which redaction does not apply.
    #[error("redaction does not apply to binary part {0}")]
    BinaryPart(PartId),
    /// The text of a manual redaction is empty.
    #[error("a manual redaction needs text")]
    EmptyRedaction,
    /// The text of a manual redaction does not occur in the part.
    #[error("the text does not occur in part {0}")]
    RedactionNotFound(PartId),
    /// The part is not a screenshot, so it has no crop and no blur.
    #[error("part {0} is not a screenshot")]
    NotImage(PartId),
    /// A region holds no pixel.
    #[error("the region is empty")]
    EmptyRegion,
    /// A region is not inside the image of a screenshot part.
    #[error("the region is not inside the image of part {0}")]
    OutsideImage(PartId),
    /// A screenshot part has no blur with this index.
    #[error("part {0} has no such blur")]
    NoSuchBlur(PartId),
    /// The bytes are not an 8-bit RGBA image.
    #[error("the bytes are not an 8-bit RGBA image")]
    BadImage,
    /// The product offers no draft assistant that can start.
    #[error("the product offers no draft assistant")]
    NoAssistant,
    /// The sheet shows the agent notice, which accepts only a confirm, a
    /// cancel, and a close.
    #[error("confirm or cancel the agent notice first")]
    AgentNotice,
    /// The person talks with the draft assistant, so the draft does not
    /// accept an edit.
    #[error("leave the conversation with the agent first")]
    Talking,
    /// The draft assistant runs a turn.
    #[error("the agent runs a turn")]
    AgentWorking,
    /// The sheet is not in the conversation with the draft assistant.
    #[error("the sheet is not in the conversation with the agent")]
    NotTalking,
    /// The draft assistant runs no turn to stop.
    #[error("the agent runs no turn")]
    NoTurn,
    /// A message to the draft assistant is empty.
    #[error("a message to the agent needs text")]
    EmptyMessage,
    /// The draft assistant proposed no text.
    #[error("the agent proposed no text")]
    NoProposal,
    /// The part has no manual redaction of this text.
    #[error("part {0} has no manual redaction of this text")]
    NoSuchRedaction(PartId),
}
