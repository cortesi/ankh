//! The stable ID salts of the interactive widgets of the sheet.
//!
//! Each widget of the sheet uses its salt as its `egui` ID salt, and
//! [`SheetOutput`](crate::SheetOutput) names each widget by its salt. A host can
//! record the salts for its tests and for point mode.

use pinpoint_types::{PartId, ReportId};

/// The kind choice.
pub const KIND: &str = "pinpoint.sheet.kind";
/// The text field.
pub const TEXT: &str = "pinpoint.sheet.text";
/// The confirmation that a binary part goes out without redaction.
pub const CONFIRM_BINARY: &str = "pinpoint.sheet.confirm_binary";
/// The refusal of the confirmation of a binary part.
pub const CANCEL_BINARY: &str = "pinpoint.sheet.cancel_binary";
/// The dismissal of a notice.
pub const DISMISS: &str = "pinpoint.sheet.dismiss";
/// The save of the bundle as a file.
pub const SAVE: &str = "pinpoint.sheet.save";
/// The load of a file.
pub const LOAD: &str = "pinpoint.sheet.load";
/// The start of point mode.
pub const POINT: &str = "pinpoint.sheet.point";
/// Review confirmation for this exact preview.
pub const REVIEW: &str = "pinpoint.sheet.review";
/// The submit of the bundle.
pub const SUBMIT: &str = "pinpoint.sheet.submit";
/// The button that opens the agent path.
pub const TALK: &str = "pinpoint.sheet.talk";
/// The confirmation of the agent notice.
pub const AGENT_CONFIRM: &str = "pinpoint.agent.confirm";
/// The cancel of the agent notice.
pub const AGENT_CANCEL: &str = "pinpoint.agent.cancel";
/// The transcript of the conversation with the agent.
pub const AGENT_TRANSCRIPT: &str = "pinpoint.agent.transcript";
/// The proposed text of the agent.
pub const AGENT_PROPOSAL: &str = "pinpoint.agent.proposal";
/// The use of the proposed text.
pub const AGENT_USE: &str = "pinpoint.agent.use";
/// The message field of the person.
pub const AGENT_INPUT: &str = "pinpoint.agent.input";
/// The send of a message to the agent.
pub const AGENT_SEND: &str = "pinpoint.agent.send";
/// The stop of the turn of the agent.
pub const AGENT_STOP: &str = "pinpoint.agent.stop";
/// The return from the agent path to the form.
pub const AGENT_LEAVE: &str = "pinpoint.agent.leave";
/// The retry of the uploads of the offline queue.
pub const RETRY: &str = "pinpoint.reports.retry";
/// The overlay of point mode, which covers the window.
pub const POINT_OVERLAY: &str = "pinpoint.point.overlay";
/// The banner of point mode, which holds its cancel button.
pub const POINT_BANNER: &str = "pinpoint.point.banner";
/// The cancel button of point mode.
pub const POINT_CANCEL: &str = "pinpoint.point.cancel";

/// Returns the salt of the image editor of a screenshot part.
pub fn image(part: &PartId) -> String {
    format!("pinpoint.sheet.image.{part}")
}

/// Returns the salt of the crop tool of a screenshot part.
pub fn crop_tool(part: &PartId) -> String {
    format!("pinpoint.sheet.crop.{part}")
}

/// Returns the salt of the blur tool of a screenshot part.
pub fn blur_tool(part: &PartId) -> String {
    format!("pinpoint.sheet.blur.{part}")
}

/// Returns the salt of the crop of a screenshot part to the whole image.
pub fn whole_image(part: &PartId) -> String {
    format!("pinpoint.sheet.whole.{part}")
}

/// Returns the salt of the removal of one blur of a screenshot part.
pub fn unblur(part: &PartId, index: usize) -> String {
    format!("pinpoint.sheet.unblur.{part}.{index}")
}

/// Returns the salt of the checkbox of an optional part.
pub fn part_checkbox(part: &PartId) -> String {
    format!("pinpoint.sheet.part.{part}")
}

/// Returns the salt of the preview of a part.
pub fn preview(part: &PartId) -> String {
    format!("pinpoint.sheet.preview.{part}")
}

/// Returns the salt of the manual redaction of the selected text of a part.
pub fn redact(part: &PartId) -> String {
    format!("pinpoint.sheet.redact.{part}")
}

/// Returns the salt of the removal of one manual redaction of a part.
pub fn unredact(part: &PartId, index: usize) -> String {
    format!("pinpoint.sheet.unredact.{part}.{index}")
}

/// Returns the salt of the deletion of a queued bug report.
pub fn delete_report(report_id: ReportId) -> String {
    format!("pinpoint.reports.delete.{report_id}")
}

/// Returns the salt of the confirmation of a paused bug report.
pub fn confirm_report(report_id: ReportId) -> String {
    format!("pinpoint.reports.confirm.{report_id}")
}
