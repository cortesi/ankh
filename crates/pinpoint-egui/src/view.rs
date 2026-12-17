//! The bug report sheet, drawn with plain `egui`.
//!
//! The host places the sheet in its own sheet frame and gives the `Ui`.
//! [`show`] draws the sheet from the state of a [`Sheet`], applies each event
//! of the person, and returns the effects for the host to run.

use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    mem,
    ops::Range,
    sync::Arc,
};

use egui::{
    Checkbox, Color32, ComboBox, CornerRadius, FontId, Galley, Id, Rect, Response, RichText,
    ScrollArea, Sense, Stroke, StrokeKind, TextBuffer, TextEdit, TextFormat, TextStyle,
    TextureHandle, TextureOptions, Ui, pos2, text::LayoutJob, vec2,
};
use pinpoint_types::{Consent, PartEntry, PartId, RedactionCategory, api::UPLOAD_LIMIT};

use crate::{
    assistant::{Conversation, TranscriptEntry},
    draft::{Draft, POINTER_PART, PartAccess, Preview, TEXT_PART},
    error::Error,
    host::{CandidatePart, PartContent, ReportHost, SubmitAccount},
    ids,
    image::{Image, ImageEdits, PixelRect, Rendered, Screenshot},
    machine::{Assistant, Content, Effect, Event, Operation, Sheet, State},
};

/// The greatest width of the image of a screenshot part, in points.
const IMAGE_WIDTH: f32 = 560.0;

/// The greatest height of the preview of one part, in points. A longer preview
/// scrolls.
const PREVIEW_HEIGHT: f32 = 160.0;

/// The result of one frame of the sheet.
#[derive(Debug, Default)]
pub struct SheetOutput {
    /// The effects for the host to run, in order.
    pub effects: Vec<Effect>,
    /// The events that the sheet refused. The widgets of the sheet send only
    /// valid events, so a refusal shows a defect or a race with the host.
    pub refusals: Vec<Error>,
    /// The interactive widgets of the frame.
    pub widgets: Vec<SheetWidget>,
}

/// One interactive widget of the sheet.
#[derive(Debug)]
pub struct SheetWidget {
    /// The stable ID salt of the widget. [`ids`] lists the salts.
    pub salt: String,
    /// The label of the widget.
    pub label: String,
    /// The response of the widget in this frame.
    pub response: Response,
}

/// Draws the sheet, and applies the events of the person.
///
/// The sheet reads the account line from `host` on each frame, so a loaded
/// file shows the current account.
pub fn show(ui: &mut Ui, sheet: &mut Sheet, host: &dyn ReportHost) -> SheetOutput {
    let mut frame = Frame::default();
    draw(ui, sheet, host, &mut frame);
    let mut output = SheetOutput {
        widgets: frame.widgets,
        ..SheetOutput::default()
    };
    for event in frame.events {
        match sheet.apply(event) {
            Ok(Some(effect)) => output.effects.push(effect),
            Ok(None) => {}
            Err(error) => output.refusals.push(error),
        }
    }
    output
}

/// The events and the widgets of one frame.
#[derive(Default)]
struct Frame {
    /// The events of the person, in order.
    events: Vec<Event>,
    /// The interactive widgets.
    widgets: Vec<SheetWidget>,
}

impl Frame {
    /// Records a widget, and returns its response.
    fn track(
        &mut self,
        salt: impl Into<String>,
        label: impl Into<String>,
        response: Response,
    ) -> Response {
        self.widgets.push(SheetWidget {
            salt: salt.into(),
            label: label.into(),
            response: response.clone(),
        });
        response
    }

    /// Adds a button with a stable salt, and returns whether the person
    /// clicked it.
    fn button(&mut self, ui: &mut Ui, salt: &str, label: &str, enabled: bool) -> bool {
        let response = ui
            .push_id(salt, |ui| ui.add_enabled(enabled, egui::Button::new(label)))
            .inner;
        self.track(salt, label, response).clicked()
    }
}

/// Draws the sheet.
fn draw(ui: &mut Ui, sheet: &mut Sheet, host: &dyn ReportHost, frame: &mut Frame) {
    let editable = matches!(sheet.state(), State::Editing | State::Saved);
    if matches!(
        sheet.state(),
        State::AgentNotice | State::Talking | State::AgentWorking
    ) {
        agent_panel(ui, sheet, frame);
        ui.separator();
    }
    match sheet.content() {
        Content::Draft(draft) => draw_draft(ui, sheet, draft, editable, frame),
        Content::Loaded(preview) => draw_loaded(ui, sheet, preview, frame),
    }
    ui.separator();
    let account = host.account();
    account_line(ui, &account);
    notice(ui, sheet.state(), frame);
    let ready = review(
        ui,
        sheet,
        editable && matches!(&account, SubmitAccount::SignedIn(_)),
        frame,
    );
    ui.horizontal(|ui| {
        if frame.button(ui, ids::SAVE, "Save as file", editable) {
            frame.events.push(Event::Save);
        }
        if frame.button(ui, ids::LOAD, "Load file", editable) {
            frame.events.push(Event::Load);
        }
        let draft = matches!(sheet.content(), Content::Draft(_));
        if frame.button(ui, ids::POINT, "Point at the bug", editable && draft) {
            frame.events.push(Event::Point);
        }
        talk_button(ui, sheet, editable && draft, frame);
        let signed_in = match &account {
            SubmitAccount::SignedIn(account) => Some(account),
            SubmitAccount::SignedOut | SubmitAccount::Unavailable(_) => None,
        };
        let submit = ui
            .push_id(ids::SUBMIT, |ui| {
                ui.add_enabled(
                    ready && frame.events.is_empty(),
                    egui::Button::new("Submit"),
                )
                .on_disabled_hover_text(match &account {
                    SubmitAccount::SignedIn(_) => "Review the current report first.".to_owned(),
                    SubmitAccount::SignedOut => {
                        "Sign in to submit. You can save the bug report as a file.".to_owned()
                    }
                    SubmitAccount::Unavailable(reason) => {
                        format!("{reason} You can save the bug report as a file.")
                    }
                })
            })
            .inner;
        if frame.track(ids::SUBMIT, "Submit", submit).clicked()
            && let Some(account) = signed_in
        {
            frame.events.push(Event::Submit {
                account: account.clone(),
            });
        }
    });
}

/// Bind the review to the exact parts and text shown in the preview.
fn review(ui: &mut Ui, sheet: &mut Sheet, enabled: bool, frame: &mut Frame) -> bool {
    let size = sheet.preview().bytes().len() as u64;
    ui.label(format!("Report size {size} bytes · 8 MiB limit"));
    if size > UPLOAD_LIMIT {
        sheet.reviewed = None;
        ui.label(
            "Too large to send. Crop the screenshot, remove attachments or save a local copy.",
        );
        return false;
    }
    if !enabled {
        sheet.reviewed = None;
        return false;
    }
    let hash = sheet.preview().bundle().manifest_sha256();
    let mut checked = sheet.reviewed.as_ref() == Some(&hash);
    let label = "I reviewed this report";
    let response = ui
        .push_id(ids::REVIEW, |ui| ui.checkbox(&mut checked, label))
        .inner;
    frame.track(ids::REVIEW, label, response);
    sheet.reviewed = checked.then_some(hash);
    checked
}

/// The label of the button that opens the agent path.
const TALK_LABEL: &str = "Talk it through with the agent";

/// Draws the button that opens the agent path, if the product has a draft
/// assistant. An unavailable assistant shows its reason.
fn talk_button(ui: &mut Ui, sheet: &Sheet, enabled: bool, frame: &mut Frame) {
    let reason = match sheet.assistant() {
        Assistant::Absent => return,
        Assistant::Unavailable(reason) => Some(reason.as_str()),
        Assistant::Offered { .. } => None,
    };
    let response = ui
        .push_id(ids::TALK, |ui| {
            ui.add_enabled(enabled && reason.is_none(), egui::Button::new(TALK_LABEL))
                .on_disabled_hover_text(reason.unwrap_or("Review the current report first."))
        })
        .inner;
    if frame.track(ids::TALK, TALK_LABEL, response).clicked() {
        frame.events.push(Event::TalkToAgent);
    }
}

/// Returns the agent notice for the model of the assistant.
fn agent_notice(model: &str) -> String {
    format!(
        "The agent uses your model connection ({model}). The model provider receives the \
         local context of this bug report and the audit records of the job. The conversation \
         costs tokens of your account. The agent only proposes a text: you choose the parts \
         and you submit."
    )
}

/// Draws the agent path: the agent notice, or the conversation with its
/// proposal.
fn agent_panel(ui: &mut Ui, sheet: &Sheet, frame: &mut Frame) {
    ui.heading(TALK_LABEL);
    let Assistant::Offered {
        model,
        conversation,
    } = sheet.assistant()
    else {
        return;
    };
    let Some(conversation) = conversation else {
        ui.label(agent_notice(model));
        ui.horizontal(|ui| {
            if frame.button(ui, ids::AGENT_CONFIRM, "Start the agent", true) {
                frame.events.push(Event::ConfirmAgent);
            }
            if frame.button(ui, ids::AGENT_CANCEL, "Cancel", true) {
                frame.events.push(Event::LeaveAgent);
            }
        });
        return;
    };
    let talking = matches!(sheet.state(), State::Talking);
    transcript(ui, conversation);
    if let Some(proposal) = conversation.proposal() {
        section(ui, "Proposed text");
        if let Some(kind) = &proposal.kind {
            let label = sheet
                .kinds()
                .iter()
                .find(|known| known.id == *kind)
                .map_or_else(|| kind.to_string(), |known| known.label.clone());
            ui.label(format!("Kind: {label}"));
        }
        ScrollArea::vertical()
            .id_salt(ids::AGENT_PROPOSAL)
            .max_height(PREVIEW_HEIGHT)
            .show(ui, |ui| ui.label(&proposal.text));
        if frame.button(ui, ids::AGENT_USE, "Use this text", talking) {
            frame.events.push(Event::UseProposal);
        }
    }
    let input = ui.scope_id().with(ids::AGENT_INPUT);
    let mut message = ui
        .data(|data| data.get_temp::<String>(input))
        .unwrap_or_default();
    let label = ui.label("Message to the agent");
    let response = ui
        .add_enabled(
            talking,
            TextEdit::multiline(&mut message)
                .id_salt(ids::AGENT_INPUT)
                .hint_text(
                    "Describe the problem, or set a limit, such as \"do not name the site\".",
                )
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        )
        .labelled_by(label.id);
    frame.track(ids::AGENT_INPUT, "Message to the agent", response);
    ui.horizontal(|ui| {
        if talking {
            if frame.button(ui, ids::AGENT_SEND, "Send", !message.trim().is_empty()) {
                frame.events.push(Event::AskAgent(mem::take(&mut message)));
            }
        } else {
            ui.label("The agent is working...");
            if frame.button(ui, ids::AGENT_STOP, "Stop", true) {
                frame.events.push(Event::StopAgent);
            }
        }
        if frame.button(ui, ids::AGENT_LEAVE, "Back to the form", talking) {
            frame.events.push(Event::LeaveAgent);
        }
    });
    ui.data_mut(|data| data.insert_temp(input, message));
}

/// Draws the transcript of a conversation.
fn transcript(ui: &mut Ui, conversation: &Conversation) {
    ScrollArea::vertical()
        .id_salt(ids::AGENT_TRANSCRIPT)
        .max_height(PREVIEW_HEIGHT)
        .stick_to_bottom(true)
        .show(ui, |ui| {
            for entry in conversation.entries() {
                match entry {
                    TranscriptEntry::Person(text) => ui.label(format!("You: {text}")),
                    TranscriptEntry::Agent(text) => ui.label(format!("Agent: {text}")),
                    TranscriptEntry::Failed(reason) => {
                        ui.label(RichText::new(format!("The turn failed: {reason}")).italics())
                    }
                    TranscriptEntry::Stopped => {
                        ui.label(RichText::new("You stopped the turn.").italics())
                    }
                };
            }
        });
}

/// Draws a draft: the kind choice, the text field, the pointer, and the parts.
fn draw_draft(ui: &mut Ui, sheet: &Sheet, draft: &Draft, editable: bool, frame: &mut Frame) {
    kind_choice(ui, sheet, draft, editable, frame);
    let mut text = draft.text().to_owned();
    let response = ui.add_enabled(
        editable,
        TextEdit::multiline(&mut text)
            .id_salt(ids::TEXT)
            .hint_text("What went wrong?")
            .desired_width(f32::INFINITY),
    );
    if frame.track(ids::TEXT, "Text", response).changed() {
        frame.events.push(Event::EditText(text));
    }
    let preview = draft.preview();
    section(ui, "Text as sent");
    text_preview(
        ui,
        preview,
        &PartId::new(TEXT_PART),
        Some((draft, editable)),
        frame,
    );
    section(ui, "Pointer");
    text_preview(
        ui,
        preview,
        &PartId::new(POINTER_PART),
        Some((draft, editable)),
        frame,
    );
    section(ui, "Parts");
    for part in draft.parts() {
        candidate(ui, sheet, draft, part, editable, frame);
    }
}

/// Draws the kind choice.
fn kind_choice(ui: &mut Ui, sheet: &Sheet, draft: &Draft, editable: bool, frame: &mut Frame) {
    let current = sheet
        .kinds()
        .iter()
        .find(|kind| kind.id == *draft.kind())
        .map_or_else(|| draft.kind().to_string(), |kind| kind.label.clone());
    let mut chosen = None;
    let response = ui
        .add_enabled_ui(editable, |ui| {
            ComboBox::new(ids::KIND, "Kind")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    for kind in sheet.kinds() {
                        let selected = kind.id == *draft.kind();
                        if ui.selectable_label(selected, &kind.label).clicked() && !selected {
                            chosen = Some(kind.id.clone());
                        }
                    }
                })
                .response
        })
        .inner;
    frame.track(ids::KIND, "Kind", response);
    if let Some(kind) = chosen {
        frame.events.push(Event::ChooseKind(kind));
    }
}

/// Draws one candidate part: its checkbox or its required label, and its
/// preview or its summary.
fn candidate(
    ui: &mut Ui,
    sheet: &Sheet,
    draft: &Draft,
    part: &CandidatePart,
    editable: bool,
    frame: &mut Frame,
) {
    let included = draft.includes(&part.id);
    let confirming =
        matches!(sheet.state(), State::ConfirmingBinary { part: id } if *id == part.id);
    if draft.access(&part.id) == Ok(PartAccess::Required) {
        ui.label(format!("{} (always included)", part.title));
    } else {
        let salt = ids::part_checkbox(&part.id);
        let mut on = included || confirming;
        let response = ui
            .push_id(&salt, |ui| {
                ui.add_enabled(editable, Checkbox::new(&mut on, &part.title))
            })
            .inner;
        if frame.track(salt, part.title.clone(), response).changed() {
            frame.events.push(Event::SetPart {
                part: part.id.clone(),
                on,
            });
        }
    }
    match &part.content {
        PartContent::Text(_) if included => {
            text_preview(
                ui,
                draft.preview(),
                &part.id,
                Some((draft, editable)),
                frame,
            );
        }
        PartContent::Text(_) => {}
        PartContent::Binary { summary, bytes } => {
            binary_summary(ui, &part.id, summary, bytes.len());
            if confirming {
                confirm_binary(ui, frame);
            }
        }
        PartContent::Image(_) => {
            if let Some((screenshot, edits, rendered)) = draft.image(&part.id) {
                image_part(ui, &part.id, screenshot, edits, rendered, editable, frame);
            }
            if confirming {
                confirm_binary(ui, frame);
            }
        }
    }
}

/// The tool of the image editor of a screenshot part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Tool {
    /// A drag sets the crop.
    #[default]
    Crop,
    /// A drag blurs a region.
    Blur,
}

/// Draws a screenshot part: its size, its tools, its warnings, and the
/// image, on which a drag crops or blurs.
fn image_part(
    ui: &mut Ui,
    part: &PartId,
    screenshot: &Screenshot,
    edits: &ImageEdits,
    rendered: &Rendered,
    editable: bool,
    frame: &mut Frame,
) {
    let tool_id = Id::unique(ids::image(part)).with("tool");
    let mut tool: Tool = ui.data(|data| data.get_temp(tool_id)).unwrap_or_default();
    ui.indent(part, |ui| {
        ui.label(format!(
            "{}. A PNG image of {} by {} pixels.",
            format_size(rendered.png.len() as u64),
            edits.crop.width,
            edits.crop.height,
        ));
        ui.label(
            RichText::new("Not redacted: blur each region that the image must not show.")
                .color(ui.visuals().warn_fg_color),
        );
        for warning in &screenshot.warnings {
            if warning.rect.intersect(edits.crop).is_some() {
                ui.label(RichText::new(&warning.text).color(ui.visuals().warn_fg_color));
            }
        }
        ui.horizontal_wrapped(|ui| {
            for (choice, salt, label) in [
                (Tool::Crop, ids::crop_tool(part), "Crop"),
                (Tool::Blur, ids::blur_tool(part), "Blur"),
            ] {
                let response = ui
                    .push_id(&salt, |ui| {
                        ui.add_enabled(editable, egui::Button::selectable(tool == choice, label))
                    })
                    .inner;
                if frame.track(salt, label, response).clicked() {
                    tool = choice;
                }
            }
            let bounds = screenshot.image.bounds();
            if frame.button(
                ui,
                &ids::whole_image(part),
                "Whole image",
                editable && edits.crop != bounds,
            ) {
                frame.events.push(Event::Crop {
                    part: part.clone(),
                    rect: bounds,
                });
            }
            for index in 0..edits.blurs.len() {
                let salt = ids::unblur(part, index);
                if frame.button(ui, &salt, &format!("Unblur {}", index + 1), editable) {
                    frame.events.push(Event::Unblur {
                        part: part.clone(),
                        index,
                    });
                }
            }
        });
        if let Some(rect) = image_editor(ui, part, screenshot, edits, rendered, editable, frame) {
            frame.events.push(match tool {
                Tool::Crop => Event::Crop {
                    part: part.clone(),
                    rect,
                },
                Tool::Blur => Event::Blur {
                    part: part.clone(),
                    rect,
                },
            });
        }
    });
    ui.data_mut(|data| data.insert_temp(tool_id, tool));
}

/// Draws the blurred image of a screenshot part, dims the outside of the
/// crop, and outlines each blur. Returns the region of a finished drag, in
/// the pixels of the image.
fn image_editor(
    ui: &mut Ui,
    part: &PartId,
    screenshot: &Screenshot,
    edits: &ImageEdits,
    rendered: &Rendered,
    editable: bool,
    frame: &mut Frame,
) -> Option<PixelRect> {
    let image = &rendered.blurred;
    let mut hasher = DefaultHasher::new();
    screenshot.image.rgba().as_ptr().hash(&mut hasher);
    edits.blurs.hash(&mut hasher);
    let salt = ids::image(part);
    let texture = texture(ui, &salt, hasher.finish(), image);
    let width = ui.available_width().min(IMAGE_WIDTH);
    let scale = width / image.width() as f32;
    let size = vec2(width, image.height() as f32 * scale);
    let sense = if editable {
        Sense::drag()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    let painter = ui.painter_at(rect);
    painter.image(
        texture.id(),
        rect,
        Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
        Color32::WHITE,
    );
    let to_screen = |pixels: PixelRect| {
        Rect::from_min_size(
            rect.min + vec2(pixels.x as f32, pixels.y as f32) * scale,
            vec2(pixels.width as f32, pixels.height as f32) * scale,
        )
    };
    let crop = to_screen(edits.crop);
    let shade = Color32::from_black_alpha(150);
    for outside in [
        Rect::from_min_max(rect.min, pos2(rect.max.x, crop.min.y)),
        Rect::from_min_max(pos2(rect.min.x, crop.max.y), rect.max),
        Rect::from_min_max(pos2(rect.min.x, crop.min.y), pos2(crop.min.x, crop.max.y)),
        Rect::from_min_max(pos2(crop.max.x, crop.min.y), pos2(rect.max.x, crop.max.y)),
    ] {
        if outside.is_positive() {
            painter.rect_filled(outside, CornerRadius::ZERO, shade);
        }
    }
    let accent = ui.visuals().selection.stroke.color;
    painter.rect_stroke(crop, 0.0, Stroke::new(2.0, accent), StrokeKind::Inside);
    for blur in &edits.blurs {
        painter.rect_stroke(
            to_screen(*blur),
            0.0,
            Stroke::new(1.0, ui.visuals().warn_fg_color),
            StrokeKind::Inside,
        );
    }
    let drag = match drag_region(ui, &response) {
        Some((region, stopped)) => {
            let region = region.intersect(rect);
            painter.rect_stroke(region, 0.0, Stroke::new(2.0, accent), StrokeKind::Inside);
            stopped.then_some(region)
        }
        None => None,
    };
    frame.track(&salt, "Screenshot", response);
    let region = drag?;
    let pixels = Rect::from_min_max(
        pos2(0.0, 0.0) + (region.min - rect.min) / scale,
        pos2(0.0, 0.0) + (region.max - rect.min) / scale,
    );
    PixelRect::from_points(pixels, 1.0, image.bounds())
}

/// Returns the region of the drag of `response` in this frame, and whether
/// the drag stopped in this frame. Returns `None` without a drag.
///
/// The release of a drag ends the press, and can arrive with the pointer
/// gone, so the region of each frame of the drag stays in the memory of `ui`
/// until the drag stops.
pub fn drag_region(ui: &Ui, response: &Response) -> Option<(Rect, bool)> {
    let id = response.id.with("drag_region");
    let origin = ui.input(|input| input.pointer.press_origin());
    let pointer = response.interact_pointer_pos().or(response.hover_pos());
    if response.dragged()
        && let (Some(origin), Some(pos)) = (origin, pointer)
    {
        let region = Rect::from_two_pos(origin, pos);
        ui.data_mut(|data| data.insert_temp(id, region));
        return Some((region, false));
    }
    if response.drag_stopped() {
        let region = ui.data(|data| data.get_temp::<Rect>(id));
        ui.data_mut(|data| data.remove::<Rect>(id));
        return region.map(|region| (region, true));
    }
    None
}

/// Returns the texture of an image, kept in the memory of `ui` by `salt`
/// while `key` stays the same.
fn texture(ui: &Ui, salt: &str, key: u64, image: &Image) -> TextureHandle {
    let id = Id::unique(salt).with("texture");
    if let Some((known, texture)) = ui.data(|data| data.get_temp::<(u64, TextureHandle)>(id))
        && known == key
    {
        return texture;
    }
    let texture = ui
        .ctx()
        .load_texture(salt, image.to_color_image(), TextureOptions::LINEAR);
    ui.data_mut(|data| data.insert_temp(id, (key, texture.clone())));
    texture
}

/// Draws the summary of a binary part.
fn binary_summary(ui: &mut Ui, part: &PartId, summary: &str, size: usize) {
    ui.indent(part, |ui| {
        ui.label(format!("{}. {summary}", format_size(size as u64)));
        ui.label(
            RichText::new("Not redacted: this part goes out as it is.")
                .color(ui.visuals().warn_fg_color),
        );
    });
}

/// Draws the confirmation of a binary part.
fn confirm_binary(ui: &mut Ui, frame: &mut Frame) {
    ui.horizontal(|ui| {
        if frame.button(ui, ids::CONFIRM_BINARY, "Include unredacted", true) {
            frame.events.push(Event::ConfirmBinary);
        }
        if frame.button(ui, ids::CANCEL_BINARY, "Cancel", true) {
            frame.events.push(Event::CancelBinary);
        }
    });
}

/// Draws a bundle that the sheet loaded from a file.
fn draw_loaded(ui: &mut Ui, sheet: &Sheet, preview: &Preview, frame: &mut Frame) {
    let manifest = preview.bundle().manifest();
    let kind = sheet
        .kinds()
        .iter()
        .find(|kind| kind.id == manifest.kind)
        .map_or_else(|| manifest.kind.to_string(), |kind| kind.label.clone());
    ui.label(RichText::new("Loaded from a file").strong());
    ui.label(format!("Kind: {kind}"));
    for entry in &manifest.parts {
        section(ui, &entry.title);
        if entry.consent == Consent::SelectedUnredacted {
            ui.label(format!("{}. {}", format_size(entry.size), entry.media_type));
            if let Some(image) = preview.image(&entry.id) {
                loaded_image(ui, entry, image);
            }
        } else {
            text_preview(ui, preview, &entry.id, None, frame);
        }
    }
}

/// Draws the image of a PNG part of a loaded bundle.
fn loaded_image(ui: &mut Ui, entry: &PartEntry, image: &Image) {
    let mut hasher = DefaultHasher::new();
    entry.sha256.hash(&mut hasher);
    let texture = texture(ui, &ids::image(&entry.id), hasher.finish(), image);
    let width = ui.available_width().min(IMAGE_WIDTH);
    let size = vec2(width, image.height() as f32 * width / image.width() as f32);
    ui.image((texture.id(), size));
}

/// Draws the preview of a text part, with its redaction marks, its redaction
/// counts, and, for a draft, its manual redactions.
fn text_preview(
    ui: &mut Ui,
    preview: &Preview,
    part: &PartId,
    draft: Option<(&Draft, bool)>,
    frame: &mut Frame,
) {
    let (Some(entry), Some(bytes)) = (
        preview.bundle().manifest().part(part),
        preview.bundle().part_bytes(part),
    ) else {
        return;
    };
    let text = String::from_utf8_lossy(bytes);
    ui.label(counts_line(entry));
    let marks = preview.marks(part).to_vec();
    let mark_color = ui.visuals().warn_fg_color;
    let mut layouter = |ui: &Ui, buffer: &dyn TextBuffer, wrap_width: f32| -> Arc<Galley> {
        let font = TextStyle::Monospace.resolve(ui.style());
        let mut job = highlight(
            buffer.as_str(),
            &marks,
            font,
            ui.visuals().text_color(),
            mark_color,
        );
        job.wrap.max_width = wrap_width;
        ui.ctx().fonts_mut(|fonts| fonts.layout_job(job))
    };
    let salt = ids::preview(part);
    let output = ScrollArea::vertical()
        .id_salt(&salt)
        .max_height(PREVIEW_HEIGHT)
        .show(ui, |ui| {
            TextEdit::multiline(&mut text.as_ref())
                .id_salt(&salt)
                .desired_width(f32::INFINITY)
                .desired_rows(1)
                .layouter(&mut layouter)
                .show(ui)
        })
        .inner;
    frame.track(&salt, entry.title.clone(), output.response.response.clone());
    let Some((draft, editable)) = draft else {
        return;
    };
    let selected = output
        .cursor_range
        .map(|range| {
            let [start, end] = range
                .sorted_cursors()
                .map(|cursor| byte_offset(&text, cursor.index.into()));
            text[start..end].to_owned()
        })
        .unwrap_or_default();
    manual_redactions(ui, draft, part, &selected, editable, frame);
}

/// Draws the manual redaction of the selected text, and the removal of each
/// manual redaction of a part.
fn manual_redactions(
    ui: &mut Ui,
    draft: &Draft,
    part: &PartId,
    selected: &str,
    editable: bool,
    frame: &mut Frame,
) {
    ui.horizontal_wrapped(|ui| {
        let salt = ids::redact(part);
        if frame.button(
            ui,
            &salt,
            "Redact selection",
            editable && !selected.is_empty(),
        ) {
            frame.events.push(Event::Redact {
                part: part.clone(),
                text: selected.to_owned(),
            });
        }
        for (index, literal) in draft.manual_redactions(part).iter().enumerate() {
            let salt = ids::unredact(part, index);
            if frame.button(ui, &salt, &format!("Unredact \"{literal}\""), editable) {
                frame.events.push(Event::Unredact {
                    part: part.clone(),
                    text: literal.clone(),
                });
            }
        }
    });
}

/// Draws the account line.
fn account_line(ui: &mut Ui, account: &SubmitAccount) {
    match account {
        SubmitAccount::SignedIn(account) => ui.label(format!("Sent as {account}")),
        SubmitAccount::SignedOut => ui.label(
            "You are not signed in. You can save the bug report as a file. Sign in to submit it.",
        ),
        SubmitAccount::Unavailable(reason) => ui.label(format!(
            "{reason} You can save the bug report as a file, but not submit it."
        )),
    };
}

/// Draws the notice of the state, with its dismissal.
fn notice(ui: &mut Ui, state: &State, frame: &mut Frame) {
    let (text, dismiss) = match state {
        State::Editing
        | State::ConfirmingBinary { .. }
        | State::Pointing
        | State::Capturing { .. }
        | State::AgentNotice
        | State::Talking
        | State::AgentWorking
        | State::Closed => return,
        State::Saving => ("Saving the bug report...".to_owned(), false),
        State::Saved => ("Saved the bug report as a file.".to_owned(), true),
        State::Submitted { account } => (
            format!(
                "Queued the bug report to go out as {account}. It goes out when the server can be reached."
            ),
            false,
        ),
        State::Loading => ("Loading the file...".to_owned(), false),
        State::LoadRefused { error } => (format!("The file was refused: {error}."), true),
        State::IoFailed { operation, message } => {
            let action = match operation {
                Operation::Save => "save",
                Operation::Load => "load",
                Operation::Capture => "capture",
            };
            (format!("The {action} failed: {message}."), true)
        }
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(text);
        if dismiss && frame.button(ui, ids::DISMISS, "Dismiss", true) {
            frame.events.push(Event::Dismiss);
        }
    });
}

/// Draws the heading of a section.
fn section(ui: &mut Ui, title: &str) {
    ui.add_space(ui.spacing().item_spacing.y);
    ui.label(RichText::new(title).strong());
}

/// Returns the line of the redaction counts of a part.
fn counts_line(entry: &PartEntry) -> String {
    if entry.redactions.is_empty() {
        return "No redactions.".into();
    }
    let counts: Vec<String> = entry
        .redactions
        .iter()
        .map(|(category, count)| format!("{count} {}", category_label(*category)))
        .collect();
    format!("Redacted: {}.", counts.join(", "))
}

/// Returns the label of a redaction category in the counts line.
const fn category_label(category: RedactionCategory) -> &'static str {
    match category {
        RedactionCategory::HomePath => "home path",
        RedactionCategory::UserName => "user name",
        RedactionCategory::Email => "email",
        RedactionCategory::Key => "key",
        RedactionCategory::Domain => "domain",
        RedactionCategory::QueryValue => "query value",
        RedactionCategory::Manual => "manual",
    }
}

/// Returns a byte size for a person, such as `1.5 MB`.
fn format_size(size: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if size < 1000 {
        return format!("{size} B");
    }
    let mut value = size as f64 / 1000.0;
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Returns the byte offset of a character index in `text`.
fn byte_offset(text: &str, index: usize) -> usize {
    text.char_indices()
        .nth(index)
        .map_or(text.len(), |(offset, _)| offset)
}

/// Returns the layout of a preview text, with each mark highlighted.
fn highlight(
    text: &str,
    marks: &[Range<usize>],
    font: FontId,
    color: Color32,
    mark_color: Color32,
) -> LayoutJob {
    let plain = TextFormat::simple(font.clone(), color);
    let marked = TextFormat {
        background: mark_color.gamma_multiply(0.25),
        ..TextFormat::simple(font, color)
    };
    let mut job = LayoutJob::default();
    let mut at = 0;
    for mark in marks.iter().filter(|mark| mark.end <= text.len()) {
        if mark.start < at {
            continue;
        }
        job.append(&text[at..mark.start], 0.0, plain.clone());
        job.append(&text[mark.clone()], 0.0, marked.clone());
        at = mark.end;
    }
    job.append(&text[at..], 0.0, plain);
    job
}

#[cfg(test)]
mod tests {
    use egui_kittest::{Harness, kittest::Queryable as _};

    use super::*;
    use crate::{
        assistant::{AssistantOffer, DraftAssistant, Proposal, Reply, ScriptedAssistant},
        test_host::{MODEL, TestHost},
    };

    /// The state of the test harness: the sheet, and the outputs of the
    /// frames.
    struct Run {
        /// The sheet.
        sheet: Sheet,
        /// The effects of the frames.
        effects: Vec<Effect>,
        /// The refusals of the frames.
        refusals: Vec<Error>,
        /// The salts of the widgets of the last frame.
        salts: Vec<String>,
        /// The rects of the widgets of the last frame, by salt.
        rects: Vec<(String, egui::Rect)>,
    }

    /// Returns a harness that draws the sheet of `host`.
    fn harness(host: &TestHost) -> Harness<'_, Run> {
        let run = Run {
            sheet: host.open(),
            effects: Vec::new(),
            refusals: Vec::new(),
            salts: Vec::new(),
            rects: Vec::new(),
        };
        Harness::builder()
            .with_size(egui::vec2(600.0, 1200.0))
            .build_ui_state(
                move |ui, run: &mut Run| {
                    let output = show(ui, &mut run.sheet, host);
                    run.effects.extend(output.effects);
                    run.refusals.extend(output.refusals);
                    run.rects = output
                        .widgets
                        .iter()
                        .map(|widget| (widget.salt.clone(), widget.response.rect))
                        .collect();
                    run.salts = output
                        .widgets
                        .into_iter()
                        .map(|widget| widget.salt)
                        .collect();
                },
                run,
            )
    }

    #[test]
    fn checkbox_includes_a_part() {
        let host = TestHost::new();
        let mut harness = harness(&host);
        harness.get_by_label("Sent as name@example.com");
        let domain = PartId::new("domain");
        assert!(
            harness
                .state()
                .sheet
                .preview()
                .bundle()
                .manifest()
                .part(&domain)
                .is_none()
        );
        let salts = &harness.state().salts;
        for salt in [ids::KIND, ids::TEXT, ids::SAVE, ids::LOAD] {
            assert!(salts.iter().any(|known| known == salt), "{salt}");
        }
        assert!(salts.contains(&ids::part_checkbox(&domain)));

        harness.get_by_label("DOMAIN").click();
        harness.run();
        let run = harness.state();
        assert!(run.refusals.is_empty(), "{:?}", run.refusals);
        let manifest = run.sheet.preview().bundle().manifest();
        assert!(manifest.part(&domain).is_some());
        let pointer = run
            .sheet
            .preview()
            .bundle()
            .part_bytes(&PartId::new(POINTER_PART));
        assert_eq!(pointer, Some(&b"#/findings/F1?q=example.com"[..]));
    }

    #[test]
    fn changing_an_attachment_requires_another_review() {
        let host = TestHost::new();
        let mut harness = harness(&host);
        harness.get_by_label("I reviewed this report").click();
        harness.run();
        assert!(harness.state().sheet.reviewed.is_some());
        harness.get_by_label("DOMAIN").click();
        harness.run();
        assert!(harness.state().sheet.reviewed.is_none());
        harness.get_by_label("Submit").click();
        harness.run();
        assert!(harness.state().effects.is_empty());
    }

    #[test]
    fn submit_needs_an_account_and_returns_the_preview_bytes() {
        let signed_out = TestHost {
            account: SubmitAccount::SignedOut,
            ..TestHost::new()
        };
        let mut refused = harness(&signed_out);
        refused.get_by_label("Submit").click();
        refused.run();
        assert!(refused.state().effects.is_empty());
        drop(refused);

        let host = TestHost::new();
        let mut harness = harness(&host);
        harness.get_by_label("Submit").click();
        harness.run();
        assert!(harness.state().effects.is_empty());
        harness.get_by_label("I reviewed this report").click();
        harness.run();
        harness.get_by_label("Submit").click();
        harness.run();
        let run = harness.state();
        let [
            Effect::Submit {
                submission,
                account,
            },
        ] = run.effects.as_slice()
        else {
            panic!("expected one submit effect: {:?}", run.effects);
        };
        assert_eq!(account, "name@example.com");
        assert_eq!(submission.bytes, run.sheet.preview().bytes());
        assert_eq!(
            submission.manifest_sha256,
            run.sheet.preview().bundle().manifest_sha256()
        );
        assert!(matches!(run.sheet.state(), State::Submitted { .. }));
    }

    #[test]
    fn an_unavailable_submit_states_its_reason() {
        let host = TestHost {
            account: SubmitAccount::Unavailable("This build has no server.".into()),
            ..TestHost::new()
        };
        let mut harness = harness(&host);
        harness.get_by_label_contains("This build has no server. You can save");
        harness.get_by_label("Submit").click();
        harness.run();
        assert!(harness.state().effects.is_empty());
    }

    #[test]
    fn save_returns_the_preview_bytes() {
        let host = TestHost {
            account: SubmitAccount::SignedOut,
            ..TestHost::new()
        };
        let mut harness = harness(&host);
        harness.get_by_label_contains("Sign in to submit");
        harness.get_by_label("Save as file").click();
        harness.run();
        let run = harness.state();
        assert!(matches!(run.sheet.state(), State::Saving));
        let [Effect::Save { bytes, .. }] = run.effects.as_slice() else {
            panic!("expected one save effect, got {:?}", run.effects);
        };
        assert_eq!(bytes, run.sheet.preview().bytes());
    }

    #[test]
    fn binary_part_confirmation() {
        let host = TestHost::new();
        let mut harness = harness(&host);
        let audit = PartId::new("audit");
        harness.get_by_label("Full audit report").click();
        harness.run();
        assert!(matches!(
            harness.state().sheet.state(),
            State::ConfirmingBinary { .. }
        ));
        assert!(
            harness
                .state()
                .sheet
                .preview()
                .bundle()
                .manifest()
                .part(&audit)
                .is_none()
        );
        harness.get_by_label("Include unredacted").click();
        harness.run();
        let run = harness.state();
        assert!(run.refusals.is_empty(), "{:?}", run.refusals);
        assert!(matches!(run.sheet.state(), State::Editing));
        assert!(
            run.sheet
                .preview()
                .bundle()
                .manifest()
                .part(&audit)
                .is_some()
        );
    }

    #[test]
    fn loaded_file_shows_the_current_account() {
        let host = TestHost::new();
        let mut sheet = host.open();
        sheet.apply(Event::EditText("hello".into())).unwrap();
        let Some(Effect::Save { bytes, .. }) = sheet.apply(Event::Save).unwrap() else {
            panic!("expected a save effect");
        };
        let signed_out = TestHost {
            account: SubmitAccount::SignedOut,
            ..TestHost::new()
        };
        let mut harness = harness(&signed_out);
        harness.get_by_label("Load file").click();
        harness.run();
        let [Effect::Load] = harness.state().effects.as_slice() else {
            panic!("expected one load effect");
        };
        let run = harness.state_mut();
        run.sheet.apply(Event::LoadFinished(bytes.clone())).unwrap();
        harness.run();
        harness.get_by_label("Loaded from a file");
        harness.get_by_label_contains("Sign in to submit");
        assert_eq!(harness.state().sheet.preview().bytes(), bytes);
    }

    /// The state of the harness of the agent path: the sheet and the scripted
    /// assistant that the host runs for it.
    struct AgentRun {
        /// The sheet.
        sheet: Sheet,
        /// The assistant.
        assistant: ScriptedAssistant,
        /// The refusals of the frames.
        refusals: Vec<Error>,
    }

    #[test]
    fn a_scripted_assistant_drives_the_agent_path() {
        let host = TestHost::new();
        let reply = Reply {
            message: "Which finding is wrong?".into(),
            proposal: Some(Proposal {
                text: "The method marks a first-party cookie as a tracker.".into(),
                kind: Some(pinpoint_types::KindId::new("idea")),
            }),
        };
        let run = AgentRun {
            sheet: host.open(),
            assistant: ScriptedAssistant::new([Ok(reply)]),
            refusals: Vec::new(),
        };
        let mut harness = Harness::builder()
            .with_size(egui::vec2(600.0, 1400.0))
            .build_ui_state(
                |ui, run: &mut AgentRun| {
                    // The host loop: run each effect of the assistant, and
                    // apply each result of a poll.
                    if let Some(result) = run.assistant.poll()
                        && let Err(error) = run.sheet.apply(Event::from(result))
                    {
                        run.refusals.push(error);
                    }
                    let output = show(ui, &mut run.sheet, &host);
                    run.refusals.extend(output.refusals);
                    for effect in output.effects {
                        match effect {
                            Effect::Ask(turn) => run.assistant.ask(turn),
                            Effect::StopAgent => run.assistant.stop(),
                            other => panic!("unexpected effect {other:?}"),
                        }
                    }
                },
                run,
            );
        harness.get_by_label(TALK_LABEL).click();
        harness.run();
        assert!(matches!(harness.state().sheet.state(), State::AgentNotice));
        harness.get_by_label_contains("The model provider receives");
        harness.get_by_label_contains("costs tokens");
        harness.get_by_label("Start the agent").click();
        harness.run();
        harness.get_by_label("Message to the agent").click();
        harness.run();
        harness
            .get_by_label("Message to the agent")
            .type_text("The cookie finding is wrong. Do not name the site.");
        harness.run();
        harness.get_by_label("Send").click();
        harness.run();
        harness.run();
        harness.get_by_label_contains("Agent: Which finding is wrong?");
        harness.get_by_label("Use this text").click();
        harness.run();
        let run = harness.state();
        assert!(run.refusals.is_empty(), "{:?}", run.refusals);
        assert!(matches!(run.sheet.state(), State::Editing));
        assert_eq!(
            run.assistant.turns()[0].message,
            "The cookie finding is wrong. Do not name the site."
        );
        let manifest = run.sheet.preview().bundle().manifest();
        assert_eq!(
            manifest.author,
            pinpoint_types::Author::Agent {
                model: MODEL.into()
            }
        );
        // The assistant selected no part: the bundle holds only the required
        // parts.
        assert!(
            manifest
                .parts
                .iter()
                .all(|entry| entry.consent == Consent::Required)
        );
    }

    #[test]
    fn an_unavailable_assistant_states_its_reason() {
        let host = TestHost {
            assistant: AssistantOffer::Unavailable("Connect a model first.".into()),
            ..TestHost::new()
        };
        let mut harness = harness(&host);
        harness.get_by_label(TALK_LABEL).click();
        harness.run();
        assert!(matches!(harness.state().sheet.state(), State::Editing));
        let absent = TestHost {
            assistant: AssistantOffer::Absent,
            ..TestHost::new()
        };
        let harness = super::tests::harness(&absent);
        assert!(harness.query_by_label(TALK_LABEL).is_none());
    }

    #[test]
    fn point_at_the_bug_enters_point_mode() {
        let host = TestHost::new();
        let mut harness = harness(&host);
        assert!(harness.state().salts.iter().any(|salt| salt == ids::POINT));
        harness.get_by_label("Point at the bug").click();
        harness.run();
        assert!(matches!(harness.state().sheet.state(), State::Pointing));
    }

    #[test]
    fn a_drag_with_the_blur_tool_blurs_a_region() {
        let host = TestHost::new();
        let mut harness = harness(&host);
        let shot = PartId::new("screenshot");
        harness.get_by_label("Blur").click();
        harness.run();
        let salt = ids::image(&shot);
        let rect = harness
            .state()
            .rects
            .iter()
            .find(|(known, _)| *known == salt)
            .map(|(_, rect)| *rect)
            .expect("the image editor");
        harness.hover_at(rect.min + egui::vec2(2.0, 2.0));
        harness.run();
        harness.drag_at(rect.min + egui::vec2(2.0, 2.0));
        harness.run();
        harness.hover_at(rect.center());
        harness.run();
        harness.drop_at(rect.center());
        harness.run();
        let run = harness.state();
        assert!(run.refusals.is_empty(), "{:?}", run.refusals);
        let Content::Draft(draft) = run.sheet.content() else {
            panic!("expected a draft");
        };
        let (_, edits, _) = draft.image(&shot).unwrap();
        assert_eq!(edits.blurs.len(), 1, "{edits:?}");
        assert_eq!((edits.blurs[0].x, edits.blurs[0].y), (0, 0));
        harness.get_by_label("Unblur 1");
    }

    #[test]
    fn format_size_units() {
        assert_eq!(format_size(999), "999 B");
        assert_eq!(format_size(1500), "1.5 KB");
        assert_eq!(format_size(2_500_000), "2.5 MB");
    }
}
