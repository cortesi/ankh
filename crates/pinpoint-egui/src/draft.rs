//! The sheet model: the draft of a bug report, and the preview of its bundle.
//!
//! Each edit of a [`Draft`] builds the bundle again through `pinpoint-redact`
//! and `pinpoint-types`. The [`Preview`] then holds the bytes of the current
//! bundle, so the preview, the saved file, and the upload use the same bytes.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

use pinpoint_redact::{Context, Domain, Redacted, redact_pointer, redact_text, token};
use pinpoint_types::{
    Author, Bundle, BundleBuilder, Consent, KindId, Part, PartEntry, PartId, RedactionCategory,
    ReportId,
};

use crate::{
    error::Error,
    host::{CandidatePart, PartContent, PartDefault},
    image::{Image, ImageEdits, PNG_TYPE, PixelRect, Rendered, Screenshot},
    point::Recapture,
};

/// The ID of the part that holds the text of the person.
pub const TEXT_PART: &str = "text";

/// The ID of the part that holds the pointer.
pub const POINTER_PART: &str = "pointer";

/// The media type of the text part and the pointer part.
const TEXT_MEDIA_TYPE: &str = "text/plain; charset=utf-8";

/// The draft of a bug report: the text, the kind, the selection of each
/// optional part, and the manual redactions.
///
/// A draft always holds the preview of its current bundle. Each edit builds the
/// bundle again.
#[derive(Debug, Clone)]
pub struct Draft {
    /// The inputs of the bundle.
    model: Model,
    /// The preview of the bundle that the model builds.
    preview: Preview,
}

/// The inputs of the bundle of a draft.
#[derive(Debug, Clone)]
struct Model {
    /// The ID of the bug report.
    report_id: ReportId,
    /// The author of the text.
    author: Author,
    /// The chosen kind.
    kind: KindId,
    /// The text of the person, before redaction.
    text: String,
    /// The pointer, before redaction.
    pointer: String,
    /// The candidate parts of the product, in bundle order.
    parts: Vec<CandidatePart>,
    /// The optional parts that the person selected.
    selected: BTreeSet<PartId>,
    /// The manual redactions of each part: each occurrence of each string is
    /// redacted.
    manual: BTreeMap<PartId, Vec<String>>,
    /// The edits of each screenshot part, with their result. Each candidate
    /// image part has an entry.
    images: BTreeMap<PartId, (ImageEdits, Rendered)>,
    /// The redaction context of the product.
    context: Context,
    /// The entries of the metadata map.
    metadata: Vec<(String, String)>,
}

/// What the person can do with a part in the sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartAccess {
    /// A required part: always in the bundle.
    Required,
    /// An optional text part: a selection includes it.
    OptionalText,
    /// An optional binary part: an inclusion needs a separate confirmation.
    OptionalBinary,
}

impl Draft {
    /// Starts a draft with an empty text. Refuses a reserved or a duplicate
    /// part ID, and a required binary part.
    pub(crate) fn new(
        report_id: ReportId,
        kind: KindId,
        pointer: String,
        parts: Vec<CandidatePart>,
        context: Context,
        metadata: Vec<(String, String)>,
    ) -> Result<Self, Error> {
        check_parts(&parts)?;
        let images = parts.iter().filter_map(initial_image).collect();
        let model = Model {
            report_id,
            author: Author::Person,
            kind,
            text: String::new(),
            pointer,
            parts,
            selected: BTreeSet::new(),
            manual: BTreeMap::new(),
            images,
            context,
            metadata,
        };
        let preview = model.build();
        Ok(Self { model, preview })
    }

    /// Returns the text of the person, before redaction.
    pub fn text(&self) -> &str {
        &self.model.text
    }

    /// Returns the chosen kind.
    pub const fn kind(&self) -> &KindId {
        &self.model.kind
    }

    /// Returns the candidate parts of the product, in bundle order.
    pub fn parts(&self) -> &[CandidatePart] {
        &self.model.parts
    }

    /// Returns whether the bundle holds the part.
    pub fn includes(&self, id: &PartId) -> bool {
        self.preview.bundle.manifest().part(id).is_some()
    }

    /// Returns the manual redactions of a part.
    pub fn manual_redactions(&self, id: &PartId) -> &[String] {
        self.model.manual_redactions(id)
    }

    /// Returns the preview of the current bundle.
    pub const fn preview(&self) -> &Preview {
        &self.preview
    }

    /// Returns what the person can do with a part. Refuses an unknown part.
    pub fn access(&self, id: &PartId) -> Result<PartAccess, Error> {
        if is_sheet_part(id) {
            return Ok(PartAccess::Required);
        }
        let part = self.model.candidate(id)?;
        Ok(match (part.default, &part.content) {
            (PartDefault::Required, _) => PartAccess::Required,
            (PartDefault::Off, PartContent::Text(_)) => PartAccess::OptionalText,
            (PartDefault::Off, PartContent::Binary { .. } | PartContent::Image(_)) => {
                PartAccess::OptionalBinary
            }
        })
    }

    /// Returns a screenshot part: the screenshot, the edits of the person, and
    /// their result. Returns `None` for a part that is not a screenshot.
    pub fn image(&self, id: &PartId) -> Option<(&Screenshot, &ImageEdits, &Rendered)> {
        let PartContent::Image(screenshot) = &self.model.candidate(id).ok()?.content else {
            return None;
        };
        let (edits, rendered) = self.model.images.get(id)?;
        Some((screenshot, edits, rendered))
    }

    /// Replaces the crop of a screenshot part.
    pub(crate) fn crop(&mut self, id: &PartId, rect: PixelRect) -> Result<(), Error> {
        self.edit_image(id, rect, |edits| edits.crop = rect)
    }

    /// Blurs a region of a screenshot part.
    pub(crate) fn blur(&mut self, id: &PartId, rect: PixelRect) -> Result<(), Error> {
        self.edit_image(id, rect, |edits| edits.blurs.push(rect))
    }

    /// Removes one blur of a screenshot part.
    pub(crate) fn unblur(&mut self, id: &PartId, index: usize) -> Result<(), Error> {
        let screenshot = self.model.screenshot(id)?.clone();
        let (edits, rendered) = self
            .model
            .images
            .get_mut(id)
            .expect("each image part has edits");
        if index >= edits.blurs.len() {
            return Err(Error::NoSuchBlur(id.clone()));
        }
        edits.blurs.remove(index);
        *rendered = Rendered::new(&screenshot, edits);
        self.rebuild();
        Ok(())
    }

    /// Applies an edit to a screenshot part. Refuses a part that is not a
    /// screenshot, and a region that is empty or not inside the image.
    fn edit_image(
        &mut self,
        id: &PartId,
        rect: PixelRect,
        edit: impl FnOnce(&mut ImageEdits),
    ) -> Result<(), Error> {
        let screenshot = self.model.screenshot(id)?.clone();
        if rect.is_empty() {
            return Err(Error::EmptyRegion);
        }
        if !screenshot.image.bounds().contains(rect) {
            return Err(Error::OutsideImage(id.clone()));
        }
        let (edits, rendered) = self
            .model
            .images
            .get_mut(id)
            .expect("each image part has edits");
        edit(edits);
        *rendered = Rendered::new(&screenshot, edits);
        self.rebuild();
        Ok(())
    }

    /// Applies the context that the product captured again: the pointer, the
    /// parts, and the metadata. Each replaced part loses its selection, its
    /// manual redactions, and its edits, and a new pointer loses its manual
    /// redactions. Refuses a reserved or a duplicate part ID, and a required
    /// binary part, and then leaves the draft unchanged.
    pub(crate) fn recapture(&mut self, recapture: Recapture) -> Result<(), Error> {
        check_parts(&recapture.parts)?;
        let model = &mut self.model;
        if let Some(pointer) = recapture.pointer {
            model.pointer = pointer;
            model.manual.remove(&PartId::new(POINTER_PART));
        }
        for part in recapture.parts {
            model.selected.remove(&part.id);
            model.manual.remove(&part.id);
            model.images.remove(&part.id);
            if let Some((id, image)) = initial_image(&part) {
                model.images.insert(id, image);
            }
            match model.parts.iter_mut().find(|known| known.id == part.id) {
                Some(known) => *known = part,
                None => model.parts.push(part),
            }
        }
        for (key, value) in recapture.metadata {
            match model.metadata.iter_mut().find(|(known, _)| *known == key) {
                Some(entry) => entry.1 = value,
                None => model.metadata.push((key, value)),
            }
        }
        self.rebuild();
        Ok(())
    }

    /// Returns the author of the text.
    pub const fn author(&self) -> &Author {
        &self.model.author
    }

    /// Replaces the text. An edit keeps the author, so a text that started
    /// as a proposal of an agent stays the text of the agent after the person
    /// edits it. An empty text returns the author to the person: what the
    /// person types after it is the text of the person.
    pub(crate) fn set_text(&mut self, text: String) {
        if text.is_empty() {
            self.model.author = Author::Person;
        }
        self.model.text = text;
        self.rebuild();
    }

    /// Replaces the text with the proposal of an agent, and records the agent
    /// and its model as the author.
    pub(crate) fn use_proposal(&mut self, text: String, model: String) {
        self.model.author = Author::Agent { model };
        self.model.text = text;
        self.rebuild();
    }

    /// Replaces the kind. The caller checks that the kind is a kind of the
    /// product.
    pub(crate) fn set_kind(&mut self, kind: KindId) {
        self.model.kind = kind;
        self.rebuild();
    }

    /// Selects or clears an optional part. The caller checks the part, and
    /// confirms a binary part before it selects it.
    pub(crate) fn set_selected(&mut self, id: PartId, on: bool) {
        if on {
            self.model.selected.insert(id);
        } else {
            self.model.selected.remove(&id);
        }
        self.rebuild();
    }

    /// Adds a manual redaction of each occurrence of `literal` in a text part.
    pub(crate) fn redact(&mut self, id: &PartId, literal: String) -> Result<(), Error> {
        if literal.is_empty() {
            return Err(Error::EmptyRedaction);
        }
        if !self.model.source_text(id)?.contains(&literal) {
            return Err(Error::RedactionNotFound(id.clone()));
        }
        let list = self.model.manual.entry(id.clone()).or_default();
        if !list.contains(&literal) {
            list.push(literal);
        }
        self.rebuild();
        Ok(())
    }

    /// Removes a manual redaction from a part.
    pub(crate) fn unredact(&mut self, id: &PartId, literal: &str) -> Result<(), Error> {
        let missing = || Error::NoSuchRedaction(id.clone());
        let list = self.model.manual.get_mut(id).ok_or_else(missing)?;
        let index = list
            .iter()
            .position(|item| item == literal)
            .ok_or_else(missing)?;
        list.remove(index);
        if list.is_empty() {
            self.model.manual.remove(id);
        }
        self.rebuild();
        Ok(())
    }

    /// Builds the bundle again, and replaces the preview.
    fn rebuild(&mut self) {
        self.preview = self.model.build();
    }
}

impl Model {
    /// Returns the manual redactions of a part.
    fn manual_redactions(&self, id: &PartId) -> &[String] {
        self.manual.get(id).map_or(&[], Vec::as_slice)
    }

    /// Returns the candidate part with this ID.
    fn candidate(&self, id: &PartId) -> Result<&CandidatePart, Error> {
        self.parts
            .iter()
            .find(|part| part.id == *id)
            .ok_or_else(|| Error::UnknownPart(id.clone()))
    }

    /// Returns the screenshot of a part. Refuses an unknown part, and a part
    /// that is not a screenshot.
    fn screenshot(&self, id: &PartId) -> Result<&Screenshot, Error> {
        match &self.candidate(id)?.content {
            PartContent::Image(screenshot) => Ok(screenshot),
            PartContent::Text(_) | PartContent::Binary { .. } => Err(Error::NotImage(id.clone())),
        }
    }

    /// Returns the text of a part before redaction. Refuses a binary part.
    fn source_text(&self, id: &PartId) -> Result<&str, Error> {
        match id.as_str() {
            TEXT_PART => Ok(&self.text),
            POINTER_PART => Ok(&self.pointer),
            _ => match &self.candidate(id)?.content {
                PartContent::Text(text) => Ok(text),
                PartContent::Binary { .. } | PartContent::Image(_) => {
                    Err(Error::BinaryPart(id.clone()))
                }
            },
        }
    }

    /// Returns the byte ranges of the manual redactions of a part in its text.
    fn manual_ranges(&self, id: &PartId, source: &str) -> Vec<Range<usize>> {
        self.manual_redactions(id)
            .iter()
            .flat_map(|literal| {
                source
                    .match_indices(literal.as_str())
                    .map(|(start, found)| start..start + found.len())
            })
            .collect()
    }

    /// Returns whether a candidate part is in the bundle.
    fn is_on(&self, part: &CandidatePart) -> bool {
        part.default == PartDefault::Required || self.selected.contains(&part.id)
    }

    /// Returns the redaction context for the current selection of the domain
    /// part.
    fn effective_context(&self) -> Context {
        let mut context = self.context.clone();
        if self
            .parts
            .iter()
            .any(|part| part.domain && self.is_on(part))
        {
            context.domain = Domain::Shown;
        }
        context
    }

    /// Builds the bundle and its preview.
    fn build(&self) -> Preview {
        let context = self.effective_context();
        let mut builder =
            BundleBuilder::new(self.report_id, self.kind.clone(), self.author.clone());
        for (key, value) in &self.metadata {
            builder = builder.metadata(key, value);
        }
        let mut marks = BTreeMap::new();
        let text_id = PartId::new(TEXT_PART);
        let manual = self.manual_ranges(&text_id, &self.text);
        let text = redact_text(&self.text, &context, &manual)
            .expect("manual ranges come from matches in the text");
        builder = builder.part(text_part(
            &mut marks,
            text_id,
            "Text",
            Consent::Required,
            text,
        ));
        let pointer_id = PartId::new(POINTER_PART);
        let manual = self.manual_ranges(&pointer_id, &self.pointer);
        let pointer = redact_pointer(&self.pointer, &context, &manual)
            .expect("manual ranges come from matches in the pointer");
        builder = builder.part(text_part(
            &mut marks,
            pointer_id,
            "Pointer",
            Consent::Required,
            pointer,
        ));
        for part in self.parts.iter().filter(|part| self.is_on(part)) {
            builder = builder.part(self.bundle_part(&mut marks, part, &context));
        }
        let bundle = builder
            .build()
            .expect("the draft checked that the part IDs are unique");
        Preview::new(bundle, marks)
    }

    /// Returns the bundle part of an included candidate part.
    fn bundle_part(
        &self,
        marks: &mut BTreeMap<PartId, Vec<Range<usize>>>,
        part: &CandidatePart,
        context: &Context,
    ) -> Part {
        match &part.content {
            PartContent::Text(text) => {
                let consent = match part.default {
                    PartDefault::Required => Consent::Required,
                    PartDefault::Off => Consent::Selected,
                };
                let redacted = redact_text(text, context, &self.manual_ranges(&part.id, text))
                    .expect("manual ranges come from matches in the part");
                let mut out = text_part(marks, part.id.clone(), &part.title, consent, redacted);
                out.media_type.clone_from(&part.media_type);
                out
            }
            PartContent::Binary { bytes, .. } => Part {
                id: part.id.clone(),
                title: part.title.clone(),
                media_type: part.media_type.clone(),
                consent: Consent::SelectedUnredacted,
                redactions: BTreeMap::new(),
                bytes: bytes.clone(),
            },
            PartContent::Image(_) => {
                let (edits, rendered) = self
                    .images
                    .get(&part.id)
                    .expect("each image part has edits");
                let mut redactions = BTreeMap::new();
                if !edits.blurs.is_empty() {
                    redactions.insert(RedactionCategory::Manual, edits.blurs.len() as u64);
                }
                Part {
                    id: part.id.clone(),
                    title: part.title.clone(),
                    media_type: PNG_TYPE.to_owned(),
                    consent: Consent::SelectedUnredacted,
                    redactions,
                    bytes: rendered.png.clone(),
                }
            }
        }
    }
}

/// Returns the initial edits of a candidate screenshot part, with their
/// result, or `None` for a part that is not a screenshot.
fn initial_image(part: &CandidatePart) -> Option<(PartId, (ImageEdits, Rendered))> {
    let PartContent::Image(screenshot) = &part.content else {
        return None;
    };
    let edits = ImageEdits::initial(screenshot);
    let rendered = Rendered::new(screenshot, &edits);
    Some((part.id.clone(), (edits, rendered)))
}

/// Returns a text part from a redaction, and records its marks.
fn text_part(
    marks: &mut BTreeMap<PartId, Vec<Range<usize>>>,
    id: PartId,
    title: &str,
    consent: Consent,
    redacted: Redacted,
) -> Part {
    let redactions = redacted.counts();
    marks.insert(
        id.clone(),
        redacted.marks.into_iter().map(|mark| mark.range).collect(),
    );
    Part {
        id,
        title: title.into(),
        media_type: TEXT_MEDIA_TYPE.into(),
        consent,
        redactions,
        bytes: redacted.text.into_bytes(),
    }
}

/// Returns whether the sheet makes the part itself.
fn is_sheet_part(id: &PartId) -> bool {
    matches!(id.as_str(), TEXT_PART | POINTER_PART)
}

/// Refuses a reserved or a duplicate part ID, and a required binary part.
fn check_parts(parts: &[CandidatePart]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for part in parts {
        if is_sheet_part(&part.id) {
            return Err(Error::ReservedPart(part.id.clone()));
        }
        if !seen.insert(&part.id) {
            return Err(Error::DuplicatePart(part.id.clone()));
        }
        if part.default == PartDefault::Required
            && matches!(
                part.content,
                PartContent::Binary { .. } | PartContent::Image(_)
            )
        {
            return Err(Error::RequiredBinary(part.id.clone()));
        }
    }
    Ok(())
}

/// The preview of a bundle: the bundle, its encoded bytes, and the byte range
/// of each redaction mark in each text part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// The bundle.
    bundle: Bundle,
    /// The encoded bytes of the bundle.
    bytes: Vec<u8>,
    /// The byte ranges of the marks in the bytes of each text part.
    marks: BTreeMap<PartId, Vec<Range<usize>>>,
    /// The decoded image of each PNG part of a loaded bundle.
    images: BTreeMap<PartId, Image>,
}

impl Preview {
    /// Makes the preview of a bundle that a draft built.
    fn new(bundle: Bundle, marks: BTreeMap<PartId, Vec<Range<usize>>>) -> Self {
        let bytes = bundle.encode();
        Self {
            bundle,
            bytes,
            marks,
            images: BTreeMap::new(),
        }
    }

    /// Makes the preview of a decoded file.
    ///
    /// A file holds no marks, so the preview marks each token of a category
    /// that the manifest counts in the part.
    pub(crate) fn from_decoded(bundle: Bundle, bytes: Vec<u8>) -> Self {
        let marks = bundle
            .parts()
            .filter_map(|(entry, part)| {
                let text = str::from_utf8(part).ok()?;
                Some((entry.id.clone(), token_ranges(entry, text)))
            })
            .collect();
        let images = bundle
            .parts()
            .filter(|(entry, _)| entry.media_type == PNG_TYPE)
            .filter_map(|(entry, part)| Some((entry.id.clone(), Image::decode_png(part).ok()?)))
            .collect();
        Self {
            bundle,
            bytes,
            marks,
            images,
        }
    }

    /// Returns the bundle.
    pub const fn bundle(&self) -> &Bundle {
        &self.bundle
    }

    /// Returns the encoded bytes of the bundle: the bytes of a saved file.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the decoded image of a PNG part of a loaded bundle.
    pub fn image(&self, id: &PartId) -> Option<&Image> {
        self.images.get(id)
    }

    /// Returns the byte ranges of the redaction marks in the bytes of a part.
    pub fn marks(&self, id: &PartId) -> &[Range<usize>] {
        self.marks.get(id).map_or(&[], Vec::as_slice)
    }
}

/// Returns the byte ranges of the tokens of each category that a manifest entry
/// counts, in text order.
fn token_ranges(entry: &PartEntry, text: &str) -> Vec<Range<usize>> {
    let tokens: BTreeSet<&str> = entry
        .redactions
        .keys()
        .map(|category: &RedactionCategory| token(*category))
        .collect();
    let mut ranges: Vec<Range<usize>> = tokens
        .iter()
        .flat_map(|token| {
            text.match_indices(token)
                .map(|(start, found)| start..start + found.len())
        })
        .collect();
    ranges.sort_by_key(|range| range.start);
    ranges
}
