//! The client trait, which a product implements to give the sheet its captured
//! context.

use pinpoint_redact::Context;
use pinpoint_types::{KindId, PartId};

use crate::{assistant::AssistantOffer, image::Screenshot, point::Target};

/// The client trait: the product gives the sheet the context that it captured
/// at the press of "Report bug".
///
/// The sheet reads the capture once, when it opens, and reads the account line
/// again on each frame. Point mode reads the targets on each frame, and uses
/// the targets of the frame of a click. Each method returns data that the
/// product holds. No method does I/O.
pub trait ReportHost {
    /// Returns the kinds of a bug report, in the order of the kind choice. The
    /// first kind is the default.
    fn kinds(&self) -> Vec<Kind>;

    /// Returns the pointer: the address of the item with the problem, before
    /// redaction.
    fn pointer(&self) -> String;

    /// Returns the candidate parts that the product captured, in the order of
    /// the sheet and of the bundle. The IDs `text` and `pointer` are reserved
    /// for the parts that the sheet makes.
    fn parts(&self) -> Vec<CandidatePart>;

    /// Returns the redaction context. The domain terms in it apply while the
    /// person has not selected the domain part.
    fn redaction_context(&self) -> Context;

    /// Returns the account that a submit uses, as the account line shows it.
    fn account(&self) -> SubmitAccount;

    /// Returns the entries of the metadata map, such as a rule ID.
    fn metadata(&self) -> Vec<(String, String)>;

    /// Returns the targets of point mode: the items of the window that the
    /// person can point at, in the order that the window drew them. A product
    /// without targets gives none, and the person can still select a region.
    fn targets(&self) -> Vec<Target> {
        Vec::new()
    }

    /// Returns whether the product offers a draft assistant. The sheet reads
    /// the offer once, when it opens. The host runs the assistant itself, as a
    /// [`DraftAssistant`](crate::DraftAssistant), for the effects of the sheet.
    fn draft_assistant(&self) -> AssistantOffer {
        AssistantOffer::Absent
    }
}

/// The account that a submit uses, as the account line shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitAccount {
    /// The person is signed in to this account, such as `name@example.com`.
    SignedIn(String),
    /// The person is signed out, and can sign in to submit.
    SignedOut,
    /// The product cannot submit, such as a build without a server. The
    /// reason is one sentence, such as `This build has no server.`
    Unavailable(String),
}

/// One kind of a bug report, as the kind choice shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kind {
    /// The ID of the kind in the manifest.
    pub id: KindId,
    /// The label of the kind choice.
    pub label: String,
}

/// One part that the product captured. The person decides whether an optional
/// part goes into the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatePart {
    /// The ID of the part in the bundle.
    pub id: PartId,
    /// The title of the part, as the sheet and the manifest show it.
    pub title: String,
    /// The media type of the bytes.
    pub media_type: String,
    /// Whether the part is a required part or an optional part.
    pub default: PartDefault,
    /// Whether the part is the domain part. While the person has not selected
    /// the domain part, redaction removes the domain terms.
    pub domain: bool,
    /// The content of the part.
    pub content: PartContent,
}

/// The default state of a candidate part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartDefault {
    /// The part is always in the bundle, such as the versions.
    Required,
    /// The part is off until the person selects it.
    Off,
}

/// The content of a candidate part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartContent {
    /// A text part. Redaction applies to it, and the sheet shows a byte
    /// preview.
    Text(String),
    /// A binary part. Redaction does not apply to it, and the sheet shows only
    /// its size and its summary. A binary part is always optional.
    Binary {
        /// A summary of the bytes, such as the tables of an SQLite file.
        summary: String,
        /// The bytes of the part.
        bytes: Vec<u8>,
    },
    /// A screenshot. The sheet shows the image with a crop tool and a blur
    /// tool, and the part holds the PNG of the crop. Automatic redaction does
    /// not apply to an image, so a screenshot is a binary part: it is always
    /// optional, and its inclusion needs a separate confirmation.
    Image(Screenshot),
}
