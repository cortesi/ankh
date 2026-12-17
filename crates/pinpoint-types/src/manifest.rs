//! The manifest of a bug report bundle, and the types that it holds.

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The version of the bundle format that this crate writes and reads.
///
/// The encoded header and the manifest both hold it. A decode refuses every
/// other version.
pub const FORMAT_VERSION: u32 = 1;

/// The ID of one bug report.
///
/// The client makes it as a UUID when the bug report starts. The upload uses it
/// again as its idempotency key, so a repeated upload of the same bug report
/// does not make a second record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReportId(Uuid);

impl ReportId {
    /// Wraps a UUID that the client made.
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Returns the UUID.
    pub const fn uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for ReportId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The kind of a bug report, such as an app bug or an idea.
///
/// The product defines the set of kinds. `pinpoint` stores the string and does
/// not interpret it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KindId(String);

impl KindId {
    /// Makes a kind from the string of the product.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the string of the kind.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KindId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The ID of one part in a bundle, such as `text` or `screenshot`.
///
/// The IDs of the parts in one bundle are unique.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PartId(String);

impl PartId {
    /// Makes a part ID.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the string of the part ID.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PartId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The author of the text of a bug report.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Author {
    /// The person wrote the text.
    Person,
    /// An agent wrote the text for the person.
    Agent {
        /// The model of the agent.
        model: String,
    },
}

/// The consent record of one part: how the part entered the bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Consent {
    /// The product always includes the part, such as the text, the pointer, or
    /// the versions.
    Required,
    /// The person selected the part.
    Selected,
    /// The person selected a binary part, and confirmed that it goes out
    /// without redaction.
    ///
    /// A binary part has no byte preview, and redaction does not apply to it.
    /// An example is a full SQLite file.
    SelectedUnredacted,
}

/// The category of one redaction.
///
/// The manifest counts the redactions of each part by category, and
/// `pinpoint-redact` marks each redaction with its category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionCategory {
    /// A home directory path.
    HomePath,
    /// The name of a local user.
    UserName,
    /// An email address.
    Email,
    /// A key, a token, or another secret.
    Key,
    /// A domain term, while the person has not selected the domain part.
    Domain,
    /// A query value of a pointer, while the person has not selected the domain
    /// part.
    QueryValue,
    /// A range that the person selected for redaction.
    Manual,
}

/// The entry of one part in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartEntry {
    /// The ID of the part.
    pub id: PartId,
    /// The title of the part, as the sheet shows it.
    pub title: String,
    /// The media type of the bytes, such as `text/plain; charset=utf-8`.
    pub media_type: String,
    /// The SHA-256 of the bytes, as lowercase hex.
    pub sha256: String,
    /// The byte size of the part.
    pub size: u64,
    /// The consent record of the part.
    pub consent: Consent,
    /// The count of the redactions in the part, by category. A category without
    /// a redaction has no entry.
    pub redactions: BTreeMap<RedactionCategory, u64>,
}

/// The index of a bundle.
///
/// The JSON form of the manifest is deterministic: the fields keep their
/// declared order, the parts keep the order of the builder, and the maps sort
/// by key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// The bundle format version. A decoded manifest always holds
    /// [`FORMAT_VERSION`].
    pub format_version: u32,
    /// The ID of the bug report.
    pub report_id: ReportId,
    /// The kind of the bug report.
    pub kind: KindId,
    /// The author of the text.
    pub author: Author,
    /// One entry for each part, in the order of the part bytes in the encoded
    /// bundle.
    pub parts: Vec<PartEntry>,
    /// The metadata map, where a product stores its own links, such as a rule
    /// ID.
    pub metadata: BTreeMap<String, String>,
}

impl Manifest {
    /// Returns the entry of the part with this ID.
    pub fn part(&self, id: &PartId) -> Option<&PartEntry> {
        self.parts.iter().find(|entry| entry.id == *id)
    }
}
