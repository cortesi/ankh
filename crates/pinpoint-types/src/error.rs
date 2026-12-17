//! The error type of `pinpoint-types`.

use thiserror::Error;

use crate::manifest::PartId;

/// A refusal to build or decode a bundle.
#[derive(Debug, Error)]
pub enum Error {
    /// The bytes do not start with the bundle magic.
    #[error("the file is not a pinpoint bug report bundle")]
    Magic,
    /// The header or the manifest holds a format version that this crate does
    /// not read.
    #[error("bundle format version {found} is not supported: expected {expected}")]
    FormatVersion {
        /// The version in the bundle.
        found: u32,
        /// The version of this crate.
        expected: u32,
    },
    /// The bytes end before the end of a frame.
    #[error("the bundle is truncated")]
    Truncated,
    /// A frame length does not fit the address space of this target.
    #[error("a frame length of {0} bytes is too large for this target")]
    FrameLength(u64),
    /// The manifest is not valid JSON of the manifest type.
    #[error("the manifest is not valid: {0}")]
    Manifest(#[from] serde_json::Error),
    /// The count of part frames differs from the count of manifest entries.
    #[error("the manifest lists {manifest} parts, but the bundle holds {found}")]
    PartCount {
        /// The count of entries in the manifest.
        manifest: usize,
        /// The count of part frames in the bundle.
        found: usize,
    },
    /// Two parts have the same ID.
    #[error("two parts have the ID {0}")]
    DuplicatePart(PartId),
    /// The bytes of a part have a size other than the size in the manifest.
    #[error("part {id} has {found} bytes, but the manifest records {expected}")]
    PartSize {
        /// The ID of the part.
        id: PartId,
        /// The size in the manifest.
        expected: u64,
        /// The size of the bytes.
        found: u64,
    },
    /// The bytes of a part have a hash other than the hash in the manifest.
    #[error("the hash of part {0} differs from the manifest")]
    PartHash(PartId),
}
