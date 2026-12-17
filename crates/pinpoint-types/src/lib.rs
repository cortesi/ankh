//! The bug report bundle format of `pinpoint`: the manifest, the parts, and the
//! consent record of each part. The client and the server use these types.
//!
//! [`BundleBuilder`] takes the parts and computes the hash and the size of each
//! part. [`Bundle::encode`] writes the bundle as the bytes of one file, and
//! [`Bundle::decode`] reads them again and verifies each part against the
//! manifest. The preview, the saved file, and the upload use the same bytes.
//!
//! # Encoding
//!
//! A bundle file is a small length-prefixed format of this crate. All integers
//! are little-endian.
//!
//! 1. The magic [`MAGIC`], 8 bytes.
//! 2. The format version [`FORMAT_VERSION`], a `u32`.
//! 3. The manifest frame: a `u64` length, then the JSON of the [`Manifest`].
//! 4. One part frame for each manifest entry, in manifest order: a `u64`
//!    length, then the bytes.
//!
//! The file ends after the last part frame. The format is deterministic,
//! because it holds no time, owner, mode, or compression setting, and the JSON
//! of the manifest has a fixed field and key order. Part bytes are raw, so a
//! large binary part, such as an SQLite file, adds only its frame length to the
//! file. The manifest comes first, so a reader can show the index before it
//! reads the parts.
//!
//! A tar or a zip file can hold the same data, but each needs fixed values for
//! its metadata fields to be deterministic, and zip puts its index at the end.
//! Neither gives the reader of a bundle more than the frames do, and each adds
//! a dependency that must build for `wasm32-unknown-unknown`.

pub mod admin;
pub mod api;
mod bundle;
mod error;
mod manifest;

pub use bundle::{
    Bundle, BundleBuilder, HEADER_SIZE, LENGTH_SIZE, MAGIC, Part, check_header, parse_manifest,
    sha256_hex,
};
pub use error::Error;
pub use manifest::{
    Author, Consent, FORMAT_VERSION, KindId, Manifest, PartEntry, PartId, RedactionCategory,
    ReportId,
};
