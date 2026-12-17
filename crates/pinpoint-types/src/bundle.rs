//! The bundle, its builder, and its encoding as one file.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::{
    error::Error,
    manifest::{
        Author, Consent, FORMAT_VERSION, KindId, Manifest, PartEntry, PartId, RedactionCategory,
        ReportId,
    },
};

/// The first bytes of each encoded bundle.
pub const MAGIC: &[u8; 8] = b"PINPOINT";

/// The byte size of a frame length: a little-endian `u64`.
pub const LENGTH_SIZE: usize = size_of::<u64>();

/// The byte size of the header of an encoded bundle: the magic and the format
/// version.
pub const HEADER_SIZE: usize = MAGIC.len() + size_of::<u32>();

/// One part that the builder adds to a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The ID of the part. The IDs in one bundle are unique.
    pub id: PartId,
    /// The title of the part, as the sheet shows it.
    pub title: String,
    /// The media type of the bytes.
    pub media_type: String,
    /// The consent record of the part.
    pub consent: Consent,
    /// The count of the redactions in the bytes, by category.
    pub redactions: BTreeMap<RedactionCategory, u64>,
    /// The bytes of the part, after redaction.
    pub bytes: Vec<u8>,
}

/// Builds a bundle from its parts, and computes the hash and the size of each
/// part.
///
/// Build the bundle again after each edit. The manifest then holds the hash of
/// the edited bytes.
#[derive(Debug, Clone)]
pub struct BundleBuilder {
    /// The ID of the bug report.
    report_id: ReportId,
    /// The kind of the bug report.
    kind: KindId,
    /// The author of the text.
    author: Author,
    /// The metadata map of the manifest.
    metadata: BTreeMap<String, String>,
    /// The parts, in the order of the bundle.
    parts: Vec<Part>,
}

impl BundleBuilder {
    /// Starts a bundle without parts and with an empty metadata map.
    pub const fn new(report_id: ReportId, kind: KindId, author: Author) -> Self {
        Self {
            report_id,
            kind,
            author,
            metadata: BTreeMap::new(),
            parts: Vec::new(),
        }
    }

    /// Sets one entry of the metadata map, and replaces an earlier value of the
    /// same key.
    #[must_use]
    pub fn metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Adds a part after the parts that the builder holds.
    #[must_use]
    pub fn part(mut self, part: Part) -> Self {
        self.parts.push(part);
        self
    }

    /// Builds the bundle. Refuses two parts with the same ID.
    pub fn build(self) -> Result<Bundle, Error> {
        let mut entries = Vec::with_capacity(self.parts.len());
        let mut bytes = Vec::with_capacity(self.parts.len());
        for part in self.parts {
            entries.push(PartEntry {
                id: part.id,
                title: part.title,
                media_type: part.media_type,
                sha256: sha256_hex(&part.bytes),
                size: byte_size(&part.bytes),
                consent: part.consent,
                redactions: part.redactions,
            });
            bytes.push(part.bytes);
        }
        check_unique(&entries)?;
        Ok(Bundle {
            manifest: Manifest {
                format_version: FORMAT_VERSION,
                report_id: self.report_id,
                kind: self.kind,
                author: self.author,
                parts: entries,
                metadata: self.metadata,
            },
            parts: bytes,
        })
    }
}

/// A bug report bundle: the manifest and the bytes of each part.
///
/// A bundle is always valid: the manifest holds the current format version,
/// unique part IDs, and the size and the hash of the bytes of each part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// The manifest.
    manifest: Manifest,
    /// The bytes of each part, in the order of the manifest entries.
    parts: Vec<Vec<u8>>,
}

impl Bundle {
    /// Returns the manifest.
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Returns the bytes of the part with this ID.
    pub fn part_bytes(&self, id: &PartId) -> Option<&[u8]> {
        self.parts()
            .find(|(entry, _)| entry.id == *id)
            .map(|(_, bytes)| bytes)
    }

    /// Returns the entry and the bytes of each part, in bundle order.
    pub fn parts(&self) -> impl Iterator<Item = (&PartEntry, &[u8])> {
        self.manifest
            .parts
            .iter()
            .zip(self.parts.iter().map(Vec::as_slice))
    }

    /// Returns the JSON of the manifest, as the encoded bundle holds it in its
    /// manifest frame.
    pub fn manifest_json(&self) -> Vec<u8> {
        serde_json::to_vec(&self.manifest)
            .expect("a manifest holds only strings, integers, and string-keyed maps")
    }

    /// Returns the SHA-256 of [`Bundle::manifest_json`], as lowercase hex.
    ///
    /// The manifest holds the hash of each part, so this hash identifies the
    /// whole bundle. The receipt of an upload holds it.
    pub fn manifest_sha256(&self) -> String {
        sha256_hex(&self.manifest_json())
    }

    /// Encodes the bundle as the bytes of one file.
    ///
    /// The encoding is deterministic: the same bundle always gives the same
    /// bytes.
    pub fn encode(&self) -> Vec<u8> {
        let manifest = self.manifest_json();
        let size = MAGIC.len()
            + size_of::<u32>()
            + LENGTH_SIZE
            + manifest.len()
            + self
                .parts
                .iter()
                .map(|bytes| LENGTH_SIZE + bytes.len())
                .sum::<usize>();
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        write_frame(&mut out, &manifest);
        for bytes in &self.parts {
            write_frame(&mut out, bytes);
        }
        out
    }

    /// Decodes the bytes of a bundle file.
    ///
    /// Refuses another format version, a truncated or extended file, a part
    /// count that differs from the manifest, a duplicate part ID, and each part
    /// whose size or hash differs from its manifest entry.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader { rest: bytes };
        if reader.take(MAGIC.len()).map_err(|_| Error::Magic)? != MAGIC {
            return Err(Error::Magic);
        }
        let version: [u8; 4] = reader
            .take(size_of::<u32>())?
            .try_into()
            .expect("take returns the requested byte count");
        check_version(u32::from_le_bytes(version))?;
        let manifest: Manifest = serde_json::from_slice(reader.frame()?)?;
        check_version(manifest.format_version)?;
        let mut parts = Vec::with_capacity(manifest.parts.len());
        while !reader.rest.is_empty() {
            parts.push(reader.frame()?.to_vec());
        }
        if parts.len() != manifest.parts.len() {
            return Err(Error::PartCount {
                manifest: manifest.parts.len(),
                found: parts.len(),
            });
        }
        check_unique(&manifest.parts)?;
        for (entry, bytes) in manifest.parts.iter().zip(&parts) {
            check_part(entry, bytes)?;
        }
        Ok(Self { manifest, parts })
    }
}

/// Reads the frames of an encoded bundle.
struct Reader<'a> {
    /// The bytes that the reader has not read.
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reads `len` bytes.
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if self.rest.len() < len {
            return Err(Error::Truncated);
        }
        let (head, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(head)
    }

    /// Reads one frame: a little-endian `u64` length, then that count of bytes.
    fn frame(&mut self) -> Result<&'a [u8], Error> {
        let len: [u8; LENGTH_SIZE] = self
            .take(LENGTH_SIZE)?
            .try_into()
            .expect("take returns the requested byte count");
        let len = u64::from_le_bytes(len);
        let len = usize::try_from(len).map_err(|_| Error::FrameLength(len))?;
        self.take(len)
    }
}

/// Appends one frame to `out`.
fn write_frame(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&byte_size(bytes).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Returns the byte size of `bytes` as a `u64`.
fn byte_size(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).expect("a usize fits in a u64 on each supported target")
}

/// Returns the SHA-256 of `bytes` as lowercase hex, as the manifest records
/// the hash of each part.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Checks the header of an encoded bundle, the first [`HEADER_SIZE`] bytes,
/// for a reader that reads the frames one by one, such as the server of an
/// upload.
pub fn check_header(header: &[u8; HEADER_SIZE]) -> Result<(), Error> {
    let (magic, version) = header.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(Error::Magic);
    }
    let version: [u8; 4] = version
        .try_into()
        .expect("the header holds four bytes after the magic");
    check_version(u32::from_le_bytes(version))
}

/// Parses and checks the JSON of a manifest frame, for a reader that reads the
/// frames one by one. Refuses another format version and a duplicate part ID.
pub fn parse_manifest(json: &[u8]) -> Result<Manifest, Error> {
    let manifest: Manifest = serde_json::from_slice(json)?;
    check_version(manifest.format_version)?;
    check_unique(&manifest.parts)?;
    Ok(manifest)
}

/// Refuses each format version other than [`FORMAT_VERSION`].
const fn check_version(found: u32) -> Result<(), Error> {
    if found == FORMAT_VERSION {
        Ok(())
    } else {
        Err(Error::FormatVersion {
            found,
            expected: FORMAT_VERSION,
        })
    }
}

/// Refuses two entries with the same part ID.
fn check_unique(entries: &[PartEntry]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for entry in entries {
        if !seen.insert(&entry.id) {
            return Err(Error::DuplicatePart(entry.id.clone()));
        }
    }
    Ok(())
}

/// Refuses part bytes whose size or hash differs from the manifest entry.
fn check_part(entry: &PartEntry, bytes: &[u8]) -> Result<(), Error> {
    let found = byte_size(bytes);
    if found != entry.size {
        return Err(Error::PartSize {
            id: entry.id.clone(),
            expected: entry.size,
            found,
        });
    }
    if sha256_hex(bytes) != entry.sha256 {
        return Err(Error::PartHash(entry.id.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    /// Returns a text part with the given ID and bytes.
    fn text_part(id: &str, bytes: &[u8]) -> Part {
        Part {
            id: PartId::new(id),
            title: id.to_uppercase(),
            media_type: "text/plain; charset=utf-8".into(),
            consent: Consent::Required,
            redactions: BTreeMap::from([(RedactionCategory::HomePath, 2)]),
            bytes: bytes.to_vec(),
        }
    }

    /// Returns a builder with a text part, a pointer part, and a binary part.
    fn builder() -> BundleBuilder {
        BundleBuilder::new(
            ReportId::from_uuid(Uuid::from_u128(0x1234)),
            KindId::new("app_bug"),
            Author::Agent {
                model: "test-model".into(),
            },
        )
        .metadata("rule_id", "R1")
        .part(text_part("text", b"The finding is wrong."))
        .part(text_part("pointer", b"#/findings/F1"))
        .part(Part {
            id: PartId::new("audit"),
            title: "Full audit report".into(),
            media_type: "application/vnd.sqlite3".into(),
            consent: Consent::SelectedUnredacted,
            redactions: BTreeMap::new(),
            bytes: (0..=255).collect(),
        })
    }

    /// Returns the encoded bytes of the test bundle.
    fn encoded() -> Vec<u8> {
        builder().build().unwrap().encode()
    }

    /// Returns the byte offset of the first byte of the last part frame's
    /// bytes.
    fn last_part_offset(bytes: &[u8]) -> usize {
        bytes.len() - 256
    }

    /// Re-encodes a bundle with a changed manifest, keeping the part frames.
    fn with_manifest(bundle: &Bundle, manifest: &Manifest) -> Vec<u8> {
        let changed = Bundle {
            manifest: manifest.clone(),
            parts: bundle.parts.clone(),
        };
        changed.encode()
    }

    #[test]
    fn round_trip() {
        let bundle = builder().build().unwrap();
        let decoded = Bundle::decode(&bundle.encode()).unwrap();
        assert_eq!(decoded, bundle);
        assert_eq!(
            decoded.part_bytes(&PartId::new("pointer")),
            Some(&b"#/findings/F1"[..])
        );
        let entry = decoded.manifest().part(&PartId::new("text")).unwrap();
        assert_eq!(entry.size, 21);
        assert_eq!(entry.sha256, sha256_hex(b"The finding is wrong."));
    }

    #[test]
    fn manifest_json_round_trip() {
        let manifest = builder().build().unwrap().manifest().clone();
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(json.contains(r#""author":{"type":"agent","model":"test-model"}"#));
        assert!(json.contains(r#""consent":"selected_unredacted""#));
        assert!(json.contains(r#""redactions":{"home_path":2}"#));
        let back: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, manifest);
    }

    #[test]
    fn same_input_gives_same_bytes() {
        assert_eq!(encoded(), encoded());
        let bundle = builder().build().unwrap();
        assert_eq!(
            Bundle::decode(&bundle.encode()).unwrap().encode(),
            bundle.encode()
        );
    }

    #[test]
    fn manifest_comes_first() {
        let bytes = encoded();
        assert_eq!(&bytes[..8], MAGIC);
        let json_start = MAGIC.len() + 4 + LENGTH_SIZE;
        assert_eq!(bytes[json_start], b'{');
    }

    #[test]
    fn edit_changes_hash() {
        let first = builder().build().unwrap();
        let edited = BundleBuilder::new(
            first.manifest().report_id,
            first.manifest().kind.clone(),
            first.manifest().author.clone(),
        )
        .part(text_part("text", b"The finding is right."))
        .build()
        .unwrap();
        let id = PartId::new("text");
        assert_ne!(
            first.manifest().part(&id).unwrap().sha256,
            edited.manifest().part(&id).unwrap().sha256
        );
    }

    #[test]
    fn flipped_part_byte_fails() {
        let mut bytes = encoded();
        let offset = last_part_offset(&bytes) + 10;
        bytes[offset] ^= 1;
        assert!(matches!(
            Bundle::decode(&bytes),
            Err(Error::PartHash(id)) if id.as_str() == "audit"
        ));
    }

    #[test]
    fn each_flipped_byte_fails() {
        let original = builder().build().unwrap();
        let bytes = original.encode();
        for offset in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[offset] ^= 0x80;
            if let Ok(decoded) = Bundle::decode(&changed) {
                assert_ne!(decoded, original, "a flip at byte {offset} was lost");
            }
        }
    }

    #[test]
    fn wrong_header_version_fails() {
        let mut bytes = encoded();
        bytes[MAGIC.len()] = 2;
        assert!(matches!(
            Bundle::decode(&bytes),
            Err(Error::FormatVersion {
                found: 2,
                expected: FORMAT_VERSION
            })
        ));
    }

    #[test]
    fn wrong_manifest_version_fails() {
        let bundle = builder().build().unwrap();
        let mut manifest = bundle.manifest().clone();
        manifest.format_version = 7;
        assert!(matches!(
            Bundle::decode(&with_manifest(&bundle, &manifest)),
            Err(Error::FormatVersion { found: 7, .. })
        ));
    }

    #[test]
    fn bad_magic_fails() {
        let mut bytes = encoded();
        bytes[0] = b'X';
        assert!(matches!(Bundle::decode(&bytes), Err(Error::Magic)));
        assert!(matches!(Bundle::decode(b"PIN"), Err(Error::Magic)));
    }

    #[test]
    fn extra_part_fails() {
        let mut bytes = encoded();
        write_frame(&mut bytes, b"extra");
        assert!(matches!(
            Bundle::decode(&bytes),
            Err(Error::PartCount {
                manifest: 3,
                found: 4
            })
        ));
    }

    #[test]
    fn missing_part_fails() {
        let bundle = builder().build().unwrap();
        let mut bytes = bundle.encode();
        bytes.truncate(bytes.len() - 256 - LENGTH_SIZE);
        assert!(matches!(
            Bundle::decode(&bytes),
            Err(Error::PartCount {
                manifest: 3,
                found: 2
            })
        ));
    }

    #[test]
    fn extra_manifest_entry_fails() {
        let bundle = builder().build().unwrap();
        let mut manifest = bundle.manifest().clone();
        let mut entry = manifest.parts[0].clone();
        entry.id = PartId::new("logs");
        manifest.parts.push(entry);
        assert!(matches!(
            Bundle::decode(&with_manifest(&bundle, &manifest)),
            Err(Error::PartCount {
                manifest: 4,
                found: 3
            })
        ));
    }

    #[test]
    fn truncated_fails() {
        let bytes = encoded();
        assert!(matches!(
            Bundle::decode(&bytes[..bytes.len() - 1]),
            Err(Error::Truncated)
        ));
    }

    #[test]
    fn wrong_size_fails() {
        let bundle = builder().build().unwrap();
        let mut manifest = bundle.manifest().clone();
        manifest.parts[1].size += 1;
        assert!(matches!(
            Bundle::decode(&with_manifest(&bundle, &manifest)),
            Err(Error::PartSize {
                expected: 14,
                found: 13,
                ..
            })
        ));
    }

    #[test]
    fn duplicate_part_fails() {
        let duplicate = builder().part(text_part("text", b"again")).build();
        assert!(matches!(duplicate, Err(Error::DuplicatePart(id)) if id.as_str() == "text"));

        let bundle = builder().build().unwrap();
        let mut manifest = bundle.manifest().clone();
        manifest.parts[1] = manifest.parts[0].clone();
        assert!(matches!(
            Bundle::decode(&with_manifest(&bundle, &manifest)),
            Err(Error::DuplicatePart(_))
        ));
    }
}
