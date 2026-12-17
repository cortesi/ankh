//! Deterministic bug reports for the tests and the demo stack of `pinpoint`.
//!
//! Each function returns the same bundle on each call, so a test can compare
//! the bytes of an upload, and a retry of it, with a fixed value.

use std::collections::BTreeMap;

use pinpoint_types::{Author, Bundle, BundleBuilder, Consent, KindId, Part, PartId, ReportId};
use uuid::Uuid;

/// The kind of the deterministic bug reports.
pub const KIND: &str = "app_bug";

/// Returns the report ID of the deterministic bug report `index`.
pub const fn report_id(index: u16) -> ReportId {
    ReportId::from_uuid(Uuid::from_u128(
        0x7069_6e70_6f69_6e74_0000_0000_0000_0000 | index as u128,
    ))
}

/// Returns the deterministic bug report `index`: a text, a pointer, the
/// versions, and an optional binary part of `binary_size` bytes when it is
/// not zero.
pub fn bundle(index: u16, binary_size: usize) -> Bundle {
    let mut builder = BundleBuilder::new(report_id(index), KindId::new(KIND), Author::Person)
        .metadata("product", "ankh-testdata::reports")
        .part(text_part(
            "text",
            "Text",
            Consent::Required,
            &format!("The finding of report {index} is wrong."),
        ))
        .part(text_part(
            "pointer",
            "Pointer",
            Consent::Required,
            &format!("#/findings/F{index}"),
        ))
        .part(text_part(
            "versions",
            "Versions",
            Consent::Required,
            "app 1.0.0\nmethod 1\n",
        ));
    if binary_size > 0 {
        builder = builder.part(Part {
            id: PartId::new("audit"),
            title: "Full audit report".into(),
            media_type: "application/vnd.sqlite3".into(),
            consent: Consent::SelectedUnredacted,
            redactions: BTreeMap::new(),
            bytes: binary_bytes(binary_size),
        });
    }
    builder
        .build()
        .expect("the deterministic parts have unique IDs")
}

/// Returns `size` deterministic bytes for a binary part.
pub fn binary_bytes(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| u8::try_from(index % 251).expect("a value below 251 fits in a byte"))
        .collect()
}

/// Returns the encoded bundle with one byte of the last part flipped, so that
/// the hash of that part differs from its manifest entry.
pub fn tampered(bundle: &Bundle) -> Vec<u8> {
    let mut bytes = bundle.encode();
    let last = bytes
        .last_mut()
        .expect("an encoded bundle ends with the bytes of a part");
    *last ^= 0xff;
    bytes
}

/// Returns a text part with a consent record and no redaction.
fn text_part(id: &str, title: &str, consent: Consent, text: &str) -> Part {
    Part {
        id: PartId::new(id),
        title: title.into(),
        media_type: "text/plain; charset=utf-8".into(),
        consent,
        redactions: BTreeMap::new(),
        bytes: text.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_are_deterministic_and_valid() {
        assert_eq!(bundle(1, 64).encode(), bundle(1, 64).encode());
        assert_ne!(report_id(1), report_id(2));
        let decoded = Bundle::decode(&bundle(1, 64).encode()).unwrap();
        assert_eq!(decoded.manifest().parts.len(), 4);
        assert!(Bundle::decode(&tampered(&bundle(1, 64))).is_err());
    }
}
