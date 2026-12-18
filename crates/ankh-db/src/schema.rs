//! Embedded canonical Ankh identity schema.

/// Current Ankh schema version inserted by [`crate::AnkhDb::bootstrap`].
pub const ANKH_SCHEMA_VERSION: i32 = 6;

/// Frozen identity baseline for version 4 and historical rehearsals.
///
/// Returned by function rather than exposed as a constant so the embedded SQL
/// does not pollute the rendered documentation.
#[must_use]
pub fn schema_sql() -> &'static str {
    include_str!("../sql/schema.sql")
}
