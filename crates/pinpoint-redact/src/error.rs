//! The error type of `pinpoint-redact`.

use std::ops::Range;

use thiserror::Error;

/// A refusal to redact a text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    /// A manual range is reversed, ends after the text, or splits a character.
    #[error("manual range {start}..{end} is not a valid range of the text")]
    ManualRange {
        /// The start of the range.
        start: usize,
        /// The end of the range.
        end: usize,
    },
}

impl Error {
    /// Makes the error of an invalid manual range.
    pub(crate) const fn manual_range(range: &Range<usize>) -> Self {
        Self::ManualRange {
            start: range.start,
            end: range.end,
        }
    }
}
