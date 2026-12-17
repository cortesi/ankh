//! The limits of a submit: the upload limit and the rate limits.

use std::num::NonZeroU32;

use pinpoint_types::api::UPLOAD_LIMIT;

/// The largest manifest that the server reads into memory.
///
/// A manifest holds one entry of a few hundred bytes for each part, and the
/// metadata map, so 1 MiB holds thousands of parts.
pub const MANIFEST_LIMIT: u64 = 1024 * 1024;

/// The limits of the submit endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitLimits {
    /// The largest encoded bundle that the server accepts.
    pub upload_limit: u64,
    /// The largest manifest frame that the server reads.
    pub manifest_limit: u64,
    /// The count of new bug reports that one account can send in one hour.
    /// The account can send them in one burst.
    pub per_user_per_hour: NonZeroU32,
    /// The count of new bug reports that the server accepts in one hour from
    /// all accounts together.
    pub total_per_hour: NonZeroU32,
}

impl Default for SubmitLimits {
    /// The defaults: [`UPLOAD_LIMIT`], [`MANIFEST_LIMIT`], 20 bug reports in
    /// one hour for each account, and 500 in one hour in total.
    ///
    /// A person who sends more than 20 bug reports in an hour can send the rest
    /// from the offline queue later. The total limit protects Postgres
    /// from many accounts at once.
    fn default() -> Self {
        Self {
            upload_limit: UPLOAD_LIMIT,
            manifest_limit: MANIFEST_LIMIT,
            per_user_per_hour: NonZeroU32::new(20).expect("20 is not zero"),
            total_per_hour: NonZeroU32::new(500).expect("500 is not zero"),
        }
    }
}
