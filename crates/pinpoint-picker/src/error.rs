//! The error type of `pinpoint-picker`.

use thiserror::Error;

/// A reply of the picker that the host cannot use.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    /// The reply does not have the shape of a reply.
    #[error("the picker sent a reply of an unknown shape: {0}")]
    Shape(String),
    /// The reply has the shape of a reply, but a value of it is not valid.
    #[error("the picker sent an invalid reply: {0}")]
    Invalid(&'static str),
}
