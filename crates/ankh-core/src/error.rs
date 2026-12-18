//! Account operation errors. Keep sensitive values out of public messages.

use std::result;

use ankh_db::AccountTransitionError;

/// Result of an account operation.
pub type Result<T> = result::Result<T, Error>;

/// Refusals and failures returned to the transport.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Persistence failed.
    #[error("account database operation failed")]
    Database(#[from] ankh_db::Error),
    /// The requested state transition is invalid.
    #[error(transparent)]
    Refused(#[from] AccountTransitionError),
    /// The target no longer exists.
    #[error("user not found")]
    Missing,
    /// The request failed validation.
    #[error("{0}")]
    Invalid(&'static str),
    /// An existing session is required.
    #[error("session expired")]
    Unauthorized,
    /// A new proof is required for a sensitive operation.
    #[error("reauthentication required")]
    ReauthRequired,
    /// The user must replace the set before spending this code.
    #[error("save replacement recovery codes first")]
    LastCode,
    /// The account cannot sign in.
    #[error("account suspended")]
    Suspended,
    /// The action link is stale, invalid, or for another purpose.
    #[error("invalid or expired token")]
    Token,
    /// Signup invitation validation failed.
    #[error("invalid or expired invite")]
    Invite,
    /// Organization invitation validation failed.
    #[error("invalid or expired organization invite")]
    OrgInvite,
    /// An organization would lose its owner.
    #[error("transfer or delete owned organizations before closing this account")]
    Owner,
    /// A product write or preview failed.
    #[error("product account operation failed")]
    Product,
    /// A verification email was requested too recently.
    #[error("verification cooldown in effect")]
    Cooldown,
    /// A previous state or question no longer matches.
    #[error("account or signup configuration changed")]
    Stale,
    /// The operator is no longer allowed to act.
    #[error("operator access denied")]
    Operator,
    /// An existing account needs the product admission workflow.
    #[error("use the product release command for existing accounts")]
    SeparateAdmission,
}

impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Database(error.into())
    }
}
