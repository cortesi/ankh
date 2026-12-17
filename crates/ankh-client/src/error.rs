//! Display only local messages. A remote error or URL may contain credentials.

use thiserror::Error;

/// Outcome of a failed device operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    /// Invalid origin or profile.
    #[error("Invalid account configuration.")]
    Configuration,
    /// Could not listen or generate a proof.
    #[error("Cannot start browser sign-in. Try again.")]
    Start,
    /// The system browser did not start.
    #[error("Cannot open the browser. Try again.")]
    Browser,
    /// The host ended the attempt.
    #[error("Sign-in canceled.")]
    Canceled,
    /// The user canceled on the website.
    #[error("Sign-in canceled in your browser.")]
    Declined,
    /// The browser did not return in time.
    #[error("Sign-in timed out. Try again.")]
    Timeout,
    /// Connection or transport failure.
    #[error("Cannot reach the account service. Check your connection and try again.")]
    Network,
    /// Maintenance, including a plain-text 503 from the proxy.
    #[error("The account service is temporarily unavailable. Try again later.")]
    Unavailable,
    /// The account must verify its email.
    #[error("Confirm your email address before signing in.")]
    Unverified,
    /// The account awaits approval.
    #[error("Your account is on the waitlist.")]
    Waitlisted,
    /// The account is suspended.
    #[error("Your account is suspended.")]
    Suspended,
    /// Too many attempts.
    #[error("Too many sign-in attempts. Try again later.")]
    RateLimited,
    /// This account has no free devices.
    #[error("Remove a device on the website before signing in again.")]
    DeviceLimit,
    /// The server refused authorization.
    #[error("The account service refused sign-in. Try again in your browser.")]
    Refused,
    /// The service sent malformed session data.
    #[error("Invalid account response. Try again.")]
    Invalid,
}
