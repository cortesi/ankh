//! Email topics and account preferences.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::UserId;

/// A purpose for which the application can send optional email.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct EmailTopic {
    /// Stable key within the application.
    pub key: String,
    /// Short name of the topic.
    pub label: String,
    /// Consent text beside the checkbox.
    pub description: String,
    /// Identifies the displayed consent text.
    pub consent_version: String,
}

/// Current choice for one topic.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct EmailTopicPreference {
    /// The current catalog entry.
    pub topic: EmailTopic,
    /// Whether the account subscribes at its current address.
    pub subscribed: bool,
    /// Revision of the latest choice, or zero before the first choice.
    #[ts(type = "number")]
    pub revision: i64,
    /// An active subscription still refers to an earlier address.
    pub address_mismatch: bool,
}

/// Email settings for the current session.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct EmailTopicsResponse {
    /// Account that owns the choices.
    pub user_id: UserId,
    /// Destination for new subscriptions.
    pub email: String,
    /// Whether the user verified this address.
    pub verified: bool,
    /// Preferences in catalog order.
    pub topics: Vec<EmailTopicPreference>,
}

/// Choice and preconditions from the displayed form.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct UpdateEmailTopicRequest {
    /// Account shown when the user made this choice.
    pub user_id: UserId,
    /// Address shown on the form.
    pub email: String,
    /// Whether to subscribe.
    pub subscribed: bool,
    /// Revision shown on the form.
    #[ts(type = "number")]
    pub expected_revision: i64,
    /// Version of the displayed consent text.
    pub consent_version: String,
}
