//! Product-selected email preferences.

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use uuid::Uuid;

use crate::UserId;

/// Latest period, including the identity of a closed subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
#[serde(tag = "state", rename_all = "lowercase", deny_unknown_fields)]
pub enum EmailMembership {
    /// This account has never joined the topic.
    Never,
    /// The subscription is open.
    Active {
        /// Subscription UUID.
        #[ts(type = "string")]
        id: Uuid,
    },
    /// The last subscription ended.
    Ended {
        /// Subscription UUID.
        #[ts(type = "string")]
        id: Uuid,
    },
}

/// Current choice for a topic offered by the product.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
pub struct EmailTopicPreference {
    /// Permanent topic key.
    pub key: String,
    /// State to return with the next edit.
    pub membership: EmailMembership,
    /// An open subscription still refers to an earlier address.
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
    /// Preferences in key order.
    pub topics: Vec<EmailTopicPreference>,
}

/// Choice and preconditions from the displayed form.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, TS)]
#[serde(deny_unknown_fields)]
pub struct UpdateEmailTopicRequest {
    /// Account shown when the user made this choice.
    pub user_id: UserId,
    /// Address shown on the form.
    pub email: String,
    /// Whether to subscribe.
    pub subscribed: bool,
    /// Latest period when the product displayed this choice.
    pub observed: EmailMembership,
}
