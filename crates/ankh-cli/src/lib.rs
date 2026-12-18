#![warn(missing_docs)]

//! Shared command-line administration plumbing for Ankh consumers.

#[cfg(feature = "reports")]
pub mod reports;

mod auth;
mod cli;
mod client;
mod config;
mod error;
mod jobs;
mod output;
mod providers;
pub use providers::ProvidersCommand;
mod release;
mod updates;
pub use ankh_types::admin::ListUsersParams;
pub use auth::{get_client, login};
pub use cli::{
    AuthCommand, CommonCommand, CommonRuntime, DeviceSessionsCommand, GlobalArgs, ListArgs,
    OrgInvitesCommand, OrgMembersCommand, OrgsCommand, ProductInfo, SessionsCommand,
    SettingsCommand, SysadminsCommand, UsersCommand, WaitlistCommand, run_common, user_target,
};
pub use client::{
    AdminClient, ListDeviceSessionsParams, ListOrgsParams, ListSessionsParams, ListSysadminsParams,
};
pub use config::{Config, Profile, TokenFile};
pub use error::{Error, Result};
pub use jobs::JobsCommand;
pub use output::{Format, Render, info, print_cursor};
pub use release::ReleaseArgs;
pub use updates::{ModeCommand, TopicCommand, UpdatesCommand};

#[cfg(test)]
mod tests {
    //! Unit tests for product configuration and config-path resolution.

    use super::{Config, ProductInfo};

    /// `ProductInfo` exposes its identity and a sensible default base URL.
    #[test]
    fn product_info_exposes_identity_and_default_base_url() {
        let product = ProductInfo::new("ankh-cli", ".ankh.toml");
        assert_eq!(product.binary_name(), "ankh-cli");
        assert_eq!(product.config_filename(), ".ankh.toml");
        assert_eq!(product.default_base_url(), "http://localhost:8080");

        let custom =
            ProductInfo::with_default_base_url("ankh-cli", ".ankh.toml", "http://localhost:9000");
        assert_eq!(custom.default_base_url(), "http://localhost:9000");
    }

    /// The config path resolves to the product's config filename under the home
    /// directory.
    #[test]
    fn config_path_resolves_under_home_directory() {
        let product = ProductInfo::new("ankh-cli", ".ankh.toml");
        let path = Config::path(product.config_filename()).expect("resolve config path");
        assert!(path.is_absolute());
        assert!(path.ends_with(".ankh.toml"));
    }
}
