//! A release always targets a previewed UUID.

use ankh_types::{
    AccountStateKind,
    admin::{ReleaseUserRequest, UserInspection},
};
use clap::Args;
use uuid::Uuid;

use crate::{AdminClient, CommonRuntime, Error, Render, Result, get_client};

/// Preview and confirm a single release.
#[derive(Debug, Clone, Args)]
pub struct ReleaseArgs {
    /// Exact email address or user UUID.
    pub target: String,
    /// Preview only. Never grant access or queue mail.
    #[arg(long)]
    pub dry_run: bool,
    /// UUID from a previous preview. Required for unattended release by email.
    #[arg(long)]
    pub expect_id: Option<Uuid>,
}

impl ReleaseArgs {
    /// Bind this decision to the selected account. A changed address owner
    /// must never inherit a previous approval.
    pub async fn preview(
        &self,
        client: &AdminClient,
        runtime: &CommonRuntime,
        effect: &str,
    ) -> Result<UserInspection> {
        let account = client.inspect_user(&self.target).await?;
        let id = Uuid::parse_str(&account.user.id)
            .map_err(|_| Error::InvalidResponse("invalid account UUID".into()))?;
        let state = account.user.state;
        eprintln!(
            "{} — {} {} ({}) — {effect}",
            client.base_url(),
            id,
            account.user.email.escape_debug(),
            state.as_str()
        );
        if self.expect_id.is_some_and(|expected| expected != id) {
            return Err(Error::InvalidInput(
                "account changed. Repeat users inspect and refresh the preview",
            ));
        }
        if !self.dry_run {
            if runtime.expect_host.is_some()
                && self.target.contains('@')
                && self.expect_id.is_none()
            {
                return Err(Error::InvalidInput(
                    "supply --expect-id from users inspect or use the UUID",
                ));
            }
            match state {
                AccountStateKind::VerifiedWaitlisted | AccountStateKind::Active => {}
                AccountStateKind::Suspended => {
                    return Err(Error::InvalidInput(
                        "suspended. Review the hold before reinstating the account",
                    ));
                }
                AccountStateKind::Unverified | AccountStateKind::UnverifiedWaitlisted => {
                    return Err(Error::InvalidInput(
                        "wait for address verification and repeat users inspect",
                    ));
                }
            }
            client.confirm(runtime, &format!("{effect} for {id}"))?;
            if runtime.expect_host.is_none()
                && !inquire::Confirm::new("Release this account?")
                    .with_default(false)
                    .prompt()?
            {
                return Err(inquire::InquireError::OperationCanceled.into());
            }
        }
        Ok(account)
    }
}

/// Preview a release and submit the observed account state unless this is a dry
/// run.
pub async fn run(runtime: &CommonRuntime, args: ReleaseArgs) -> Result<()> {
    let client = get_client(runtime)?;
    if !client.capabilities().await?.release {
        return Err(Error::InvalidInput("use the product admission command"));
    }
    let account = args
        .preview(&client, runtime, "Release if verified and waitlisted")
        .await?;
    if args.dry_run {
        account.render(runtime.format);
    } else {
        client
            .release_user(&ReleaseUserRequest {
                id: account.user.id,
                expected_state: account.user.state,
            })
            .await?
            .render(runtime.format);
    }
    Ok(())
}
