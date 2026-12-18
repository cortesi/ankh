//! Privileged sign-in controls for both products.

use ankh_types::admin::{ProviderChange, ProviderChangeResult, ProviderStatus};
use clap::Subcommand;
use comfy_table::Table;
use reqwest::Method;
use uuid::Uuid;

use crate::{CommonRuntime, Error, Render, Result, TokenFile, get_client, output::RenderTable};

/// Change one product's public or private access.
#[derive(Debug, Clone, Subcommand)]
pub enum ProvidersCommand {
    /// List public switches and counts of dependent accounts.
    Status,
    /// Replace public switches. Omitted flags are off. Revoke outstanding
    /// private invitations.
    Set {
        /// Provider name.
        #[arg(value_parser=["google","github"])]
        provider: String,
        /// Allow returning users.
        #[arg(long)]
        sign_in: bool,
        /// Allow existing users to connect.
        #[arg(long, requires = "sign_in")]
        link: bool,
        /// Allow new users to register.
        #[arg(long, requires = "sign_in")]
        signup: bool,
    },
    /// Permit a private test for ten minutes. Requires --token-out NEW_FILE.
    ///
    /// Open /login#provider_invitation=TOKEN privately on the product site.
    /// Replace TOKEN with the file contents and accept the invitation.
    Invite {
        /// Provider name.
        #[arg(value_parser=["google","github"])]
        provider: String,
        /// Exact Google subject or numeric GitHub ID.
        #[arg(long)]
        subject: String,
        /// Existing person. Omit for private signup.
        #[arg(long)]
        user_id: Option<Uuid>,
    },
    /// Allow eligible users to remove their passwords.
    PasswordRemoval {
        /// Set to true or false.
        #[arg(action=clap::ArgAction::Set)]
        enabled: bool,
    },
}

/// Confirm a change against the expected product before submitting it.
pub async fn run(runtime: &CommonRuntime, command: ProvidersCommand) -> Result<()> {
    let client = get_client(runtime)?;
    let path = "/admin/v1/providers";
    let mut token = None;
    let change = match command {
        ProvidersCommand::Status => {
            client
                .execute::<Vec<ProviderStatus>>(client.request(Method::GET, path))
                .await?
                .render(runtime.format);
            return Ok(());
        }
        ProvidersCommand::Set {
            provider,
            sign_in,
            link,
            signup,
        } => {
            let effect = format!(
                "Set {provider} sign-in={sign_in}, linking={link}, signup={signup} and revoke private invitations"
            );
            client.confirm(runtime, &effect)?;
            ProviderChange::Set {
                provider,
                sign_in,
                link,
                signup,
            }
        }
        ProvidersCommand::Invite {
            provider,
            subject,
            user_id,
        } => {
            token = Some(TokenFile::prepare(runtime)?);
            client.confirm(
                runtime,
                &format!("Issue private {provider} test invitation"),
            )?;
            ProviderChange::Invite {
                provider,
                subject,
                user_id,
            }
        }
        ProvidersCommand::PasswordRemoval { enabled } => {
            client.confirm(runtime, &format!("Set password removal={enabled}"))?;
            ProviderChange::PasswordRemoval { enabled }
        }
    };
    let reply = client
        .execute::<ProviderChangeResult>(client.request(Method::POST, path).json(&change))
        .await?;
    if let Some(file) = token {
        file.save(
            &reply
                .token
                .ok_or_else(|| Error::InvalidResponse("missing invitation".into()))?,
        )?;
    }
    Ok(())
}

impl RenderTable for Vec<ProviderStatus> {
    fn table(&self) -> Table {
        let mut table = Table::new();
        table.set_header([
            "Method",
            "Sign in",
            "Link",
            "Signup",
            "Remove password",
            "Dependent users",
        ]);
        for row in self {
            let password = row.provider == "password";
            let flag = |v: bool| {
                if password {
                    "-".to_string()
                } else {
                    v.to_string()
                }
            };
            table.add_row([
                row.provider.clone(),
                flag(row.sign_in),
                flag(row.link),
                flag(row.signup),
                if password {
                    row.removal.to_string()
                } else {
                    "-".into()
                },
                if password {
                    "-".into()
                } else {
                    row.dependent.to_string()
                },
            ]);
        }
        table
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::ProvidersCommand;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: ProvidersCommand,
    }

    #[test]
    fn switching_requires_explicit_returning_login() {
        assert!(Cli::try_parse_from(["providers", "set", "github", "--link"]).is_err());
        assert!(Cli::try_parse_from(["providers", "set", "github", "--signup"]).is_err());
        assert!(
            Cli::try_parse_from(["providers", "set", "github", "--sign-in", "--signup"]).is_ok()
        );
        assert!(matches!(
            Cli::try_parse_from(["providers", "password-removal", "false"])
                .unwrap()
                .command,
            ProvidersCommand::PasswordRemoval { enabled: false }
        ));
    }
}
