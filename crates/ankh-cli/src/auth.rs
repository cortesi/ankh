//! Profile selection and operator credential lifecycle.

use std::io::{self, IsTerminal};

use reqwest::Method;

use crate::{
    AdminClient, AuthCommand, CommonRuntime, Config, Error, Render, Result,
    cli::emit_connection_info, output,
};

/// Select the stored destination once, including the product and base path.
fn selected(runtime: &CommonRuntime, config: &Config) -> Result<(String, AdminClient)> {
    let (name, profile) = config.get_profile(runtime.profile.as_deref())?;
    let client = AdminClient::new(runtime.base_url.as_deref().unwrap_or(&profile.base_url))?;
    if profile.product.as_deref() != Some(runtime.product().binary_name())
        || profile.base_url != client.base_url()
        || profile.token_destination.as_deref() != Some(client.base_url())
    {
        return Err(Error::Config(
            "profile destination or product changed. Run `auth login` for this profile".into(),
        ));
    }
    if let Some(host) = &runtime.expect_host {
        client.check_host(host)?;
    }
    emit_connection_info(runtime, client.base_url(), &runtime.config_path()?, name);
    Ok((name.to_owned(), client.with_trace(runtime)))
}

/// Build a client for the selected operator profile.
pub fn get_client(runtime: &CommonRuntime) -> Result<AdminClient> {
    let (config, _) = runtime.load_config()?;
    let (name, client) = selected(runtime, &config)?;
    Ok(client.with_token(config.profiles[&name].get_token()?))
}

/// Run an authentication command for the selected operator profile.
pub async fn run(runtime: &CommonRuntime, command: AuthCommand) -> Result<()> {
    match command {
        AuthCommand::Login {
            email,
            password_stdin,
        } => {
            login(runtime, email, || {
                if password_stdin {
                    if io::stdin().is_terminal() {
                        return Err(Error::InvalidInput("redirect a protected password stream"));
                    }
                    let mut password = String::new();
                    io::stdin().read_line(&mut password)?;
                    Ok(password.trim_end_matches(['\r', '\n']).to_owned())
                } else {
                    Ok(inquire::Password::new("Password:")
                        .without_confirmation()
                        .prompt()?)
                }
            })
            .await
        }
        AuthCommand::Whoami => {
            let response = get_client(runtime)?.whoami().await?;
            response.sysadmin.render(runtime.format);
            Ok(())
        }
        AuthCommand::Logout => logout(runtime).await,
        AuthCommand::RevokeOthers => {
            let client = get_client(runtime)?;
            let actor = client.whoami().await?.sysadmin;
            client.confirm(
                runtime,
                &format!("Revoke other operator sessions for {}", actor.id),
            )?;
            client
                .execute_no_content(client.request(Method::POST, "/admin/v1/auth/revoke-others"))
                .await
        }
    }
}

/// Confirm the selected destination before requesting the operator's password.
pub async fn login(
    runtime: &CommonRuntime,
    email: Option<String>,
    password: impl FnOnce() -> Result<String>,
) -> Result<()> {
    let (mut config, path) = runtime.load_config()?;
    let name = runtime
        .profile
        .clone()
        .or_else(|| config.default_profile.clone())
        .unwrap_or_else(|| "default".to_owned());
    let url = runtime
        .base_url
        .as_deref()
        .or_else(|| config.profiles.get(&name).map(|p| p.base_url.as_str()))
        .ok_or(Error::InvalidInput("supply --base-url for the first login"))?;
    let client = AdminClient::new(url)?.with_trace(runtime);
    emit_connection_info(runtime, client.base_url(), &path, &name);
    client.confirm(
        runtime,
        &format!(
            "Sign in to {} as profile {name}",
            runtime.product().binary_name()
        ),
    )?;
    let email = match email {
        Some(email) => email,
        None => inquire::Text::new("Email:").prompt()?,
    };
    let response = client.login(&email, &password()?).await?;
    let profile = config.get_or_create_profile(&name, client.base_url());
    profile.product = Some(runtime.product().binary_name().into());
    profile.base_url = client.base_url().into();
    profile.token_destination = Some(client.base_url().into());
    profile.token = Some(response.token);
    profile.token_expires_at = Some(response.expires_at);
    if config.default_profile.is_none() {
        config.set_default_profile(&name);
    }
    config.save_to_path(&path)?;
    output::info(
        runtime.quiet,
        &format!(
            "Logged in as {} ({}), expires {}",
            response.sysadmin.email, response.sysadmin.id, response.expires_at
        ),
    );
    Ok(())
}

/// Revoke the remote session and clear the local token even if revocation
/// fails.
async fn logout(runtime: &CommonRuntime) -> Result<()> {
    let (mut config, path) = runtime.load_config()?;
    let (name, client) = selected(runtime, &config)?;
    let profile = config.profiles.get_mut(&name).ok_or(Error::NoProfile)?;
    let client = client.with_token(profile.token.take().ok_or(Error::NoProfile)?);
    profile.token_expires_at = None;
    profile.token_destination = None;
    let remote = client
        .execute_no_content(client.request(Method::POST, "/admin/v1/auth/logout"))
        .await;
    if let Err(error) = &remote {
        eprintln!("Remote logout failed ({error}). Sign in again and run `auth revoke-others`.");
    } else {
        output::info(runtime.quiet, "Remote token revoked");
    }
    config.save_to_path(&path)?;
    output::info(runtime.quiet, "Local token removed");
    remote
}
