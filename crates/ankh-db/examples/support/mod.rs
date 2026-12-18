//! Shared connection and reporting for the local control rehearsals.

use std::{env, error::Error, result};

use ankh_db::quiescence;
use serde_json::json;
use tokio_postgres::{Client, Config, NoTls, config::Host};

/// Report parsing, connection and control errors on stderr.
pub type Result<T> = result::Result<T, Box<dyn Error>>;

/// Only connect to an explicit local rehearsal database.
pub async fn connect() -> Result<Client> {
    let config: Config = env::var("DATABASE_URL")?.parse()?;
    let local = match config.get_hosts() {
        [Host::Tcp(host)] => matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1"),
        #[cfg(unix)]
        [Host::Unix(path)] => path.is_absolute(),
        _ => false,
    };
    if !local
        || !config.get_hostaddrs().is_empty()
        || !matches!(config.get_ports(), [port] if *port > 0 && *port != 5432)
        || matches!(
            config.get_dbname(),
            None | Some("" | "postgres" | "template0" | "template1")
        )
    {
        return Err("expected a local rehearsal database on an explicit non-default port".into());
    }
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(connection);
    client
        .batch_execute("SET lock_timeout='2s'; SET statement_timeout='5s'")
        .await?;
    Ok(client)
}

/// Return live membership and control in a single snapshot.
pub async fn report(client: &Client, applied: Option<quiescence::Control>) -> Result<()> {
    let status = quiescence::status(client).await?;
    if applied.is_some_and(|control| status.control != control) {
        return Err("another operator changed the control".into());
    }
    println!(
        "{}",
        json!({
            "generation": status.control.generation,
            "paused": status.control.paused,
            "operation": status.control.operation,
            "writers": status.writers,
            "missing": status.missing,
        })
    );
    Ok(())
}
