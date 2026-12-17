//! Bootstrap only the local developer database.

use std::{env, error::Error};

use ankh_db::{TopicSeed, create_pg_pool_with_max_size};
use tokio::runtime::Builder;

/// The local catalog is fixed for the lifetime of the demo.
const TOPICS: [TopicSeed; 2] = [
    TopicSeed {
        key: "app-updates",
        label: "App updates",
        retired: false,
        default: false,
    },
    TopicSeed {
        key: "demo-news",
        label: "Demo news",
        retired: false,
        default: false,
    },
];

/// Take the port and database from the parent task, never from a production
/// URL.
fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let port: u16 = args.next().ok_or("missing Postgres port")?.parse()?;
    if args.next().as_deref() != Some("ankh-test") || args.next().is_some() {
        return Err("expected local ankh-test database".into());
    }
    let pool =
        create_pg_pool_with_max_size(format!("host=localhost port={port} dbname=ankh-test"), 1)?;
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { pool.get().await?.bootstrap_with_topics(&TOPICS).await })?;
    Ok(())
}
