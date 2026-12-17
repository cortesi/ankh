//! Test database helpers: a fresh database with the Ankh identity schema and
//! the pinpoint schema, on the local Postgres of the Ankh tests.

use std::future::Future;

use crate::{
    AnkhDbPool, Result,
    test_support::{FreshDb, FreshDbConfig, with_fresh_db_with_config},
};

/// Creates a unique fresh database, applies the Ankh and the pinpoint schemas
/// in bootstrap order, runs `seed` and then `run`, and drops the database.
///
/// The database is on the Postgres of `config`.
pub async fn with_fresh_db<T, Seed, SeedFuture, Run, RunFuture>(
    config: FreshDbConfig,
    seed: Seed,
    run: Run,
) -> Result<T>
where
    Seed: FnOnce(AnkhDbPool) -> SeedFuture,
    SeedFuture: Future<Output = Result<()>>,
    Run: FnOnce(FreshDb) -> RunFuture,
    RunFuture: Future<Output = Result<T>>,
{
    with_fresh_db_with_config(
        config,
        |pool| async move {
            bootstrap(&pool).await?;
            seed(pool).await
        },
        run,
    )
    .await
}

/// Applies and initializes the pinpoint schema on a database with the Ankh
/// identity schema.
async fn bootstrap(pool: &AnkhDbPool) -> Result<()> {
    let mut db = pool.get().await?;
    crate::Migration::standalone(&[])
        .with_reports()
        .run(db.client_mut())
        .await?;
    Ok(())
}
