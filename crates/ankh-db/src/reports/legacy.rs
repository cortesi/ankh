//! Verify the exact legacy structure before discarding any Pinpoint data.

use tokio_postgres::Transaction;
use uuid::Uuid;

use super::LEGACY_SCHEMA;
use crate::{Error, Result};

/// Lock the installed tables through the reset. The savepoint discards the
/// reference schema and restores the runner's search path on both outcomes.
pub async fn verify_legacy(tx: &Transaction<'_>) -> Result<()> {
    tx.batch_execute(
        "LOCK TABLE public.bug_reports, public.bug_report_parts,
         public.pinpoint_schema_version IN ACCESS EXCLUSIVE MODE;
         SAVEPOINT compare_pinpoint",
    )
    .await?;
    let result = compare(tx).await;
    tx.batch_execute("ROLLBACK TO SAVEPOINT compare_pinpoint; RELEASE SAVEPOINT compare_pinpoint")
        .await?;
    result
}

/// Use the same server to parse both sets of defaults, checks and indexes.
async fn compare(tx: &Transaction<'_>) -> Result<()> {
    let schema = format!("pinpoint_reference_{}", Uuid::new_v4().simple());
    let fixture = LEGACY_SCHEMA.replace("REFERENCES users(", "REFERENCES public.users(");
    tx.batch_execute(&format!(
        "CREATE SCHEMA {schema};
         SET LOCAL search_path = {schema}, pg_catalog, pg_temp;
         {fixture}
         SET LOCAL search_path = pg_catalog, pg_temp;"
    ))
    .await?;
    let valid: bool = tx
        .query_one(include_str!("../../sql/reports/compare.sql"), &[&schema])
        .await?
        .get(0);
    let version: bool = tx
        .query_one(
            "SELECT count(*)=1 AND min(version)=1 FROM public.pinpoint_schema_version",
            &[],
        )
        .await?
        .get(0);
    if !valid || !version {
        return Err(Error::Migration("unknown legacy Pinpoint schema".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::with_fresh_db;

    #[tokio::test]
    async fn compare_restores_search_path_and_rejects_extra_columns() {
        with_fresh_db(|_| async { Ok(()) }, |fresh| async move {
            let mut db = fresh.get().await?;
            let tx = db.client_mut().transaction().await?;
            tx.batch_execute(LEGACY_SCHEMA).await?;
            tx.batch_execute("INSERT INTO pinpoint_schema_version VALUES(1); SET LOCAL search_path = public,pg_temp").await?;
            verify_legacy(&tx).await?;
            tx.batch_execute("ALTER TABLE bug_report_parts ADD COLUMN extra text").await?;
            assert!(matches!(verify_legacy(&tx).await,Err(Error::Migration(_))));
            let schema: String = tx.query_one("SELECT current_schema()::text", &[]).await?.get(0);
            assert_eq!(schema, "public");
            tx.rollback().await?;
            Ok(())
        }).await.unwrap();
    }
}
