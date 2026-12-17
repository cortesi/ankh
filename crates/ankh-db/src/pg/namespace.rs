//! Namespace state queries.

use tokio_postgres::GenericClient;

use crate::{AnkhDb, Error, NamespaceId, NamespaceStatusUpdate, Result};

/// Set namespace suspension state.
pub async fn set_namespace_suspended(
    db: &AnkhDb,
    namespace_id: NamespaceId,
    suspended: bool,
) -> Result<NamespaceStatusUpdate> {
    set_namespace_suspended_in(db.client(), namespace_id, suspended).await
}

/// Apply a namespace status change in the caller's transaction.
pub async fn set_namespace_suspended_in<C: GenericClient>(
    client: &C,
    namespace_id: NamespaceId,
    suspended: bool,
) -> Result<NamespaceStatusUpdate> {
    let status = if suspended { "suspended" } else { "active" };
    let row = client
        .query_opt(
            "UPDATE namespaces
             SET status = $2
             WHERE id = $1
             RETURNING name, status",
            &[&namespace_id.0, &status],
        )
        .await?
        .ok_or_else(|| Error::NamespaceMissing(namespace_id.to_string()))?;

    let status: String = row.get(1);
    Ok(NamespaceStatusUpdate {
        name: row.get(0),
        suspended: status == "suspended",
        id: namespace_id,
    })
}
