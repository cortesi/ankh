//! Keyset pagination bound to the endpoint, selector and filters.

use ankh_types::update_admin::ListQuery;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_postgres::Row;

use super::{
    super::pagination::{clamp_limit, default_limit},
    AdminResult, invalid,
};

/// Fetch one extra record to detect a subsequent page.
pub(super) struct Page<T> {
    /// Last ordering key from the preceding page.
    pub after: Option<T>,
    /// SQL limit including the extra row.
    pub fetch: i64,
    /// Digest of the route and filters, without the cursor.
    digest: String,
}

impl<T: Serialize + DeserializeOwned> Page<T> {
    /// Reject cursors from a different list before querying.
    pub fn new(scope: impl Serialize, query: &ListQuery) -> AdminResult<Self> {
        let mut filters = query.clone();
        let cursor = filters.cursor.take();
        let fetch = clamp_limit(filters.limit.unwrap_or_else(default_limit)) + 1;
        let bytes = serde_json::to_vec(&(scope, filters)).map_err(|_| invalid())?;
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(bytes));
        let after = if let Some(cursor) = cursor {
            let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| invalid())?;
            let (bound, key): (String, T) =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if bound != digest {
                return Err(invalid());
            }
            Some(key)
        } else {
            None
        };
        Ok(Self {
            after,
            fetch,
            digest,
        })
    }

    /// Each query projects its public JSON and ordering key separately.
    pub fn finish(self, rows: Vec<Row>) -> AdminResult<Value> {
        let mut items = Vec::new();
        let mut cursor = None;
        let mut previous = None;
        for row in rows {
            if items.len() as i64 == self.fetch - 1 {
                cursor =
                    Some(URL_SAFE_NO_PAD.encode(
                        serde_json::to_vec(&(self.digest, previous)).map_err(|_| invalid())?,
                    ));
                break;
            }
            items.push(row.try_get::<_, Value>(0)?);
            previous = Some(row.try_get::<_, Value>(1)?);
        }
        Ok(json!({"items":items,"next_cursor":cursor}))
    }
}
