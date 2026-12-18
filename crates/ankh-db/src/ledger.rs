//! Canonical release-format 1 history. Execution order is independent of
//! identity.

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio_postgres::Client;

use crate::{Error, Result};

/// One persistent entry. Field order determines canonical sort order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Entry {
    /// Stable owner of this migration.
    pub component: String,
    /// Positive revision within the component.
    pub version: i32,
    /// Lowercase SHA-256 digest of the frozen migration inputs.
    pub checksum: String,
}

/// Validated history and its format 1 identity.
#[derive(Serialize, PartialEq, Eq)]
pub struct Ledger {
    /// SHA-256 digest over the complete encoded history.
    pub fingerprint: String,
    /// All installed or required entries in canonical order.
    pub rows: Vec<Entry>,
}

impl Ledger {
    /// Read a complete ledger from one database snapshot.
    pub async fn read(client: &Client) -> Result<Self> {
        let rows = client
            .query(
                "SELECT component,version,checksum FROM public.schema_migrations",
                &[],
            )
            .await?;
        let entries = rows
            .iter()
            .map(|row| {
                Ok(Entry {
                    component: row.try_get(0)?,
                    version: row.try_get(1)?,
                    checksum: row.try_get(2)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Self::new(entries)
    }

    /// Sort before hashing to avoid query-order dependence.
    pub fn new(mut rows: Vec<Entry>) -> Result<Self> {
        rows.sort_unstable();
        let bytes = encode(&rows)?;
        Ok(Self {
            fingerprint: hex::encode(Sha256::digest(bytes)),
            rows,
        })
    }
}

/// Encode sorted rows with length framing and big-endian integers.
fn encode(rows: &[Entry]) -> Result<Vec<u8>> {
    if rows.is_empty()
        || rows
            .windows(2)
            .any(|w| w[0].component == w[1].component && w[0].version == w[1].version)
    {
        return Err(Error::Migration(
            "empty or duplicate migration history".into(),
        ));
    }
    let mut bytes = Vec::new();
    for row in rows {
        let len = u32::try_from(row.component.len())
            .map_err(|_| Error::Migration("component too long".into()))?;
        if len == 0 || row.version <= 0 || !digest(&row.checksum) {
            return Err(Error::Migration("invalid migration row".into()));
        }
        bytes.extend(len.to_be_bytes());
        bytes.extend(row.component.as_bytes());
        bytes.extend(row.version.to_be_bytes());
        bytes.extend(hex::decode(&row.checksum).expect("validated hexadecimal checksum"));
    }
    Ok(bytes)
}

/// Check canonical SHA-256 text.
pub fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::{Entry, Ledger, encode};
    use crate::Result;

    #[test]
    fn format_one() -> Result<()> {
        let ten = Entry {
            component: "test".into(),
            version: 10,
            checksum: "11".repeat(32),
        };
        let two = Entry {
            version: 2,
            checksum: "00".repeat(32),
            ..ten.clone()
        };
        let ledger = Ledger::new(vec![ten.clone(), two.clone()])?;
        assert_eq!(encode(&ledger.rows)?.len(), 88);
        assert_eq!(
            ledger.fingerprint,
            "8423a203fab82a9d90aebeb2488d1a44b7b305ab36ad7b11de0b4a4877fb42d9"
        );
        assert!(Ledger::new(vec![]).is_err());
        for entry in [
            ten.clone(),
            Entry {
                version: 0,
                ..two.clone()
            },
            Entry {
                component: String::new(),
                ..two.clone()
            },
            Entry {
                checksum: "AA".repeat(32),
                ..two.clone()
            },
            Entry {
                checksum: "a".repeat(63),
                ..two.clone()
            },
        ] {
            assert!(Ledger::new(vec![ten.clone(), entry]).is_err());
        }
        assert_ne!(
            ledger.fingerprint,
            Ledger::new(vec![
                Entry {
                    checksum: "22".repeat(32),
                    ..two
                },
                ten
            ])?
            .fingerprint
        );
        Ok(())
    }
}
