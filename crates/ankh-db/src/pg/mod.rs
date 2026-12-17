//! Postgres query modules for Ankh identity data.

use tokio_postgres::{Row, types::ToSql};

use crate::{AnkhDb, Error, ParsedCursor, Result};

pub mod account;
pub mod device;
pub mod identity;
pub mod invite;
pub mod namespace;
pub mod org;
pub mod session;
pub mod settings;
pub mod sysadmin;
pub mod token;
pub mod user;

/// Parse an optional keyset pagination cursor into a [`ParsedCursor`].
pub fn parse_cursor(cursor: Option<&str>) -> Result<Option<ParsedCursor>> {
    cursor
        .map(|c| ParsedCursor::parse(c).ok_or_else(|| Error::InvalidCursor(c.to_owned())))
        .transpose()
}

/// Incremental builder for parameterized `WHERE ... ORDER BY ... LIMIT $n` list
/// queries.
pub struct ListQuery<'a> {
    /// Accumulated SQL query text.
    sql: String,
    /// Whether a `WHERE` clause has already been started.
    has_where: bool,
    /// Bound query parameters in positional `$1..=$N` order.
    params: Vec<&'a (dyn ToSql + Sync)>,
}

impl<'a> ListQuery<'a> {
    /// Start a list query with its `SELECT ... FROM ...` clause.
    pub fn new(select_from: &str) -> Self {
        Self {
            sql: select_from.to_owned(),
            has_where: false,
            params: Vec::new(),
        }
    }

    /// Append `WHERE` before the first predicate or `AND` before subsequent
    /// ones.
    fn push_conjunction(&mut self) {
        if self.has_where {
            self.sql.push_str(" AND ");
        } else {
            self.sql.push_str(" WHERE ");
            self.has_where = true;
        }
    }

    /// Append a static SQL predicate with no bound parameters.
    pub fn and_raw(&mut self, condition: &str) {
        self.push_conjunction();
        self.sql.push_str(condition);
    }

    /// Append a single-parameter predicate where `{}` is replaced by `$N`.
    pub fn and_param(&mut self, template: &str, value: &'a (dyn ToSql + Sync)) {
        self.push_conjunction();
        let idx = self.params.len() + 1;
        self.params.push(value);
        let placeholder = format!("${idx}");
        self.sql.push_str(&template.replace("{}", &placeholder));
    }

    /// Append a `(created_col, id_col) < ($n, $m)` keyset pagination predicate.
    pub fn and_cursor(&mut self, created_col: &str, id_col: &str, cursor: &'a ParsedCursor) {
        self.push_conjunction();
        let first = self.params.len() + 1;
        let second = first + 1;
        self.params.push(&cursor.time);
        self.params.push(&cursor.id);
        self.sql.push_str(&format!(
            "({created_col}, {id_col}) < (${first}, ${second})"
        ));
    }

    /// Append `ORDER BY ... LIMIT $N` and execute the query.
    pub async fn query(
        mut self,
        db: &AnkhDb,
        order_by: &str,
        fetch_limit: &'a i64,
    ) -> Result<Vec<Row>> {
        let limit_idx = self.params.len() + 1;
        self.params.push(fetch_limit);
        self.sql
            .push_str(&format!(" ORDER BY {order_by} LIMIT ${limit_idx}"));
        Ok(db.client.query(&self.sql, &self.params).await?)
    }
}
