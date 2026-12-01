//! Shared admin pagination helpers.

use ankh_constants::{ADMIN_LIST_DEFAULT_LIMIT, ADMIN_LIST_MAX_LIMIT};
use ankh_db::ParsedCursor;
use uuid::Uuid;

use super::error::{AdminError, AdminResult};

/// Default admin page size.
#[must_use]
pub const fn default_limit() -> i64 {
    ADMIN_LIST_DEFAULT_LIMIT
}

/// Clamp a client-supplied limit into the supported range.
#[must_use]
pub const fn clamp_limit(limit: i64) -> i64 {
    if limit < 1 {
        1
    } else if limit > ADMIN_LIST_MAX_LIMIT {
        ADMIN_LIST_MAX_LIMIT
    } else {
        limit
    }
}

/// Validate an optional timestamp/ID pagination cursor.
pub fn validate_cursor(cursor: Option<&str>) -> AdminResult<()> {
    if let Some(cursor) = cursor
        && ParsedCursor::parse(cursor).is_none()
    {
        return Err(AdminError::bad_request("invalid cursor"));
    }
    Ok(())
}

/// Validate an optional UUID pagination cursor for organization listing.
pub fn validate_org_cursor(cursor: Option<&str>) -> AdminResult<()> {
    if let Some(cursor) = cursor
        && Uuid::parse_str(cursor).is_err()
    {
        return Err(AdminError::bad_request("invalid cursor"));
    }
    Ok(())
}
