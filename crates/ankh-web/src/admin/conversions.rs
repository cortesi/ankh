//! Conversions from Ankh database models into admin API payloads.

use ankh_db::{
    AppSettings, DeviceSessionSummary as DbDeviceSessionSummary, OrgDetail as DbOrgDetail,
    OrgInvite as DbOrgInvite, OrgMember as DbOrgMember, OrgSummary as DbOrgSummary,
    SessionSummary as DbSessionSummary, SysadminInfo, UserDetail as DbUserDetail,
    UserSummary as DbUserSummary,
};
use ankh_types::admin as api;
use chrono::{DateTime, Utc};

/// Build an admin sysadmin summary from database info.
#[must_use]
pub fn sysadmin_summary(info: SysadminInfo) -> api::SysadminSummary {
    api::SysadminSummary {
        id: info.id.to_string(),
        email: info.email,
        created_at: info.created_at,
        last_login_at: info.last_login_at,
    }
}

/// Build an admin sysadmin identity from database info.
#[must_use]
pub fn sysadmin_identity(info: SysadminInfo) -> api::SysadminIdentity {
    api::SysadminIdentity {
        id: info.id.to_string(),
        email: info.email,
    }
}

/// Build an admin user summary from a database summary.
#[must_use]
pub fn user_summary(summary: DbUserSummary) -> api::UserSummary {
    let account = summary.state.columns();
    api::UserSummary {
        id: summary.id.to_string(),
        username: summary.username,
        email: summary.email,
        created_at: summary.created_at,
        verified_at: summary.verified_at,
        state: account.state,
        suspended_at: account.suspended_at,
    }
}

/// Build an admin user detail from a database detail.
#[must_use]
pub fn user_detail(detail: DbUserDetail) -> api::UserDetail {
    let account = detail.state.columns();
    api::UserDetail {
        id: detail.id.to_string(),
        username: detail.username,
        namespace_id: detail.namespace_id.to_string(),
        email: detail.email,
        created_at: detail.created_at,
        verified_at: detail.verified_at,
        state: account.state,
        suspended_at: account.suspended_at,
        last_session_at: detail.last_session_at,
    }
}

/// Build an admin session summary using the specified timestamp for status
/// evaluation.
#[must_use]
pub fn session_summary_at(summary: DbSessionSummary, now: DateTime<Utc>) -> api::SessionSummary {
    let status = session_status(summary.revoked_at, summary.expires_at, now).to_string();
    api::SessionSummary {
        id: summary.id.to_string(),
        user_id: summary.user_id.to_string(),
        user_email: summary.user_email,
        status,
        created_at: summary.created_at,
        last_seen_at: summary.touched_at,
        expires_at: summary.expires_at,
        revoked_at: summary.revoked_at,
    }
}

/// Build an admin device-session summary using the specified timestamp for
/// status evaluation.
#[must_use]
pub fn device_session_summary_at(
    summary: DbDeviceSessionSummary,
    now: DateTime<Utc>,
) -> api::DeviceSessionSummary {
    let status = session_status(summary.revoked_at, summary.expires_at, now).to_string();
    api::DeviceSessionSummary {
        id: summary.id.to_string(),
        user_id: summary.user_id.to_string(),
        user_email: summary.user_email,
        device_name: summary.device_name,
        platform: summary.platform.as_str().to_owned(),
        status,
        created_at: summary.created_at,
        last_used_at: summary.last_used_at,
        expires_at: summary.expires_at,
        revoked_at: summary.revoked_at,
    }
}

/// Compute session status from revocation and expiry fields.
fn session_status(
    revoked_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> &'static str {
    if revoked_at.is_some() {
        "revoked"
    } else if expires_at <= now {
        "expired"
    } else {
        "active"
    }
}

/// Build an admin org summary from a database summary.
#[must_use]
pub fn org_summary(summary: DbOrgSummary) -> api::OrgSummary {
    api::OrgSummary {
        id: summary.id.to_string(),
        name: summary.name,
        display_name: summary.display_name,
        created_at: summary.created_at,
    }
}

/// Build an admin org detail from a database detail.
#[must_use]
pub fn org_detail(detail: DbOrgDetail) -> api::OrgDetail {
    api::OrgDetail {
        id: detail.id.to_string(),
        name: detail.name,
        display_name: detail.display_name,
        created_by: detail.created_by.map(|id| id.to_string()),
        namespace_id: detail.namespace_id.to_string(),
        namespace_status: detail.namespace_status,
        namespace_gen: detail.namespace_gen,
        created_at: detail.created_at,
        updated_at: detail.updated_at,
    }
}

/// Build an admin org member from a database member.
#[must_use]
pub fn org_member(member: DbOrgMember) -> api::OrgMember {
    api::OrgMember {
        user_id: member.user_id.to_string(),
        username: member.username,
        email: member.email,
        role: member.role.as_str().to_owned(),
        created_at: member.created_at,
    }
}

/// Build an admin org invite from a database invite.
#[must_use]
pub fn org_invite(invite: DbOrgInvite) -> api::OrgInvite {
    api::OrgInvite {
        id: invite.id.to_string(),
        email: invite.email,
        created_at: invite.created_at,
        expires_at: invite.expires_at,
        accepted_at: invite.accepted_at,
        revoked_at: invite.revoked_at,
    }
}

/// Build an admin settings response from database app settings.
#[must_use]
pub const fn settings_response(settings: AppSettings) -> api::SettingsResponse {
    api::SettingsResponse {
        waitlist_enabled: settings.waitlist_enabled,
    }
}

#[cfg(test)]
mod tests {
    //! Tests for admin payload conversions.

    use ankh_db::{
        AccountState, AccountStateKind, NamespaceId, Standing, UserDetail as DbUserDetail, UserId,
        UserSummary as DbUserSummary,
    };
    use chrono::{DateTime, TimeZone, Utc};
    use uuid::Uuid;

    use super::{user_detail, user_summary};

    /// Return a fixed timestamp `minute` minutes into the test day.
    fn at(minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, minute, 0)
            .single()
            .expect("valid test timestamp")
    }

    /// Build a database user summary in `state`.
    fn db_summary(state: AccountState) -> DbUserSummary {
        DbUserSummary {
            id: UserId(Uuid::nil()),
            namespace_id: NamespaceId(Uuid::nil()),
            username: "bob".to_owned(),
            email: "bob@example.com".to_owned(),
            created_at: at(0),
            verified_at: state.verified_at(),
            state,
        }
    }

    /// Build a database user detail in `state`.
    fn db_detail(state: AccountState) -> DbUserDetail {
        DbUserDetail {
            id: UserId(Uuid::nil()),
            namespace_id: NamespaceId(Uuid::nil()),
            username: "bob".to_owned(),
            email: "bob@example.com".to_owned(),
            created_at: at(0),
            verified_at: state.verified_at(),
            state,
            last_session_at: Some(at(3)),
        }
    }

    /// Proves each standing reports its state name and no suspension time.
    #[test]
    fn user_payloads_report_standing_without_suspension() {
        let cases = [
            (Standing::Unverified, AccountStateKind::Unverified),
            (
                Standing::UnverifiedWaitlisted,
                AccountStateKind::UnverifiedWaitlisted,
            ),
            (
                Standing::VerifiedWaitlisted { verified_at: at(1) },
                AccountStateKind::VerifiedWaitlisted,
            ),
            (
                Standing::Active { verified_at: at(1) },
                AccountStateKind::Active,
            ),
        ];
        for (standing, kind) in cases {
            let state = AccountState::Standing(standing);

            let summary = user_summary(db_summary(state));
            assert_eq!(summary.state, kind);
            assert_eq!(summary.suspended_at, None);
            assert_eq!(summary.verified_at, standing.verified_at());

            let detail = user_detail(db_detail(state));
            assert_eq!(detail.state, kind);
            assert_eq!(detail.suspended_at, None);
            assert_eq!(detail.verified_at, standing.verified_at());
            assert_eq!(detail.last_session_at, Some(at(3)));
        }
    }

    /// Proves a suspended account reports its suspension time and keeps the
    /// verification time of its prior standing.
    #[test]
    fn user_payloads_report_suspension() {
        let state = AccountState::Suspended {
            suspended_at: at(2),
            prior: Standing::Active { verified_at: at(1) },
        };

        let summary = user_summary(db_summary(state));
        assert_eq!(summary.state, AccountStateKind::Suspended);
        assert_eq!(summary.suspended_at, Some(at(2)));
        assert_eq!(summary.verified_at, Some(at(1)));

        let detail = user_detail(db_detail(state));
        assert_eq!(detail.state, AccountStateKind::Suspended);
        assert_eq!(detail.suspended_at, Some(at(2)));
        assert_eq!(detail.verified_at, Some(at(1)));
    }
}
