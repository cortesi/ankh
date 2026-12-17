//! Organization services.

use ankh_constants::ORG_DISPLAY_NAME_MAX_LEN;
use ankh_core::Error;
use ankh_db::{Error as DbError, OrgRole, Session, actions::OrgInvitation};
pub use ankh_types::{
    CreateOrgInput, InviteInfo, MemberInfo, OrgInfo, OrgInviteDetails, OrgMemberInfo,
};
use uuid::Uuid;

use crate::{
    api::{ApiError, ApiResult},
    auth::{bad_request, unauthorized},
    errors,
    hooks::OrgMemberRemoved,
    services::auth::{normalize_email, validate_email},
    state::AnkhWebState,
};

/// List organizations the current user belongs to.
pub async fn list_my_orgs(state: &AnkhWebState, session: &Session) -> ApiResult<Vec<OrgInfo>> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let user = db
        .get_user_by_id(session.user_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;

    let mut result = vec![OrgInfo {
        id: user.namespace_id.to_string(),
        name: user.username.clone(),
        display_name: Some(user.username.clone()),
        role: OrgRole::Owner.as_str().to_owned(),
        is_personal: true,
    }];

    let orgs = db
        .list_orgs_for_user(user.id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    for org in orgs {
        result.push(OrgInfo {
            id: org.id.to_string(),
            name: org.name,
            display_name: org.display_name,
            role: org.role.as_str().to_owned(),
            is_personal: false,
        });
    }
    Ok(result)
}

/// Validate an optional organization display name against the schema length
/// limit.
pub fn validate_org_display_name(display_name: Option<&str>) -> Result<(), &'static str> {
    if let Some(name) = display_name
        && name.chars().count() > ORG_DISPLAY_NAME_MAX_LEN
    {
        return Err(errors::ORG_DISPLAY_NAME_TOO_LONG);
    }
    Ok(())
}

/// Create a new organization with the current user as owner.
pub async fn create_org(
    state: &AnkhWebState,
    session: &Session,
    input: CreateOrgInput,
) -> ApiResult<OrgInfo> {
    validate_org_display_name(input.display_name.as_deref()).map_err(bad_request)?;
    let mut db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let user = db
        .get_user_by_id(session.user_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;

    let org_id = db
        .create_org(input.name.as_str(), input.display_name.as_deref(), user.id)
        .await
        .map_err(|err| match err {
            DbError::NamespaceExists(_) => bad_request(errors::ORG_NAME_TAKEN),
            DbError::InvalidNamespaceName(msg) => bad_request(msg),
            _ => ApiError::internal(err.to_string()),
        })?;

    let org = db
        .get_org_by_id(org_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;

    Ok(OrgInfo {
        id: org.id.to_string(),
        name: org.name,
        display_name: org.display_name,
        role: OrgRole::Owner.as_str().to_owned(),
        is_personal: false,
    })
}

/// Get organization details if the current user is a member.
pub async fn get_org(
    state: &AnkhWebState,
    session: &Session,
    org_id: String,
) -> ApiResult<OrgInfo> {
    let id: Uuid = org_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_ORG_ID))?;

    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let user = db
        .get_user_by_id(session.user_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;

    if user.namespace_id.0 == id {
        return Ok(OrgInfo {
            id: user.namespace_id.to_string(),
            name: user.username.clone(),
            display_name: Some(user.username),
            role: OrgRole::Owner.as_str().to_owned(),
            is_personal: true,
        });
    }

    let org_id = ankh_types::OrgId(id);
    let member = db
        .get_org_member(org_id, user.id)
        .await
        .map_err(|err| match err {
            DbError::OrgMissing(_) => bad_request(errors::ORG_NOT_FOUND),
            DbError::NotOrgMember(_, _) => unauthorized(errors::NOT_ORG_MEMBER),
            _ => ApiError::internal(err.to_string()),
        })?;
    let org = db
        .get_org_by_id(org_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;

    Ok(OrgInfo {
        id: org.id.to_string(),
        name: org.name,
        display_name: org.display_name,
        role: member.role.as_str().to_owned(),
        is_personal: false,
    })
}

/// Get the current user's membership in an organization.
pub async fn get_my_membership(
    state: &AnkhWebState,
    session: &Session,
    org_id: String,
) -> ApiResult<OrgMemberInfo> {
    let org_id: ankh_types::OrgId = org_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_ORG_ID))?;

    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let user = db
        .get_user_by_id(session.user_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    if user.namespace_id.0 == org_id.0 {
        return Ok(OrgMemberInfo {
            user_id: user.id.to_string(),
            username: user.username,
            role: OrgRole::Owner.as_str().to_owned(),
        });
    }

    let member = db
        .get_org_member(org_id, user.id)
        .await
        .map_err(|err| match err {
            DbError::OrgMissing(_) => bad_request(errors::ORG_NOT_FOUND),
            DbError::NotOrgMember(_, _) => unauthorized(errors::NOT_ORG_MEMBER),
            _ => ApiError::internal(err.to_string()),
        })?;

    Ok(OrgMemberInfo {
        user_id: user.id.to_string(),
        username: user.username,
        role: member.role.as_str().to_owned(),
    })
}

/// Leave an organization.
pub async fn leave_org(state: &AnkhWebState, session: &Session, org_id: String) -> ApiResult<()> {
    let org_id: ankh_types::OrgId = org_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_ORG_ID))?;

    remove(state, session, org_id, session.user_id).await
}

/// List members of an organization.
pub async fn list_org_members(
    state: &AnkhWebState,
    session: &Session,
    org_id: String,
) -> ApiResult<Vec<MemberInfo>> {
    let id: Uuid = org_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_ORG_ID))?;

    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let user = db
        .get_user_by_id(session.user_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    if user.namespace_id.0 == id {
        return Err(bad_request(errors::PERSONAL_ORG_NO_MEMBERS));
    }

    let org_id = ankh_types::OrgId(id);
    db.get_org_member(org_id, user.id)
        .await
        .map_err(|err| match err {
            DbError::OrgMissing(_) => bad_request(errors::ORG_NOT_FOUND),
            DbError::NotOrgMember(_, _) => unauthorized(errors::NOT_ORG_MEMBER),
            _ => ApiError::internal(err.to_string()),
        })?;

    let members = db
        .list_org_members(org_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    Ok(members
        .into_iter()
        .map(|member| MemberInfo {
            user_id: member.user_id.to_string(),
            username: member.username,
            email: member.email,
            role: member.role.as_str().to_owned(),
        })
        .collect())
}

/// List pending invites for an organization.
pub async fn list_org_invites(
    state: &AnkhWebState,
    session: &Session,
    org_id: String,
) -> ApiResult<Vec<InviteInfo>> {
    let (db, org_id) = load_org_for_privileged_member(state, session, org_id).await?;
    let invites = db
        .list_org_invites(org_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    Ok(invites
        .into_iter()
        .map(|invite| InviteInfo {
            id: invite.id.to_string(),
            email: invite.email,
            created_at: invite.created_at.to_rfc3339(),
            expires_at: invite.expires_at.to_rfc3339(),
        })
        .collect())
}

/// Invite a user to an organization.
pub async fn invite_to_org(
    state: &AnkhWebState,
    session: &Session,
    org_id: String,
    invite_email: String,
) -> ApiResult<InviteInfo> {
    let invite_email = normalize_email(invite_email.as_str());
    validate_email(invite_email.as_str()).map_err(bad_request)?;
    let org_id = org_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_ORG_ID))?;
    let invite = state
        .accounts()
        .invite_to_organization(session, org_id, &invite_email)
        .await
        .map_err(|err| match err {
            Error::Database(DbError::OrgMissing(_)) => bad_request(errors::ORG_NOT_FOUND),
            Error::Database(DbError::NotOrgMember(_, _)) => unauthorized(errors::NOT_ORG_MEMBER),
            Error::Database(DbError::PermissionDenied(_)) => {
                unauthorized(errors::PERMISSION_DENIED)
            }
            Error::Database(DbError::OrgInviteAlreadyPending(_)) => {
                bad_request(errors::INVITE_ALREADY_PENDING)
            }
            Error::Database(DbError::AlreadyOrgMember(_, _)) => {
                bad_request(errors::ALREADY_ORG_MEMBER)
            }
            other => ApiError::from(other),
        })?;

    Ok(InviteInfo {
        id: invite.id.to_string(),
        email: invite.email,
        created_at: invite.created_at.to_rfc3339(),
        expires_at: invite.expires_at.to_rfc3339(),
    })
}

/// Cancel an organization invite.
pub async fn cancel_org_invite(
    state: &AnkhWebState,
    session: &Session,
    org_id: String,
    invite_id: String,
) -> ApiResult<()> {
    let invite_id: ankh_types::OrgInviteId = invite_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_INVITE_ID))?;
    let (db, org_id) = load_org_for_privileged_member(state, session, org_id).await?;

    db.cancel_org_invite(org_id, invite_id)
        .await
        .map_err(|err| match err {
            DbError::InvalidCredentials | DbError::OrgInviteNotFound(_) => {
                ApiError::not_found(errors::INVALID_ORG_INVITE)
            }
            _ => ApiError::internal(err.to_string()),
        })
}

/// Remove a member from an organization.
pub async fn remove_org_member(
    state: &AnkhWebState,
    session: &Session,
    org_id: String,
    member_id: String,
) -> ApiResult<()> {
    let id: Uuid = org_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_ORG_ID))?;
    let member_id: ankh_types::UserId = member_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_USER_ID))?;

    remove(state, session, ankh_types::OrgId(id), member_id).await
}

/// Apply the shared membership checks for leaving and removing a member.
async fn remove(
    state: &AnkhWebState,
    session: &Session,
    org_id: ankh_types::OrgId,
    member_id: ankh_types::UserId,
) -> ApiResult<()> {
    let namespace = state
        .accounts()
        .remove_member(session, org_id, member_id)
        .await
        .map_err(|error| match error {
            ankh_core::Error::Database(DbError::OrgMissing(_)) => {
                bad_request(errors::ORG_NOT_FOUND)
            }
            ankh_core::Error::Database(DbError::NotOrgMember(id, _))
                if id == session.user_id.to_string() =>
            {
                unauthorized(errors::NOT_ORG_MEMBER)
            }
            ankh_core::Error::Database(DbError::NotOrgMember(_, _)) => {
                bad_request(errors::NOT_ORG_MEMBER)
            }
            ankh_core::Error::Database(DbError::PermissionDenied(_))
                if member_id == session.user_id =>
            {
                bad_request(errors::OWNER_CANNOT_LEAVE)
            }
            ankh_core::Error::Database(DbError::PermissionDenied(_)) => {
                unauthorized(errors::PERMISSION_DENIED)
            }
            other => ApiError::from(other),
        })?;
    dispatch_org_member_removed(
        state,
        OrgMemberRemoved {
            namespace_id: namespace.id,
            namespace: namespace.name,
            user_id: member_id,
        },
    )
    .await;
    Ok(())
}

/// Get org invite details by token.
pub async fn get_org_invite_details(
    state: &AnkhWebState,
    invitation: OrgInvitation,
) -> ApiResult<OrgInviteDetails> {
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let invite = invitation.details(&db).await.map_err(|err| match err {
        DbError::InvalidCredentials
        | DbError::OrgInviteNotFound(_)
        | DbError::OrgInviteExpired(_)
        | DbError::OrgInviteRevoked
        | DbError::OrgInviteAlreadyAccepted => bad_request(errors::INVALID_ORG_INVITE),
        _ => ApiError::internal(err.to_string()),
    })?;
    let org = db
        .get_org_by_id(invite.org_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;

    Ok(OrgInviteDetails {
        org_name: org.name,
        org_display_name: org.display_name,
        invite_email: invite.email,
    })
}

/// Accept an org invite for the currently logged-in user.
pub async fn accept_org_invite(
    state: &AnkhWebState,
    session: &Session,
    invitation: OrgInvitation,
) -> ApiResult<OrgInfo> {
    let mut db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let invite = invitation.details(&db).await.map_err(|err| match err {
        DbError::InvalidCredentials
        | DbError::OrgInviteNotFound(_)
        | DbError::OrgInviteExpired(_)
        | DbError::OrgInviteRevoked
        | DbError::OrgInviteAlreadyAccepted => bad_request(errors::INVALID_ORG_INVITE),
        _ => ApiError::internal(err.to_string()),
    })?;

    if invite.email != session.email {
        return Err(bad_request(errors::INVITE_EMAIL_MISMATCH));
    }

    invitation
        .accept(&mut db, session)
        .await
        .map_err(|err| match err {
            DbError::InvalidCredentials
            | DbError::OrgInviteNotFound(_)
            | DbError::OrgInviteExpired(_)
            | DbError::OrgInviteRevoked
            | DbError::OrgInviteAlreadyAccepted => bad_request(errors::INVALID_ORG_INVITE),
            DbError::AlreadyOrgMember(_, _) => bad_request(errors::ALREADY_ORG_MEMBER),
            _ => ApiError::internal(err.to_string()),
        })?;
    let org = db
        .get_org_by_id(invite.org_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;

    Ok(OrgInfo {
        id: org.id.to_string(),
        name: org.name,
        display_name: org.display_name,
        role: OrgRole::Member.as_str().to_owned(),
        is_personal: false,
    })
}

/// Load an org only when the session user is an admin or owner.
async fn load_org_for_privileged_member(
    state: &AnkhWebState,
    session: &Session,
    org_id: String,
) -> ApiResult<(ankh_db::AnkhDb, ankh_types::OrgId)> {
    let id: Uuid = org_id
        .parse()
        .map_err(|_| bad_request(errors::INVALID_ORG_ID))?;
    let db = state
        .db_pool()
        .get()
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    let user = db
        .get_user_by_id(session.user_id)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    if user.namespace_id.0 == id {
        return Err(bad_request(errors::PERSONAL_ORG_NO_MEMBERS));
    }

    let org_id = ankh_types::OrgId(id);
    let member = db
        .get_org_member(org_id, user.id)
        .await
        .map_err(|err| match err {
            DbError::OrgMissing(_) => bad_request(errors::ORG_NOT_FOUND),
            DbError::NotOrgMember(_, _) => unauthorized(errors::NOT_ORG_MEMBER),
            _ => ApiError::internal(err.to_string()),
        })?;
    if member.role == OrgRole::Member {
        return Err(unauthorized(errors::PERMISSION_DENIED));
    }
    Ok((db, org_id))
}

/// Dispatch org-member removal hooks best-effort.
async fn dispatch_org_member_removed(state: &AnkhWebState, payload: OrgMemberRemoved) {
    if let Err(error) = state.hooks().on_org_member_removed(payload).await {
        state.record_hook_failure("on_org_member_removed", error);
    }
}
