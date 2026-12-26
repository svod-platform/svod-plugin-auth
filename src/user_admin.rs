//! An administrator manages local users, roles, and passwords. A local account provides a way to
//! restore access if the OIDC provider is unavailable. The `created_by` field stores the login.
use crate::AuthCtx;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::dto::{
    CreateOidcRoleGrantRequest, CreateTokenRequest, CreateUserRequest, LocalUserView,
    LoginEventView, OidcRoleGrantView, RegistrationTokenStatus, RegistrationTokenView,
    SetPasswordRequest, UpdateUserRequest,
};
use crate::store::{
    LocalUser, LocalUserNew, LoginEvent, OidcRoleGrant, OidcRoleGrantNew, RegistrationToken,
    RegistrationTokenNew,
};
use svod_kernel::datetime::{now_str, utc_rfc3339};
use svod_kernel::domain::access::AuthUser;
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::CurrentUser;

pub(crate) const USER_CREATED: svod_kernel::events::SystemTopic =
    svod_kernel::events::SystemTopic {
        source: "svod.auth",
        topic: "user.created",
        version: 1,
    };

pub(crate) fn require_admin(user: &AuthUser) -> ApiResult<()> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    if !user.can(svod_kernel::authz::caps::ADMIN) {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

fn view(u: LocalUser) -> LocalUserView {
    view_with_login(u, None)
}

/// Same, but includes the last successful login. This is a separate function because there is no
/// need to look up login details when creating or editing a user; they are only needed for the
/// list.
fn view_with_login(u: LocalUser, last: Option<&LoginEvent>) -> LocalUserView {
    LocalUserView {
        id: u.id,
        username: u.username,
        name: u.name,
        email: u.email,
        role: u.role,
        active: u.active,
        created_at: utc_rfc3339(u.created_at),
        created_by: u.created_by,
        source: u.source,
        last_login_at: last.map(|e| utc_rfc3339(e.occurred_at)),
        last_login_method: last.map(|e| e.method.clone()),
        avatar_url: u.avatar_url.filter(|a| !a.trim().is_empty()),
    }
}

/// Valid assignable role (not guest) → machine key.
pub fn valid_role(model: Option<&svod_kernel::authz::RoleModel>, s: &str) -> ApiResult<String> {
    // The project declares its role set, so check against its model, not an enum. The model comes
    // from the application's service registry (previously, from a global).
    let invalid = || AppError::BadRequest("Invalid role".into());
    let model = model.ok_or_else(invalid)?;
    let id = s.trim();
    // Preserve the exact product key and the previous input, “Admin”, for the “admin” role.
    let role = model.role(id).or_else(|| model.role(&id.to_lowercase()));
    role.filter(|r| model.assignable(r.id))
        .map(|r| r.id.to_string())
        .ok_or_else(invalid)
}

fn keeps_admin(model: Option<&svod_kernel::authz::RoleModel>, role: &str, active: bool) -> bool {
    active && model.is_some_and(|m| m.has_cap(role, svod_kernel::authz::caps::ADMIN))
}

/// Normalize the login: lowercase, Latin letters/digits/`._-@`.
pub fn norm_username(s: &str) -> ApiResult<String> {
    let u = s.trim().to_lowercase();
    if u.is_empty()
        || !u
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
    {
        return Err(AppError::BadRequest(
            "Username: Latin letters, digits, and . _ - @".into(),
        ));
    }
    Ok(u)
}

#[utoipa::path(
    get, path = "/api/v1/admin/users", tag = "setup",
    description = "List local users (admin).",
    responses((status = 200, body = [LocalUserView]), (status = 401), (status = 403))
)]
pub async fn list_users(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<LocalUserView>>> {
    require_admin(&user)?;
    let users = cx.users.list_local_users().await?;
    let last = cx.logins.last_successful_logins().await?;
    Ok(Json(
        users
            .into_iter()
            .map(|u| {
                let e = last.get(&u.username).cloned();
                view_with_login(u, e.as_ref())
            })
            .collect(),
    ))
}

#[utoipa::path(
    post, path = "/api/v1/admin/users", tag = "setup",
    description = "Create a local user with an initial password (admin).",
    request_body = CreateUserRequest,
    responses((status = 201, body = LocalUserView), (status = 400), (status = 401), (status = 403), (status = 409))
)]
pub async fn create_user(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<LocalUserView>)> {
    require_admin(&user)?;
    let username = norm_username(&req.username)?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("Name is required".into()));
    }
    let role = valid_role(user.model.as_deref(), &req.role)?;
    let password_hash = crate::PasswordPolicy::for_new_user(&cx, req.password).await?;
    let email = req
        .email
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());
    let created = cx
        .users
        .create_local_user(LocalUserNew {
            username,
            name,
            email,
            role,
            password_hash,
            created_by: user.sub.clone(),
        })
        .await?;
    notify_user_changed(&cx, &created.username, &user);
    if let Err(error) = USER_CREATED
        .emit(
            &cx.platform,
            Some(created.id.to_string()),
            serde_json::json!({"uid": created.id}),
        )
        .await
    {
        // The account already exists; returning a creation error would encourage an invalid retry.
        tracing::error!(%error, "Failed to publish user.created");
    }
    Ok((StatusCode::CREATED, Json(view(created))))
}

#[utoipa::path(
    patch, path = "/api/v1/admin/users/{id}", tag = "setup",
    description = "Update a local user's name, role, or active status (admin).",
    params(("id" = Uuid, Path,)),
    request_body = UpdateUserRequest,
    responses((status = 200, body = LocalUserView), (status = 400), (status = 401), (status = 403), (status = 404))
)]
pub async fn update_user(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResult<Json<LocalUserView>> {
    require_admin(&user)?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("Name is required".into()));
    }
    let role = valid_role(user.model.as_deref(), &req.role)?;
    let users = cx.users.list_local_users().await?;
    let target = users
        .iter()
        .find(|u| u.id == id)
        .ok_or(AppError::NotFound)?
        .clone();
    // Prevent self-lockout: users cannot remove their own admin role or deactivate themselves.
    if target.username == user.sub && !keeps_admin(user.model.as_deref(), &role, req.active) {
        return Err(AppError::BadRequest(
            "Cannot remove the administrator role or deactivate your own account".into(),
        ));
    }
    // Change the login: normalize it, check uniqueness, and transfer ownership references.
    let new_username = match &req.username {
        Some(u) => norm_username(u)?,
        None => target.username.clone(),
    };
    if new_username != target.username
        && users
            .iter()
            .any(|x| x.id != id && x.username == new_username)
    {
        return Err(AppError::BadRequest("Username is already taken".into()));
    }
    // Email: omitted means leave unchanged; empty means clear; otherwise, set it (lowercase).
    let email = match &req.email {
        Some(e) => {
            let t = e.trim().to_lowercase();
            (!t.is_empty()).then_some(t)
        }
        None => target.email.clone(),
    };
    let updated = cx
        .users
        .update_local_user(id, new_username, name, email, role, req.active)
        .await?
        .ok_or(AppError::NotFound)?;
    if updated.username != target.username {
        svod_kernel::authorship::reassign(
            &cx.platform,
            target.username.clone(),
            updated.username.clone(),
        )
        .await;
    }
    // API tokens store an identity snapshot from creation and did not track the account: after a
    // rename, `/me` with the token showed the old login, and after a role change, a demoted
    // administrator retained their old permissions while using the token. Update the snapshot by
    // stable uid on every change.
    match cx
        .api_tokens
        .refresh_api_token_owner(
            &updated.id.to_string(),
            &updated.username,
            &updated.name,
            &updated.role,
        )
        .await
    {
        Ok(n) if n > 0 => tracing::info!("updated identity snapshot in {n} API tokens"),
        Ok(_) => {}
        Err(e) => tracing::warn!("identity snapshot not updated in API tokens: {e}"),
    }
    // Live update: tell admins to redraw the list; tell the affected user (matched by login in
    // code) to reload /me if the role or active status changed.
    notify_user_changed(&cx, &updated.username, &user);
    Ok(Json(view(updated)))
}

/// Publish a “user changed” event to the live update bus.
fn notify_user_changed(cx: &AuthCtx, username: &str, actor: &AuthUser) {
    svod_kernel::events::publish(
        &cx.platform,
        svod_kernel::events::Event::admin(
            "user.changed",
            username.to_string(),
            actor.name.clone(),
            now_str(),
        ),
    );
}

#[utoipa::path(
    get, path = "/api/v1/admin/users/{id}/logins", tag = "setup",
    description = "User login history (browser/OS/IP/method/success), newest first. Admin.",
    params(("id" = Uuid, Path,)),
    responses((status = 200, body = [LoginEventView]), (status = 401), (status = 403), (status = 404))
)]
pub async fn user_logins(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<crate::dto::LoginEventView>>> {
    require_admin(&user)?;
    let target = cx
        .users
        .list_local_users()
        .await?
        .into_iter()
        .find(|u| u.id == id)
        .ok_or(AppError::NotFound)?;
    let events = cx.logins.list_login_events(&target.username, 100).await?;
    let geo = cx.platform.get::<crate::geoip::GeoIp>();
    Ok(Json(
        events
            .into_iter()
            .map(|event| {
                let mut view = crate::dto::LoginEventView::of(event);
                view.location = view
                    .ip
                    .as_deref()
                    .and_then(|s| s.parse().ok())
                    .and_then(|ip| geo.as_ref()?.lookup(ip));
                view
            })
            .collect(),
    ))
}

#[utoipa::path(
    post, path = "/api/v1/admin/users/{id}/totp-reset", tag = "setup",
    description = "Reset (disable) a user's two-factor authentication (admin).",
    params(("id" = Uuid, Path,)),
    responses((status = 204), (status = 401), (status = 403), (status = 404))
)]
pub async fn reset_user_totp(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    let target = cx
        .users
        .list_local_users()
        .await?
        .into_iter()
        .find(|u| u.id == id)
        .ok_or(AppError::NotFound)?;
    cx.totp_repo.delete_user_totp(&target.username).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post, path = "/api/v1/admin/users/{id}/password", tag = "setup",
    description = "Change a local user's password (admin).",
    params(("id" = Uuid, Path,)),
    request_body = SetPasswordRequest,
    responses((status = 204), (status = 400), (status = 401), (status = 403), (status = 404))
)]
pub async fn set_password(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
    Json(req): Json<SetPasswordRequest>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    let policy = cx.platform.require::<crate::PasswordPolicy>();
    let storage = cx.platform.require::<svod_kernel::storage::Storage>();
    let pool = storage
        .pool()
        .ok_or_else(|| AppError::NotConfigured("PostgreSQL is required".into()))?;
    policy.change(pool, id, None, req.password).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete, path = "/api/v1/admin/users/{id}", tag = "setup",
    description = "Delete a local user (admin).",
    params(("id" = Uuid, Path,)),
    responses((status = 204), (status = 400), (status = 401), (status = 403), (status = 404))
)]
pub async fn delete_user(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    let target = cx
        .users
        .list_local_users()
        .await?
        .into_iter()
        .find(|u| u.id == id);
    // Do not allow users to delete themselves (prevent self-lockout).
    if let Some(u) = &target
        && u.username == user.sub
    {
        return Err(AppError::BadRequest(
            "Cannot delete your own account".into(),
        ));
    }
    if cx.users.delete_local_user(id).await? {
        if let Some(u) = target {
            notify_user_changed(&cx, &u.username, &user);
        }
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

/// Random registration link token (256 bits of entropy from two UUID v4 values).
pub fn gen_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Registration link representation with status (active/used/expired).
pub fn token_view(t: RegistrationToken) -> RegistrationTokenView {
    let status = if t.used_at.is_some() {
        RegistrationTokenStatus::Used
    } else if t.expires_at <= Timestamp::now() {
        RegistrationTokenStatus::Expired
    } else {
        RegistrationTokenStatus::Active
    };
    RegistrationTokenView {
        id: t.id,
        token: t.token,
        role: t.role,
        note: t.note,
        expires_at: utc_rfc3339(t.expires_at),
        created_at: utc_rfc3339(t.created_at),
        created_by: t.created_by,
        status,
        used_by: t.used_by,
    }
}

#[utoipa::path(
    get, path = "/api/v1/admin/registration-tokens", tag = "setup",
    description = "List registration links (admin).",
    responses((status = 200, body = [RegistrationTokenView]), (status = 401), (status = 403))
)]
pub async fn list_tokens(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<RegistrationTokenView>>> {
    require_admin(&user)?;
    let tokens = cx.registration.list_registration_tokens().await?;
    Ok(Json(tokens.into_iter().map(token_view).collect()))
}

#[utoipa::path(
    post, path = "/api/v1/admin/registration-tokens", tag = "setup",
    description = "Create a one-time registration link with a role (admin).",
    request_body = CreateTokenRequest,
    responses((status = 201, body = RegistrationTokenView), (status = 400), (status = 401), (status = 403))
)]
pub async fn create_token(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<CreateTokenRequest>,
) -> ApiResult<(StatusCode, Json<RegistrationTokenView>)> {
    require_admin(&user)?;
    let role = valid_role(user.model.as_deref(), &req.role)?;
    let days = req.expires_days.unwrap_or(7).clamp(1, 90);
    let expires_at = Timestamp::now() + SignedDuration::from_hours(days * 24);
    let note = req
        .note
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    let created = cx
        .registration
        .create_registration_token(RegistrationTokenNew {
            token: gen_token(),
            role,
            note,
            expires_at,
            created_by: user.sub.clone(),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(token_view(created))))
}

#[utoipa::path(
    delete, path = "/api/v1/admin/registration-tokens/{id}", tag = "setup",
    description = "Revoke a registration link (admin).",
    params(("id" = Uuid, Path,)),
    responses((status = 204), (status = 401), (status = 403), (status = 404))
)]
pub async fn delete_token(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    if cx.registration.delete_registration_token(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

pub fn grant_view(g: OidcRoleGrant) -> OidcRoleGrantView {
    let status = if g.applied_at.is_some() {
        "applied"
    } else {
        "pending"
    };
    OidcRoleGrantView {
        id: g.id,
        username: g.username,
        role: g.role,
        note: g.note,
        status: status.to_string(),
        applied_at: g.applied_at.map(utc_rfc3339),
        created_at: utc_rfc3339(g.created_at),
        created_by: g.created_by,
    }
}

#[utoipa::path(
    get, path = "/api/v1/admin/oidc-role-grants", tag = "setup",
    description = "List preassigned roles in the OIDC, “login → role” (admin).",
    responses((status = 200, body = [OidcRoleGrantView]), (status = 401), (status = 403))
)]
pub async fn list_oidc_grants(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<OidcRoleGrantView>>> {
    require_admin(&user)?;
    let grants = cx.grants.list_oidc_role_grants().await?;
    Ok(Json(grants.into_iter().map(grant_view).collect()))
}

#[utoipa::path(
    post, path = "/api/v1/admin/oidc-role-grants", tag = "setup",
    description = "Preassign a role to a future OIDC user by login (admin).",
    request_body = CreateOidcRoleGrantRequest,
    responses((status = 201, body = OidcRoleGrantView), (status = 400), (status = 401), (status = 403), (status = 409))
)]
pub async fn create_oidc_grant(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<CreateOidcRoleGrantRequest>,
) -> ApiResult<(StatusCode, Json<OidcRoleGrantView>)> {
    require_admin(&user)?;
    let username = norm_username(&req.username)?;
    let role = valid_role(user.model.as_deref(), &req.role)?;
    // This rule applies only to NEW OIDC users. If a user with that login already exists, assign
    // the role in the user list; the rule will not apply.
    if cx
        .users
        .list_local_users()
        .await?
        .iter()
        .any(|u| u.username == username)
    {
        return Err(AppError::Conflict(
            "A user with this username already exists — assign a role in the user list".into(),
        ));
    }
    if cx
        .grants
        .list_oidc_role_grants()
        .await?
        .iter()
        .any(|g| g.username == username && g.applied_at.is_none())
    {
        return Err(AppError::Conflict(
            "A role is already assigned to this username".into(),
        ));
    }
    let note = req
        .note
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    let created = cx
        .grants
        .create_oidc_role_grant(OidcRoleGrantNew {
            username,
            role,
            note,
            created_by: user.sub.clone(),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(grant_view(created))))
}

#[utoipa::path(
    delete, path = "/api/v1/admin/oidc-role-grants/{id}", tag = "setup",
    description = "Delete a preassigned OIDC role (admin).",
    params(("id" = Uuid, Path,)),
    responses((status = 204), (status = 401), (status = 403), (status = 404))
)]
pub async fn delete_oidc_grant(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    if cx.grants.delete_oidc_role_grant(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() -> ApiResult<()> {
        // The project declares its role set; the plugin test defines its own minimal set.
        use svod_kernel::authz::{RoleDef, RoleModel};
        let model = RoleModel {
            roles: vec![
                RoleDef {
                    id: "guest",
                    label_ru: "Guest",
                    label_en: "Guest",
                    caps: &[],
                    clearance: 0,
                },
                RoleDef {
                    id: "reader",
                    label_ru: "Reader",
                    label_en: "Reader",
                    caps: &[],
                    clearance: 1,
                },
                RoleDef {
                    id: "author",
                    label_ru: "Author",
                    label_en: "Author",
                    caps: &[],
                    clearance: 2,
                },
                RoleDef {
                    id: "admin",
                    label_ru: "Administrator",
                    label_en: "Admin",
                    caps: &[],
                    clearance: 3,
                },
            ],
            anonymous: "guest",
            default: "reader",
        };
        assert_eq!(norm_username(" E.Sokolova ")?, "e.sokolova");
        assert!(norm_username("bad user!").is_err());
        assert!(norm_username("").is_err());
        assert_eq!(valid_role(Some(&model), "author")?, "author");
        assert_eq!(valid_role(Some(&model), "Admin")?, "admin");
        assert!(valid_role(Some(&model), "guest").is_err()); // Guest cannot be assigned.
        assert!(valid_role(Some(&model), "whatever").is_err());
        let mut model = model;
        model.roles[2].id = "dept.Operator";
        model.roles[2].caps = &[svod_kernel::authz::caps::ADMIN];
        let id = valid_role(Some(&model), " dept.Operator ")?;
        assert_eq!(id, "dept.Operator");
        assert!(keeps_admin(Some(&model), &id, true));
        assert!(!keeps_admin(Some(&model), &id, false));
        assert!(!keeps_admin(Some(&model), "admin", true));
        assert!(!keeps_admin(None, "admin", true));
        Ok(())
    }
}
