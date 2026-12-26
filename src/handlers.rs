//! Profiles, user directory, and account operations.
use crate::{
    AuthCtx,
    geoip::{ClientIp, SessionLocation},
};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum_extra::extract::cookie::CookieJar;
use jiff::{Timestamp, tz::TimeZoneDatabase};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::dto::{ForgotPasswordRequest, RegisterInfo, RegisterRequest};
use crate::store::LocalUserNew;
use crate::user_admin::norm_username;
use sha2::{Digest, Sha256};
use svod_kernel::datetime::utc_rfc3339;
use svod_kernel::domain::access::Role;
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::CurrentUser;

/// Whether password login is allowed when the application has enabled PasswordPlugin.
pub fn local_login_enabled() -> bool {
    !svod_kernel::config::flag("DISABLE_LOCAL_LOGIN")
}

#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserInfo {
    pub username: String,
    pub name: String,
    pub role: String,
    /// Email from the directory (built-in accounts) or the database (local accounts); may be
    /// absent. Exposed only to authorized users (see me/users).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub email: Option<String>,
    /// Avatar (key/URL in shared storage); None means the frontend displays initials.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub avatar_url: Option<String>,
    /// Timezone (IANA), as stored in the account. Empty means unset.
    ///
    /// Expose this so the browser knows whether to report its detected timezone to the server.
    /// Otherwise, a choice made on one device could be overwritten by detection on another.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub timezone: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    #[serde(flatten)]
    pub user: UserInfo,
    pub uid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub session_location: Option<SessionLocation>,
}

/// Role ID and labels from `RoleModel`. The client displays labels from this directory and does not
/// replace unknown roles with a default.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleInfo {
    /// Role ID, also returned in `/me` and in event recipients.
    pub id: String,
    pub label_ru: String,
    pub label_en: String,
}

#[utoipa::path(
    get, path = "/api/v1/roles", tag = "auth",
    description = "Roles configured for this installation: IDs and labels.",
    responses((status = 200, body = [RoleInfo]))
)]
pub async fn roles(
    State(_cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> Json<Vec<RoleInfo>> {
    // The directory is public, including to guests: role labels are not secret, and the login
    // screen and admin UI need them before a user signs in.
    let Some(model) = user.model.as_deref() else {
        return Json(Vec::new());
    };
    Json(
        model
            .roles
            .iter()
            .map(|r| RoleInfo {
                id: r.id.to_string(),
                label_ru: r.label_ru.to_string(),
                label_en: r.label_en.to_string(),
            })
            .collect(),
    )
}

/// Login response: either a user (login complete) or a second-factor challenge.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub user: Option<UserInfo>,
    pub two_factor_required: bool,
}

/// Second-factor code (from an authenticator app or a recovery code).
#[derive(Deserialize, ToSchema)]
pub struct TotpCodeRequest {
    pub code: String,
}

/// Data for adding TOTP to an authenticator app (QR code + manual entry).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpSetupResponse {
    pub qr: String,
    pub url: String,
    pub secret: String,
}

/// User's 2FA status.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpStatusResponse {
    pub enabled: bool,
    pub recovery_remaining: i64,
}

/// Recovery codes, issued once when 2FA is enabled.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpEnableResponse {
    pub recovery_codes: Vec<String>,
}

pub(crate) fn info(user_sub: &str, name: &str, role: Role, email: Option<String>) -> UserInfo {
    info_av(user_sub, name, role, email, None)
}

fn info_av(
    user_sub: &str,
    name: &str,
    role: Role,
    email: Option<String>,
    avatar_url: Option<String>,
) -> UserInfo {
    UserInfo {
        username: user_sub.into(),
        name: name.into(),
        role: role.key().into(),
        email: email.filter(|e| !e.trim().is_empty()),
        avatar_url: avatar_url.filter(|a| !a.trim().is_empty()),
        timezone: None,
    }
}

pub(crate) fn agent(headers: &HeaderMap) -> (Option<String>, Option<String>, Option<String>) {
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let (browser, os) = match ua.as_deref().and_then(|u| {
        woothee::parser::Parser::new()
            .parse(u)
            .map(|r| (r.name.to_string(), r.os.to_string()))
    }) {
        Some((b, o)) => (Some(b), Some(o)),
        None => (None, None),
    };
    (ua, browser, os)
}

/// Generate readable recovery codes (format XXXX-XXXX).
fn gen_recovery_codes(n: usize) -> Vec<String> {
    (0..n)
        .map(|_| {
            let h = uuid::Uuid::new_v4().simple().to_string();
            format!("{}-{}", &h[0..4], &h[4..8]).to_uppercase()
        })
        .collect()
}

/// Normalized sha256 hash of a recovery code (case and hyphens do not matter).
pub(crate) fn hash_recovery(code: &str) -> String {
    let norm = code.trim().to_uppercase().replace('-', "");
    Sha256::digest(norm.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[utoipa::path(
    get, path = "/api/v1/auth/totp/status", tag = "auth",
    description = "Current user's 2FA status (whether enabled and how many recovery codes remain).",
    responses((status = 200, body = TotpStatusResponse), (status = 401))
)]
pub async fn totp_status(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<TotpStatusResponse>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let enabled = matches!(cx.totp_repo.get_user_totp(&user.sub).await?, Some(t) if t.enabled);
    let recovery_remaining = if enabled {
        cx.totp_repo.count_recovery_codes(&user.sub).await?
    } else {
        0
    };
    Ok(Json(TotpStatusResponse {
        enabled,
        recovery_remaining,
    }))
}

#[utoipa::path(
    post, path = "/api/v1/auth/totp/setup", tag = "auth",
    description = "Start 2FA setup: generate a secret and QR code (does not enable 2FA yet).",
    responses((status = 200, body = TotpSetupResponse), (status = 400), (status = 401))
)]
pub async fn totp_setup(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<TotpSetupResponse>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    if matches!(cx.totp_repo.get_user_totp(&user.sub).await?, Some(t) if t.enabled) {
        return Err(AppError::BadRequest(
            "Two-factor authentication is already enabled — disable it first".into(),
        ));
    }
    let secret = crate::totp::generate_secret_b32();
    cx.totp_repo
        .set_user_totp(&user.sub, &secret, false)
        .await?;
    let (qr, url) = crate::totp::qr_and_url(&secret, &user.sub).map_err(AppError::Internal)?;
    Ok(Json(TotpSetupResponse { qr, url, secret }))
}

#[utoipa::path(
    post, path = "/api/v1/auth/totp/enable", tag = "auth",
    description = "Verify the code and enable 2FA. Returns recovery codes (shown once).",
    request_body = TotpCodeRequest,
    responses((status = 200, body = TotpEnableResponse), (status = 400), (status = 401))
)]
pub async fn totp_enable(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<Json<TotpEnableResponse>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let t = cx
        .totp_repo
        .get_user_totp(&user.sub)
        .await?
        .ok_or_else(|| AppError::BadRequest("Start 2FA setup first".into()))?;
    if !crate::totp::verify(&t.secret, &req.code) {
        return Err(AppError::BadRequest("Invalid code".into()));
    }
    cx.totp_repo
        .set_user_totp(&user.sub, &t.secret, true)
        .await?;
    let codes = gen_recovery_codes(10);
    let hashes = codes.iter().map(|c| hash_recovery(c)).collect();
    cx.totp_repo.set_recovery_codes(&user.sub, hashes).await?;
    Ok(Json(TotpEnableResponse {
        recovery_codes: codes,
    }))
}

#[utoipa::path(
    post, path = "/api/v1/auth/totp/disable", tag = "auth",
    description = "Disable 2FA (requires a valid authenticator code or recovery code).",
    request_body = TotpCodeRequest,
    responses((status = 204), (status = 400), (status = 401))
)]
pub async fn totp_disable(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<StatusCode> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let t = cx
        .totp_repo
        .get_user_totp(&user.sub)
        .await?
        .ok_or(AppError::NotFound)?;
    let ok = crate::totp::verify(&t.secret, &req.code)
        || cx
            .totp_repo
            .consume_recovery_code(&user.sub, &hash_recovery(&req.code))
            .await?;
    if !ok {
        return Err(AppError::BadRequest("Invalid code".into()));
    }
    cx.totp_repo.delete_user_totp(&user.sub).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get, path = "/api/v1/auth/register/{token}", tag = "auth",
    description = "Validate a registration link: role and expiry, if the link is valid.",
    params(("token" = String, Path,)),
    responses((status = 200, body = RegisterInfo), (status = 400), (status = 404), (status = 409))
)]
pub async fn register_info(
    State(cx): State<AuthCtx>,
    Path(token): Path<String>,
) -> ApiResult<Json<RegisterInfo>> {
    let t = cx
        .registration
        .find_registration_token(&token)
        .await?
        .ok_or(AppError::NotFound)?;
    if t.used_at.is_some() {
        return Err(AppError::Conflict("Link has already been used".into()));
    }
    if t.expires_at <= Timestamp::now() {
        return Err(AppError::BadRequest("Link has expired".into()));
    }
    Ok(Json(RegisterInfo {
        role: t.role,
        expires_at: utc_rfc3339(t.expires_at),
    }))
}

#[utoipa::path(
    post, path = "/api/v1/auth/register/{token}", tag = "auth",
    description = "Register using a single-use link: the user sets a login/name/password; the role comes from the link. Sets a session cookie.",
    params(("token" = String, Path), ("User-Agent" = Option<String>, Header)),
    request_body = RegisterRequest,
    responses(
        (status = 200, body = UserInfo, headers(("Set-Cookie" = String))),
        (status = 400, description = "Invalid link, malformed JSON, or invalid registration fields",
            content((String = "text/plain"), (svod_kernel::error::ErrorBody = "application/json"))),
        (status = 401), (status = 409),
        (status = 413, body = String, content_type = "text/plain"),
        (status = 415, body = String, content_type = "text/plain"),
        (status = 422, body = String, content_type = "text/plain")
    )
)]
pub async fn register(
    State(cx): State<AuthCtx>,
    jar: CookieJar,
    client: ClientIp,
    headers: HeaderMap,
    Path(token): Path<String>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<(CookieJar, Json<UserInfo>)> {
    let username = norm_username(&req.username)?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("Name is required".into()));
    }
    // Email is optional; do not save an empty string. Normalize to lowercase.
    let email = req
        .email
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    // Atomically claim the token (single use + expiry). Get the role from the token.
    let role_key = cx
        .registration
        .reserve_registration_token(&token, &username)
        .await?
        .ok_or_else(|| AppError::BadRequest("Link is invalid, already used, or expired".into()))?;
    let role = Role::new(role_key.clone());
    let password_hash = match crate::PasswordPolicy::for_new_user(&cx, req.password).await {
        Ok(hash) => hash,
        Err(error) => {
            cx.registration.release_registration_token(&token).await?;
            return Err(error);
        }
    };
    let created = cx
        .users
        .create_local_user(LocalUserNew {
            username: username.clone(),
            name: name.clone(),
            email,
            role: role_key,
            password_hash,
            created_by: "sign-up by link".into(),
        })
        .await;
    match created {
        Ok(u) => {
            let sessions = cx.platform.require::<crate::sessions::Sessions>();
            let jar = sessions
                .establish(jar, &headers, client, u.id, "registration", 0)
                .await?;
            Ok((jar, Json(info(&u.username, &u.name, role, u.email))))
        }
        Err(e) => {
            // Login is taken / other error — release the token so the link is not “burned”.
            let _ = cx.registration.release_registration_token(&token).await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod role_tests {
    use super::*;
    use svod_kernel::authz::{RoleDef, RoleModel, caps};

    #[test]
    fn password_reset_audience_includes_custom_admin_roles() {
        let model = RoleModel {
            roles: vec![RoleDef {
                id: "operator",
                label_ru: "Operator",
                label_en: "Operator",
                caps: &[caps::ADMIN],
                clearance: 1,
            }],
            anonymous: "visitor",
            default: "reader",
        };
        assert_eq!(admin_audience(Some(&model)), ["operator"]);
    }
}

fn admin_audience(model: Option<&svod_kernel::authz::RoleModel>) -> Vec<String> {
    let Some(model) = model else {
        return vec!["admin".into()];
    };
    model
        .roles
        .iter()
        .filter(|r| model.assignable(r.id) && r.caps.contains(&svod_kernel::authz::caps::ADMIN))
        .map(|r| r.id.to_string())
        .collect()
}

#[derive(Serialize, ToSchema)]
pub struct ForgotPasswordResponse {
    ok: bool,
}

/// Password reset request: the user submits their email address, and administrators are notified
/// and reset the password manually (automatic reset later). The response is always generic — do not
/// reveal whether such a user exists.
#[utoipa::path(
    post, path = "/api/v1/auth/forgot-password", tag = "auth",
    description = "Request a password reset by email; administrators are notified.",
    request_body = ForgotPasswordRequest,
    responses((status = 200, body = ForgotPasswordResponse))
)]
pub async fn forgot_password(
    State(cx): State<AuthCtx>,
    Json(req): Json<ForgotPasswordRequest>,
) -> ApiResult<Json<ForgotPasswordResponse>> {
    let email = req.email.trim().to_lowercase();
    if !email.is_empty() {
        let users = cx.users.list_local_users().await.unwrap_or_default();
        let matched = users.iter().find(|u| {
            u.source == "local"
                && u.email.as_deref().map(str::to_lowercase).as_deref() == Some(email.as_str())
        });
        let who = matched
            .map(|u| format!("{} ({email})", u.username))
            .unwrap_or_else(|| email.clone());
        // An event, not a row in another plugin's table: WHICH users to show it to and how to
        // deliver it (in the UI, by email) are the notification plugin's concern. Previously, login
        // looked up the administrator list itself and wrote rows to that plugin's storage, creating
        // a compile-time dependency on it.
        let mut ev = svod_kernel::events::Event::admin(
            "auth",
            "password_reset_request".into(),
            who.clone(),
            utc_rfc3339(Timestamp::now()),
        );
        ev.message = format!("Password reset request: {who}");
        ev.audience_roles = admin_audience(
            cx.platform
                .get::<svod_kernel::authz::RoleModel>()
                .as_deref(),
        );
        svod_kernel::events::notify(&cx.platform, &ev, "").await;
        svod_kernel::events::publish(&cx.platform, ev);
        tracing::info!(
            "password reset request for {email} (matched local user: {})",
            matched.is_some()
        );
    }
    Ok(Json(ForgotPasswordResponse { ok: true }))
}

#[utoipa::path(
    get, path = "/api/v1/me", tag = "auth",
    description = "Current session user (profile and role); 401 for a guest.",
    responses((status = 200, body = SessionInfo), (status = 401))
)]
pub async fn me(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    current: Option<axum::Extension<crate::sessions::Current>>,
) -> ApiResult<Json<SessionInfo>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let local = cx
        .users
        .find_local_user_by_uid(user.uid())
        .await?
        .filter(|u| u.active)
        .ok_or(AppError::Unauthorized)?;
    let mut profile = info_av(
        &local.username,
        &local.name,
        user.role,
        local.email,
        local.avatar_url,
    );
    profile.timezone = local.timezone.filter(|z| !z.trim().is_empty());
    let session_location = current.and_then(|axum::Extension(session)| session.location);
    Ok(Json(SessionInfo {
        user: profile,
        uid: user.uid,
        session_location,
    }))
}

/// Account directory (for selection when granting personal access, etc.). Authorized users only (no
/// external users; confirmed by the customer).
#[utoipa::path(
    get, path = "/api/v1/users", tag = "auth",
    responses((status = 200, body = [UserInfo]), (status = 401))
)]
pub async fn users(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<UserInfo>>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let mut list = Vec::new();
    for u in cx.users.list_local_users().await? {
        if u.active {
            list.push(UserInfo {
                username: u.username,
                name: u.name,
                role: u.role,
                email: u.email.filter(|e| !e.trim().is_empty()),
                avatar_url: u.avatar_url.filter(|a| !a.trim().is_empty()),
                // Other users' timezones are not needed in the shared list and are not exposed.
                timezone: None,
            });
        }
    }
    Ok(Json(list))
}

/// View a colleague’s profile by username (for authenticated users). The identity sent over the
/// wire is the username, so look up the profile by username rather than internal uid.
#[utoipa::path(
    get, path = "/api/v1/users/{username}", tag = "auth",
    params(("username" = String, Path, description = "user login")),
    responses((status = 200, body = UserInfo), (status = 401), (status = 404))
)]
pub async fn user_profile(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(username): Path<String>,
) -> ApiResult<Json<UserInfo>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let uname = username.trim();
    if let Some(u) = cx
        .users
        .list_local_users()
        .await?
        .into_iter()
        .find(|u| u.username == uname && u.active)
    {
        return Ok(Json(UserInfo {
            username: u.username,
            name: u.name,
            role: u.role,
            email: u.email.filter(|e| !e.trim().is_empty()),
            avatar_url: u.avatar_url.filter(|a| !a.trim().is_empty()),
            timezone: None,
        }));
    }
    Err(AppError::NotFound)
}

/// Request body for changing the current user’s time zone.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TimeZoneRequest {
    /// IANA time zone name (`Europe/Moscow`). Empty/None — remove it and use the default.
    #[serde(default)]
    pub timezone: Option<String>,
}

/// Set or clear the current user’s time zone.
///
/// The time zone is NOT needed by the UI—the UI already knows the device’s time zone. Background
/// jobs need it: deadline reminders count calendar days (“due tomorrow”), and each user has their
/// own calendar. While the time zone lived only in browser localStorage, the job treated everyone
/// as having the same offset.
#[utoipa::path(
    put, path = "/api/v1/me/timezone", tag = "auth",
    description = "Set or clear the current user’s IANA time zone.",
    request_body = TimeZoneRequest,
    responses((status = 204), (status = 400), (status = 401), (status = 404))
)]
pub async fn set_my_timezone(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<TimeZoneRequest>,
) -> ApiResult<axum::http::StatusCode> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let id = uuid::Uuid::parse_str(&user.uid).map_err(|_| {
        AppError::BadRequest("timezone is available only for local accounts".into())
    })?;
    let tz = parse_timezone(req.timezone.as_deref())?;
    if !cx.users.set_local_user_timezone(id, tz).await? {
        return Err(AppError::NotFound);
    }
    Ok(axum::http::StatusCode::NO_CONTENT)
}

fn parse_timezone(timezone: Option<&str>) -> ApiResult<Option<String>> {
    let Some(name) = timezone.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    // Check the exact name against the built-in database: Jiff performs a case-insensitive lookup.
    if !TimeZoneDatabase::bundled()
        .available()
        .any(|id| id.as_str() == name)
    {
        return Err(AppError::BadRequest(format!("unknown time zone: {name}")));
    }
    Ok(Some(name.to_owned()))
}

/// Request body for changing the current user’s avatar.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AvatarRequest {
    /// Image key/URL from the shared upload service (`/api/v1/uploads/…`). Empty/None — remove the
    /// avatar.
    #[serde(default)]
    pub avatar_url: Option<String>,
}

/// Set or clear the current user’s avatar. Local accounts only (built-in demo accounts have no
/// database row). The path is based on the current session’s uid.
#[utoipa::path(
    put, path = "/api/v1/me/avatar", tag = "auth",
    description = "Set or clear the current user’s avatar (key from the shared upload service).",
    request_body = AvatarRequest,
    responses((status = 200, body = UserInfo), (status = 400), (status = 401), (status = 404))
)]
pub async fn set_my_avatar(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<AvatarRequest>,
) -> ApiResult<Json<UserInfo>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    // A local account’s uid is its id (uuid). Built-in accounts (uid = login) cannot be edited;
    // they have no row in local_users.
    let id = uuid::Uuid::parse_str(&user.uid)
        .map_err(|_| AppError::BadRequest("avatar is available only for local accounts".into()))?;
    let avatar = req
        .avatar_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if !cx.users.set_local_user_avatar(id, avatar.clone()).await? {
        return Err(AppError::NotFound);
    }
    let email = cx
        .users
        .list_local_users()
        .await
        .ok()
        .and_then(|us| us.into_iter().find(|u| u.id == id).and_then(|u| u.email));
    Ok(Json(info_av(
        &user.sub,
        &user.name,
        user.role.clone(),
        email,
        avatar,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value};
    use utoipa::OpenApi;

    #[test]
    fn auth_profile_contract_flattens_user_and_omits_absent_fields() -> anyhow::Result<()> {
        let session = SessionInfo {
            user: UserInfo {
                username: "reader".into(),
                name: "Reader".into(),
                role: "reader".into(),
                email: None,
                avatar_url: None,
                timezone: None,
            },
            uid: "session-user-id".into(),
            session_location: None,
        };
        assert_eq!(
            to_value(session)?,
            json!({"username": "reader", "name": "Reader", "role": "reader", "uid": "session-user-id"})
        );

        let api = to_value(crate::openapi::CoreApi::openapi())?;
        let schemas = &api["components"]["schemas"];
        let session = schemas["SessionInfo"]["allOf"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("SessionInfo must include the flattened user schema"))?;
        assert!(
            session
                .iter()
                .any(|schema| { schema["$ref"] == "#/components/schemas/UserInfo" })
        );
        let session_properties = session
            .iter()
            .find(|schema| schema["properties"]["uid"]["type"] == "string")
            .ok_or_else(|| anyhow::anyhow!("missing session properties"))?;
        assert_eq!(
            session_properties["properties"]["sessionLocation"]["$ref"],
            "#/components/schemas/SessionLocation"
        );
        assert_eq!(session_properties["required"], json!(["uid"]));

        let profile = &schemas["UserInfo"];
        for field in ["email", "avatarUrl", "timezone"] {
            assert_eq!(profile["properties"][field]["type"], "string");
        }
        assert_eq!(profile["required"], json!(["username", "name", "role"]));
        Ok(())
    }

    #[test]
    fn login_challenge_contract_omits_user_without_allowing_null() -> anyhow::Result<()> {
        let challenge = LoginResponse {
            user: None,
            two_factor_required: true,
        };
        assert_eq!(to_value(challenge)?, json!({"twoFactorRequired": true}));
        let api = to_value(crate::openapi::PasswordApi::openapi())?;
        let schema = &api["components"]["schemas"]["LoginResponse"];
        assert_eq!(
            schema["properties"]["user"]["$ref"],
            "#/components/schemas/UserInfo"
        );
        assert_eq!(schema["required"], json!(["twoFactorRequired"]));
        Ok(())
    }

    #[test]
    fn timezone_preserves_case_and_aliases() -> anyhow::Result<()> {
        for name in [
            "Europe/Moscow",
            "UTC",
            "Etc/GMT+3",
            "US/Eastern",
            "Europe/Kiev",
        ] {
            assert_eq!(parse_timezone(Some(name))?.as_deref(), Some(name));
        }
        assert_eq!(
            parse_timezone(Some("  US/Eastern "))?.as_deref(),
            Some("US/Eastern")
        );
        for name in [
            "europe/Moscow",
            "utc",
            "+03:00",
            "Etc/Unknown",
            "Mars/Olympus",
        ] {
            assert!(matches!(
                parse_timezone(Some(name)),
                Err(AppError::BadRequest(_))
            ));
        }
        assert_eq!(parse_timezone(None)?, None);
        assert_eq!(parse_timezone(Some(" \t"))?, None);
        Ok(())
    }
}
