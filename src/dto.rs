//! Authentication plugin DTOs (utoipa schemas): accounts, registration tokens, OIDC role
//! assignments, login log, password reset.
use serde::{Deserialize, Serialize};
use svod_kernel::datetime::utc_rfc3339;
use utoipa::ToSchema;
use uuid::Uuid;

/// Registration link for the admin UI.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationTokenView {
    pub id: Uuid,
    pub token: String,
    pub role: String,
    #[schema(required = true)]
    pub note: Option<String>,
    #[schema(format = DateTime)]
    pub expires_at: String,
    #[schema(format = DateTime)]
    pub created_at: String,
    pub created_by: String,
    pub status: RegistrationTokenStatus,
    #[schema(required = true)]
    pub used_by: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum RegistrationTokenStatus {
    Active,
    Used,
    Expired,
}

/// Create a registration link (role + optional note + expiry in days).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateTokenRequest {
    pub role: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Expiry in days (defaults to 7).
    #[serde(default)]
    pub expires_days: Option<i64>,
}

/// Intended OIDC role for the admin UI (“login → role”).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcRoleGrantView {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub note: Option<String>,
    /// pending / applied
    pub status: String,
    pub applied_at: Option<String>,
    pub created_at: String,
    pub created_by: String,
}

/// Create an intended OIDC role (login + role + optional note).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateOidcRoleGrantRequest {
    pub username: String,
    pub role: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// Validate a registration link (public): what to show on the page.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterInfo {
    pub role: String,
    #[schema(format = DateTime)]
    pub expires_at: String,
}

/// Register using a link (public): the user sets a login/name/password.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterRequest {
    pub username: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub password: String,
}

/// Request a password reset (the user enters their email address).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForgotPasswordRequest {
    pub email: String,
}

/// Local user for the admin UI (without password hash).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LocalUserView {
    pub id: Uuid,
    pub username: String,
    pub name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    pub role: String,
    pub active: bool,
    pub created_at: String,
    pub created_by: String,
    /// `local` (password login) | `oidc` (OIDC login).
    pub source: String,
    /// Last SUCCESSFUL login, RFC 3339. `None` means never logged in.
    ///
    /// `source` indicates the account's origin, while this field indicates the last login method.
    /// For example, a local user can log in through OIDC.
    #[serde(default)]
    #[schema(required = true, format = DateTime)]
    pub last_login_at: Option<String>,
    /// Last successful login method: `local` | `oidc`.
    #[serde(default)]
    #[schema(required = true)]
    pub last_login_method: Option<String>,
    /// User avatar. The admin list shows people with the same faces as the rest of the UI; without
    /// this field, it would show only initials.
    #[serde(default)]
    #[schema(required = true)]
    pub avatar_url: Option<String>,
}

/// Create a local user as an administrator (with an initial password).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateUserRequest {
    pub username: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub role: String,
    pub password: String,
}

/// Update a local user (name/role/active status + optional login/email).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserRequest {
    pub name: String,
    pub role: String,
    pub active: bool,
    /// New login (if it differs, ownership links are migrated). Absent means unchanged.
    #[serde(default)]
    pub username: Option<String>,
    /// Email: absent means unchanged; an empty string clears it; otherwise, set it.
    #[serde(default)]
    pub email: Option<String>,
}

/// Login event (for the admin security log).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginEventView {
    pub occurred_at: String,
    pub method: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub location: Option<crate::geoip::SessionLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub browser: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub user_agent: Option<String>,
}

/// Change a local user's password.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SetPasswordRequest {
    pub password: String,
}

impl LoginEventView {
    pub fn of(e: crate::store::LoginEvent) -> Self {
        LoginEventView {
            occurred_at: utc_rfc3339(e.occurred_at),
            method: e.method,
            success: e.success,
            ip: e.ip,
            location: None,
            browser: e.browser,
            os: e.os,
            user_agent: e.user_agent,
        }
    }
}
