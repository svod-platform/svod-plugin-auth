//! Domain types and the authentication storage port (accounts, logins, 2FA, registration tokens,
//! role grants).
//!
//! The module gets the port implementation by type from the service registry (`Platform`).

use async_trait::async_trait;
use jiff::Timestamp;
use std::collections::HashMap;
use uuid::Uuid;

use svod_kernel::error::ApiResult;

/// One-time registration link for a local user.
#[derive(Debug, Clone)]
pub struct RegistrationToken {
    pub id: Uuid,
    pub token: String,
    pub role: String,
    pub note: Option<String>,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
    pub used_by: Option<String>,
    pub created_by: String,
    pub created_at: Timestamp,
}

/// Data for creating a registration link.
#[derive(Debug, Clone)]
pub struct RegistrationTokenNew {
    pub token: String,
    pub role: String,
    pub note: Option<String>,
    pub expires_at: Timestamp,
    pub created_by: String,
}

/// OIDC login role assignment: a predefined “login → role” mapping. Applied once, when the user is
/// first created by the OIDC provider.
#[derive(Debug, Clone)]
pub struct OidcRoleGrant {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub note: Option<String>,
    pub applied_at: Option<Timestamp>,
    pub created_by: String,
    pub created_at: Timestamp,
}

/// Data for creating an OIDC role assignment.
#[derive(Debug, Clone)]
pub struct OidcRoleGrantNew {
    pub username: String,
    pub role: String,
    pub note: Option<String>,
    pub created_by: String,
}

/// Local user (username/password login), managed by an admin.
#[derive(Debug, Clone)]
pub struct LocalUser {
    pub id: Uuid,
    pub username: String,
    pub name: String,
    pub email: Option<String>,
    pub role: String,
    pub active: bool,
    pub created_at: Timestamp,
    pub created_by: String,
    /// Account source: `local` (password login) | `oidc` (OIDC login).
    pub source: String,
    /// Avatar: image key/URL in shared storage (`/api/v1/uploads/…`). None — no avatar.
    pub avatar_url: Option<String>,
    /// Time zone (IANA). None — not set; use the server default.
    pub timezone: Option<String>,
}

/// Data for authenticating a local user (includes the password hash).
#[derive(Debug, Clone)]
pub struct LocalUserAuth {
    /// Stable account ID — the source of the actor's `uid` for local login.
    pub id: Uuid,
    pub username: String,
    pub name: String,
    pub role: String,
    pub password_hash: String,
    pub active: bool,
}

/// Data for creating a local user.
#[derive(Debug, Clone)]
pub struct LocalUserNew {
    pub username: String,
    pub name: String,
    pub email: Option<String>,
    pub role: String,
    pub password_hash: String,
    pub created_by: String,
}

/// Login event (security log): metadata about a login attempt.
#[derive(Debug, Clone)]
pub struct LoginEvent {
    pub id: Uuid,
    pub username: String,
    pub occurred_at: Timestamp,
    pub method: String,
    pub success: bool,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
}

/// User's two-factor authentication state (TOTP).
#[derive(Debug, Clone)]
pub struct UserTotp {
    pub username: String,
    pub secret: String,
    pub enabled: bool,
}

/// Data for recording a login event.
#[derive(Debug, Clone)]
pub struct LoginEventNew {
    pub username: String,
    pub method: String,
    pub success: bool,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
}

/// Sub-port: local users (account management).
#[async_trait]
pub trait UserRepo: Send + Sync {
    /// All local users (without hashes), newest first.
    async fn list_local_users(&self) -> ApiResult<Vec<LocalUser>>;
    /// Current record by STABLE uid. Needed when identity comes from a long-lived snapshot (API
    /// token): a user can change their login, but not their uid.
    async fn find_local_user_by_uid(&self, uid: &str) -> ApiResult<Option<LocalUser>>;
    /// Local user's login data (includes the password hash), if present.
    async fn find_local_user_auth(&self, username: &str) -> ApiResult<Option<LocalUserAuth>>;
    /// Local user's email by login (for notifications).
    async fn local_user_email(&self, username: &str) -> ApiResult<Option<String>>;
    /// Create a local user. A username conflict returns an error.
    async fn create_local_user(&self, u: LocalUserNew) -> ApiResult<LocalUser>;
    /// Update the name, role, or active status. Returns the updated user, or None.
    async fn update_local_user(
        &self,
        id: Uuid,
        username: String,
        name: String,
        email: Option<String>,
        role: String,
        active: bool,
    ) -> ApiResult<Option<LocalUser>>;
    /// Set or clear the avatar (image key/URL). true if the user was found.
    async fn set_local_user_avatar(&self, id: Uuid, avatar_url: Option<String>) -> ApiResult<bool>;

    /// Set the time zone (IANA) or clear it (None).
    async fn set_local_user_timezone(&self, id: Uuid, timezone: Option<String>) -> ApiResult<bool>;
    /// Delete a local user. true if the user existed.
    async fn delete_local_user(&self, id: Uuid) -> ApiResult<bool>;
}

/// Sub-port: login log (brute-force protection).
#[async_trait]
pub trait LoginEventRepo: Send + Sync {
    /// Record a login event in the log (best-effort on the caller's side).
    async fn log_login_event(&self, ev: LoginEventNew) -> ApiResult<()>;
    /// Login events by identifier (newest first).
    async fn list_login_events(&self, username: &str, limit: i64) -> ApiResult<Vec<LoginEvent>>;
    /// Most recent SUCCESSFUL login for each user: login → event.
    ///
    /// Fetch for the entire list in one query: the admin UI needs this column on every row, and a
    /// per-row query would make opening the section an N+1 operation. Failed attempts are excluded:
    /// this means “when the user logged in,” not “when they tried”; attempts are available in the
    /// login log.
    async fn last_successful_logins(&self) -> ApiResult<HashMap<String, LoginEvent>>;
}

/// Sub-port: two-factor authentication (TOTP + recovery codes).
#[async_trait]
pub trait TotpRepo: Send + Sync {
    /// User's TOTP state (secret + whether 2FA is enabled).
    async fn get_user_totp(&self, username: &str) -> ApiResult<Option<UserTotp>>;
    /// Create or update the TOTP secret and enabled flag (upsert by username).
    async fn set_user_totp(&self, username: &str, secret: &str, enabled: bool) -> ApiResult<()>;
    /// Remove the user's 2FA completely (secret + recovery codes).
    async fn delete_user_totp(&self, username: &str) -> ApiResult<()>;
    /// Replace the user's recovery codes (SHA-256 hashes).
    async fn set_recovery_codes(&self, username: &str, hashes: Vec<String>) -> ApiResult<()>;
    /// Redeem one recovery code by hash; true if an unused code was found.
    async fn consume_recovery_code(&self, username: &str, code_hash: &str) -> ApiResult<bool>;
    /// Number of remaining (unused) recovery codes.
    async fn count_recovery_codes(&self, username: &str) -> ApiResult<i64>;
}

/// Sub-port: one-time registration links.
#[async_trait]
pub trait RegistrationRepo: Send + Sync {
    /// Create a one-time registration link.
    async fn create_registration_token(
        &self,
        t: RegistrationTokenNew,
    ) -> ApiResult<RegistrationToken>;
    /// All registration links (newest first) — for the admin UI.
    async fn list_registration_tokens(&self) -> ApiResult<Vec<RegistrationToken>>;
    /// Look up a link by token (to validate it before showing the form).
    async fn find_registration_token(&self, token: &str) -> ApiResult<Option<RegistrationToken>>;
    /// Atomically “claim” the token (mark it as used) if it is valid, unused, and unexpired.
    /// Returns the role from the token, or None.
    async fn reserve_registration_token(
        &self,
        token: &str,
        used_by: &str,
    ) -> ApiResult<Option<String>>;
    /// Release the token (undo the claim) if user creation fails.
    async fn release_registration_token(&self, token: &str) -> ApiResult<()>;
    /// Revoke (delete) a registration link. true if it existed.
    async fn delete_registration_token(&self, id: Uuid) -> ApiResult<bool>;
}

/// Sub-port: OIDC role assignments (login → role before first login).
#[async_trait]
pub trait OidcGrantRepo: Send + Sync {
    /// Create an OIDC role assignment (“login → role”).
    async fn create_oidc_role_grant(&self, g: OidcRoleGrantNew) -> ApiResult<OidcRoleGrant>;
    /// All OIDC role assignments (newest first) — for the admin UI.
    async fn list_oidc_role_grants(&self) -> ApiResult<Vec<OidcRoleGrant>>;
    /// Delete an OIDC role assignment. true if it existed.
    async fn delete_oidc_role_grant(&self, id: Uuid) -> ApiResult<bool>;
}

/// Long-lived API token (`svod_*`). The owner's identity is stored as a SNAPSHOT
/// (uid/username/owner_name/role at creation time): the auth path does not query the directory. The
/// role is fixed; if the owner's role changes, recreate or revoke the token.
#[derive(Debug, Clone)]
pub struct ApiToken {
    pub id: Uuid,
    pub user_id: String,
    pub username: String,
    pub owner_name: String,
    /// Human-readable token name (label).
    pub name: String,
    pub role: String,
    /// SHA-256 hex of the plaintext (`svod_…`). The token itself is not stored.
    pub token_hash: String,
    pub expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
    /// Legacy token: migrated from the previous system. It works, but the frontend shows a “rotate”
    /// badge; after rotation, it is replaced with a native token.
    pub legacy: bool,
    /// When the token was last used. `None` — not used since the timestamp was introduced. Updated
    /// with reduced precision (see `touch_api_token`).
    pub last_used_at: Option<Timestamp>,
    /// `full` grants access within the owner's permissions; `drafts` limits access to creating and
    /// editing drafts. The application defines the routes.
    pub scope: String,
}

/// Data for creating an API token (hash already computed by the caller).
#[derive(Debug, Clone)]
pub struct ApiTokenNew {
    pub user_id: String,
    pub username: String,
    pub owner_name: String,
    pub name: String,
    pub role: String,
    pub token_hash: String,
    pub expires_at: Option<Timestamp>,
    pub scope: String,
}

/// Sub-port: long-lived API tokens for agents/integrations.
#[async_trait]
pub trait ApiTokenRepo: Send + Sync {
    /// Create a token (hash and identity snapshot already prepared).
    async fn create_api_token(&self, t: ApiTokenNew) -> ApiResult<ApiToken>;
    /// Owner's tokens (newest first) — for management in settings.
    async fn list_api_tokens(&self, user_id: &str) -> ApiResult<Vec<ApiToken>>;
    /// Find a token by SHA-256 hex (for authentication). Do not return revoked tokens.
    async fn find_api_token_by_hash(&self, hash: &str) -> ApiResult<Option<ApiToken>>;
    /// Revoke (soft-delete) an owner's token. true if a row existed.
    async fn delete_api_token(&self, id: Uuid, user_id: &str) -> ApiResult<bool>;
    /// Update the identity snapshot in ALL active tokens for the owner (by stable uid). The token's
    /// identity is a snapshot from creation time: after a login change, it was stale, and `/me`
    /// with the token showed the old name even though record authorship had already been updated.
    /// Returns the number of updated rows.
    async fn refresh_api_token_owner(
        &self,
        user_id: &str,
        username: &str,
        owner_name: &str,
        role: &str,
    ) -> ApiResult<u64>;
    /// Record token usage.
    async fn touch_api_token(&self, id: Uuid, at: Timestamp) -> ApiResult<()>;
    /// Record an object created by this token (repeated calls do not return an error). A token with
    /// a narrow scope can later edit only these objects.
    async fn remember_token_object(&self, token_id: Uuid, object_id: Uuid) -> ApiResult<()>;
    /// Whether this object was created using this token.
    async fn token_owns_object(&self, token_id: Uuid, object_id: Uuid) -> ApiResult<bool>;
    /// Number of objects created for the token limit check.
    async fn count_token_objects(&self, token_id: Uuid) -> ApiResult<u64>;
}

svod_kernel::port!(dyn UserRepo, "UserRepo");

svod_kernel::port!(dyn ApiTokenRepo, "ApiTokenRepo");

svod_kernel::port!(dyn LoginEventRepo, "LoginEventRepo");

svod_kernel::port!(dyn TotpRepo, "TotpRepo");

svod_kernel::port!(dyn RegistrationRepo, "RegistrationRepo");

svod_kernel::port!(dyn OidcGrantRepo, "OidcGrantRepo");
