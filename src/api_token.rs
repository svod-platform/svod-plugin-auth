//! Long-lived API tokens (`svod_*`) for agents and integrations.
//!
//! Present the token as `Authorization: Bearer svod_…`; only its SHA-256 hex is stored in the
//! database (the token itself is shown once, at creation). The owner's identity is a SNAPSHOT taken
//! at creation (uid/username/name/role), so token authentication does not query the user directory.
//! The resolver (`ApiTokenResolver`) plugs into the core — the `CurrentUser` extractor accepts a
//! bearer token when no cookie is present.
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;

use svod_kernel::domain::access::{AuthUser, Role};
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::{ApiTokenResolver, CurrentUser};

use crate::AuthCtx;
use crate::store::{ApiToken, ApiTokenNew, ApiTokenRepo};
use std::sync::Arc;

/// Token scope: everything available to the owner.
pub const SCOPE_FULL: &str = "full";
/// Token with access only to creating and editing one's own drafts. The application determines
/// which routes are available.
pub const SCOPE_DRAFTS: &str = "drafts";

/// SHA-256 hex of the token string (manual hex encoding, as in handlers.rs, without the external
/// `hex` crate). Public: the application uses it to look up the request token.
pub fn hash_token(plaintext: &str) -> String {
    Sha256::digest(plaintext.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Generate a new plaintext `svod_<256-bit hex>` token.
pub(crate) fn gen_plaintext() -> String {
    format!(
        "{}{}{}",
        svod_kernel::session::API_TOKEN_PREFIX,
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
}

/// Parse the lifetime (`30d`/`90d`/`365d`/`Nd`) into an expiration time from now. Empty/None — no
/// expiration. Invalid value — error.
fn expires_from(spec: Option<&str>, now: Timestamp) -> ApiResult<Option<Timestamp>> {
    match spec.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => {
            let days: i64 = s.strip_suffix('d').unwrap_or(s).parse().map_err(|_| {
                AppError::BadRequest("expires_in: expected a number of days, e.g. 90d".into())
            })?;
            if days <= 0 {
                return Err(AppError::BadRequest(
                    "expires_in: duration must be positive".into(),
                ));
            }
            days.checked_mul(86_400)
                .and_then(|seconds| now.checked_add(SignedDuration::from_secs(seconds)).ok())
                .map(Some)
                .ok_or_else(|| AppError::BadRequest("expires_in: duration is too long".into()))
        }
    }
}

// ── DTO ──────────────────────────────────────────────────────────────────────
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiTokenRequest {
    /// Token label, for example “Report import”.
    pub name: String,
    /// Lifetime: `30d`/`90d`/`365d`. Empty — no expiration.
    #[serde(default)]
    pub expires_in: Option<String>,
    /// Scope: `full` (default) or `drafts` — drafts only.
    #[serde(default)]
    pub scope: Option<String>,
}

/// Token representation without the secret (for listing/management).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiTokenView {
    pub id: Uuid,
    pub name: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<Timestamp>,
    #[schema(value_type = String, format = DateTime)]
    pub created_at: Timestamp,
    /// An imported token grants no access. The owner can replace it after logging in.
    pub legacy: bool,
    /// Last used. Owners with multiple tokens can use this to tell which one is currently in use:
    /// the secret is not stored in the database, so there is nothing to compare. `None` — the token
    /// has not been used since the usage timestamp was added.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_used_at: Option<Timestamp>,
    /// Scope: `full` or `drafts`.
    pub scope: String,
}

impl From<ApiToken> for ApiTokenView {
    fn from(t: ApiToken) -> Self {
        ApiTokenView {
            id: t.id,
            name: t.name,
            role: t.role,
            expires_at: t.expires_at,
            created_at: t.created_at,
            legacy: t.legacy,
            last_used_at: t.last_used_at,
            scope: t.scope,
        }
    }
}

/// Creation response: the token itself (shown ONCE) plus its representation.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiTokenResponse {
    /// Plaintext `svod_…` — shown only now; it cannot be recovered later.
    pub token: String,
    #[serde(flatten)]
    pub view: ApiTokenView,
}

// ── Handlers ───────────────────────────────────────────────────────────────
#[utoipa::path(
    post, path = "/api/v1/tokens", tag = "api-tokens",
    description = "Create an API token (`svod_*`) for the current identity. The token is shown once.",
    request_body = CreateApiTokenRequest,
    responses((status = 201, body = CreateApiTokenResponse), (status = 400), (status = 401))
)]
pub async fn create(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<CreateApiTokenRequest>,
) -> ApiResult<(StatusCode, Json<CreateApiTokenResponse>)> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("token name is required".into()));
    }
    let expires_at = expires_from(req.expires_in.as_deref(), Timestamp::now())?;
    let scope = match req.scope.as_deref().map(str::trim) {
        None | Some("") | Some(SCOPE_FULL) => SCOPE_FULL,
        Some(SCOPE_DRAFTS) => SCOPE_DRAFTS,
        Some(other) => {
            return Err(AppError::BadRequest(format!(
                "scope: expected “{SCOPE_FULL}” or “{SCOPE_DRAFTS}”, got “{other}”"
            )));
        }
    };
    let plaintext = gen_plaintext();
    let token = cx
        .api_tokens
        .create_api_token(ApiTokenNew {
            user_id: user.uid.clone(),
            username: user.sub.clone(),
            owner_name: user.name.clone(),
            name,
            role: user.role.key().to_string(),
            token_hash: hash_token(&plaintext),
            expires_at,
            scope: scope.to_string(),
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(CreateApiTokenResponse {
            token: plaintext,
            view: token.into(),
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/v1/tokens", tag = "api-tokens",
    description = "Own API tokens (without secrets).",
    responses((status = 200, body = [ApiTokenView]), (status = 401))
)]
pub async fn list(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<ApiTokenView>>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let list = cx.api_tokens.list_api_tokens(&user.uid).await?;
    Ok(Json(list.into_iter().map(ApiTokenView::from).collect()))
}

#[utoipa::path(
    delete, path = "/api/v1/tokens/{id}", tag = "api-tokens",
    description = "Revoke own API token.",
    params(("id" = Uuid, Path, description = "token uuid")),
    responses((status = 204), (status = 401), (status = 404))
)]
pub async fn revoke(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    if cx.api_tokens.delete_api_token(id, &user.uid).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

#[utoipa::path(
    post, path = "/api/v1/tokens/{id}/rotate", tag = "api-tokens",
    description = "Rotate a token: issue a replacement, display it once, and revoke the old token. This also converts legacy tokens into native tokens.",
    params(("id" = Uuid, Path, description = "uuid of the token to rotate")),
    responses((status = 201, body = CreateApiTokenResponse), (status = 401), (status = 404))
)]
pub async fn rotate(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<CreateApiTokenResponse>)> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    // The old token must be among the caller's own tokens (matched by owner); otherwise, return
    // 404.
    let old = cx
        .api_tokens
        .list_api_tokens(&user.uid)
        .await?
        .into_iter()
        .find(|t| t.id == id)
        .ok_or(AppError::NotFound)?;
    // The new token inherits the old token's label and lifetime, but gets a FRESH identity from the
    // user directory using the stable uid. Previously, it was taken from `user` — that is, from the
    // caller's snapshot; rotating with the token itself would simply carry the stale login into the
    // new token and keep misrepresenting it.
    let fresh = svod_kernel::directory::entries_of(&cx.platform)
        .await
        .into_iter()
        .find(|e| e.uid == user.uid);
    let (username, owner_name, role) = match fresh {
        Some(e) => (e.username, e.name, e.role),
        None => (
            user.sub.clone(),
            user.name.clone(),
            user.role.key().to_string(),
        ),
    };
    let plaintext = gen_plaintext();
    let created = cx
        .api_tokens
        .create_api_token(ApiTokenNew {
            user_id: user.uid.clone(),
            username,
            owner_name,
            name: old.name.clone(),
            role,
            token_hash: hash_token(&plaintext),
            expires_at: old.expires_at,
            // Rotation changes the secret, not the permissions: a restricted token stays
            // restricted.
            scope: old.scope.clone(),
        })
        .await?;
    // Revoke the old token — its previous secret stops working.
    cx.api_tokens.delete_api_token(id, &user.uid).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreateApiTokenResponse {
            token: plaintext,
            view: created.into(),
        }),
    ))
}

// ── Resolver for the core ────────────────────────────────────────────────────────
/// How often to update the usage timestamp: do not write to the database more than once every N
/// minutes. This is precise enough to answer “which token is currently in use”.
const TOUCH_EVERY_MIN: i64 = 5;

/// Resolve a bearer token to an active account by the owner's UUID.
pub struct TokenResolver {
    pub repo: Arc<dyn ApiTokenRepo>,
    pub users: Arc<dyn crate::store::UserRepo>,
}
#[async_trait::async_trait]
impl ApiTokenResolver for TokenResolver {
    async fn resolve(
        &self,
        plaintext: &str,
        model: Option<Arc<svod_kernel::authz::RoleModel>>,
    ) -> Option<AuthUser> {
        let t = self
            .repo
            .find_api_token_by_hash(&hash_token(plaintext))
            .await
            .ok()
            .flatten()?;
        if t.legacy || t.expires_at.is_some_and(|exp| exp <= Timestamp::now()) {
            return None;
        }
        // Update the usage timestamp with throttling to TOUCH_EVERY, in the background: it is for
        // the user in settings, not for the request, and there is no need to pay for a database
        // write on every API call.
        let now = Timestamp::now();
        let stale = t
            .last_used_at
            .is_none_or(|prev| now - prev >= SignedDuration::from_mins(TOUCH_EVERY_MIN));
        if stale {
            let repo = self.repo.clone();
            let id = t.id;
            tokio::spawn(async move {
                if let Err(e) = repo.touch_api_token(id, now).await {
                    tracing::warn!("failed to record token usage: {e}");
                }
            });
        }
        // Resolve identity from the directory by stable uid, NOT from the snapshot in the token.
        // The snapshot is taken once at issuance and becomes stale: when a person's login changes,
        // anything looked up by login can no longer be found. Observed in production: `/tokens`
        // (keyed by uid) returned tokens, while `/notifications` (keyed by login) returned an empty
        // list for the same person. Update the role too: demotions must take effect for issued
        // tokens, or revoked access remains usable until the token is revoked.
        let owner = self.users.find_local_user_by_uid(&t.user_id).await.ok()??;
        if !owner.active {
            return None;
        }
        Some(AuthUser {
            uid: t.user_id,
            sub: owner.username,
            name: owner.name,
            role: Role::new(owner.role),
            model,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pg::MemAuth;
    use crate::store::ApiTokenNew;

    fn new_token(user_id: &str, username: &str, role: &str) -> ApiTokenNew {
        ApiTokenNew {
            user_id: user_id.into(),
            username: username.into(),
            owner_name: "Someone".into(),
            name: "agent".into(),
            role: role.into(),
            token_hash: hash_token(&gen_plaintext()),
            expires_at: None,
            scope: SCOPE_FULL.into(),
        }
    }

    #[test]
    fn expiry_uses_fixed_days_and_rejects_out_of_range_values() -> anyhow::Result<()> {
        let now: Timestamp = "2026-03-08T06:59:15.123456Z".parse()?;
        let tomorrow: Timestamp = "2026-03-09T06:59:15.123456Z".parse()?;

        for spec in [" 1d ", "1"] {
            assert_eq!(expires_from(Some(spec), now)?, Some(tomorrow));
        }
        for spec in [None, Some(" ")] {
            assert_eq!(expires_from(spec, now)?, None);
        }
        for spec in ["0d", "-1d", "1h", "10000000d", "9223372036854775807d"] {
            assert!(matches!(
                expires_from(Some(spec), now),
                Err(AppError::BadRequest(_))
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn bearer_requires_a_live_token_and_active_owner() -> anyhow::Result<()> {
        use crate::store::{LocalUserNew, UserRepo};
        let repo = Arc::new(MemAuth::default());
        let user = repo
            .create_local_user(LocalUserNew {
                username: "ivanov".into(),
                name: "Ivan".into(),
                email: None,
                role: "member".into(),
                password_hash: String::new(),
                created_by: "test".into(),
            })
            .await?;
        let uid = user.id.to_string();
        let resolver = TokenResolver {
            repo: repo.clone(),
            users: repo.clone(),
        };
        let mut token = new_token(&uid, "old-login", "old-role");
        token.token_hash = hash_token("svod_expired");
        token.expires_at = Some(Timestamp::UNIX_EPOCH);
        repo.create_api_token(token).await?;
        let mut token = new_token(&uid, "old-login", "old-role");
        token.token_hash = hash_token("svod_permanent");
        repo.create_api_token(token).await?;
        let mut token = new_token("builtin", "builtin", "admin");
        token.token_hash = hash_token("svod_orphaned");
        repo.create_api_token(token).await?;

        let actual = resolver
            .resolve("svod_permanent", None)
            .await
            .ok_or_else(|| anyhow::anyhow!("active owner missing"))?;
        assert_eq!(actual.uid, uid);
        assert_eq!(actual.sub, "ivanov");
        assert!(actual.role.is("member"));
        assert!(resolver.resolve("svod_expired", None).await.is_none());
        assert!(resolver.resolve("svod_orphaned", None).await.is_none());
        repo.update_local_user(user.id, user.username, user.name, None, user.role, false)
            .await?;
        assert!(resolver.resolve("svod_permanent", None).await.is_none());
        Ok(())
    }

    #[test]
    fn api_token_view_preserves_json_and_openapi_timestamps() -> anyhow::Result<()> {
        use serde_json::{json, to_value};
        use utoipa::OpenApi;

        let at = "2026-03-08T06:59:15.123456Z";
        let timestamp: Timestamp = at.parse()?;
        let mut view = ApiTokenView {
            id: Uuid::nil(),
            name: "agent".into(),
            role: "author".into(),
            expires_at: None,
            created_at: timestamp,
            legacy: false,
            last_used_at: None,
            scope: SCOPE_FULL.into(),
        };
        let mut expected = json!({
            "id": Uuid::nil(),
            "name": "agent",
            "role": "author",
            "createdAt": at,
            "legacy": false,
            "scope": SCOPE_FULL,
        });
        assert_eq!(to_value(&view)?, expected);
        view.expires_at = Some(timestamp);
        view.last_used_at = Some(timestamp);
        expected["expiresAt"] = json!(at);
        expected["lastUsedAt"] = json!(at);
        assert_eq!(to_value(&view)?, expected);

        let spec = to_value(crate::openapi::TokenApi::openapi())?;
        let schema = &spec["components"]["schemas"]["ApiTokenView"];
        let properties = &schema["properties"];
        let required = schema["required"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("required fields missing"))?;
        assert_eq!(properties["createdAt"]["type"], json!("string"));
        assert_eq!(properties["createdAt"]["format"], json!("date-time"));
        assert!(required.contains(&json!("createdAt")));
        for name in ["expiresAt", "lastUsedAt"] {
            assert_eq!(properties[name]["type"], json!(["string", "null"]));
            assert_eq!(properties[name]["format"], json!("date-time"));
            assert!(!required.contains(&json!(name)));
        }
        Ok(())
    }

    #[tokio::test]
    async fn object_ownership_is_scoped_to_the_token() -> anyhow::Result<()> {
        let repo = MemAuth::default();
        let a = repo
            .create_api_token(new_token("u1", "ivanov", "author"))
            .await?;
        let b = repo
            .create_api_token(new_token("u1", "ivanov", "author"))
            .await?;
        let obj = Uuid::new_v4();
        repo.remember_token_object(a.id, obj).await?;
        repo.remember_token_object(a.id, obj).await?; // retry — no error
        assert!(repo.token_owns_object(a.id, obj).await?);
        assert!(
            !repo.token_owns_object(b.id, obj).await?,
            "another person's token for the same person"
        );
        assert!(!repo.token_owns_object(a.id, Uuid::new_v4()).await?);
        repo.remember_token_object(a.id, Uuid::new_v4()).await?;
        assert_eq!(
            repo.count_token_objects(a.id).await?,
            2,
            "duplicate use does not count twice"
        );
        assert_eq!(repo.count_token_objects(b.id).await?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn token_owner_snapshot_tracks_account_changes() -> anyhow::Result<()> {
        let repo = MemAuth::default();
        repo.create_api_token(new_token("uid-1", "badlord", "admin"))
            .await?;
        repo.create_api_token(new_token("uid-2", "someone else's", "employee"))
            .await?;

        let n = repo
            .refresh_api_token_owner("uid-1", "pr0tankist", "Sergey Raskutin", "manager")
            .await?;
        assert_eq!(n, 1, "only the owner's token was touched");

        let mine = repo.list_api_tokens("uid-1").await?;
        assert_eq!(mine[0].username, "pr0tankist");
        assert_eq!(mine[0].owner_name, "Sergey Raskutin");
        // The role is part of the snapshot too: otherwise, a demoted administrator would retain
        // their previous permissions while using the token.
        assert_eq!(mine[0].role, "manager");

        let other = repo.list_api_tokens("uid-2").await?;
        assert_eq!(
            other[0].username, "someone else's",
            "someone else's token was not touched"
        );
        assert_eq!(other[0].role, "employee");
        Ok(())
    }

    #[tokio::test]
    async fn touching_token_updates_last_used_at() -> anyhow::Result<()> {
        let repo = MemAuth::default();
        let t = repo
            .create_api_token(new_token("uid-1", "badlord", "admin"))
            .await?;
        assert!(t.last_used_at.is_none(), "new token has not been used yet");

        let at = Timestamp::now();
        repo.touch_api_token(t.id, at).await?;
        let after = repo.list_api_tokens("uid-1").await?;
        assert_eq!(after[0].last_used_at, Some(at));
        Ok(())
    }
}
