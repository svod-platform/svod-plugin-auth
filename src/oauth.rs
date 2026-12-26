//! OAuth 2.0 for an external application: authorization code with PKCE S256. After signing in and
//! granting access, the application receives a `drafts` token. The user remains the author of
//! drafts they create.
//!
//! One client, configured through the environment: `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_NAME`,
//! `OAUTH_REDIRECT_URIS` (comma-separated, exact match), `OAUTH_TOKEN_TTL_HOURS` (token lifetime,
//! default 8). Without `OAUTH_CLIENT_ID`, sign-in for applications is disabled.
//!
//! Shortcut: codes live in process memory for 60 s; with multiple API replicas or a restart during
//! sign-in, the user will have to click “Allow” again.
use std::collections::{HashMap, hash_map::Entry};
use std::num::IntErrorKind;
use std::sync::{Arc, Mutex};

use axum::extract::{Extension, Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use svod_kernel::AppState;
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::CurrentUser;

use crate::AuthCtx;
use crate::api_token::{SCOPE_DRAFTS, hash_token};
use crate::store::{ApiTokenNew, ApiTokenRepo};

const CODE_TTL_SECS: i64 = 60;

struct Client {
    id: String,
    name: String,
    redirect_uris: Vec<String>,
    ttl_hours: Option<String>,
}

impl Client {
    fn token_expiry(&self, now: Timestamp) -> Option<(i64, Timestamp)> {
        let hours = match self.ttl_hours.as_deref().map(str::parse::<i64>) {
            Some(Ok(hours)) if hours > 0 => hours,
            Some(Err(err))
                if matches!(
                    err.kind(),
                    IntErrorKind::PosOverflow | IntErrorKind::NegOverflow
                ) =>
            {
                return None;
            }
            _ => 8,
        };
        let seconds = hours.checked_mul(3600)?;
        let expires = now.checked_add(SignedDuration::from_secs(seconds)).ok()?;
        Some((seconds, expires))
    }
}

fn client() -> Option<Client> {
    let id = svod_kernel::config::str_var("OAUTH_CLIENT_ID")?;
    let name = svod_kernel::config::str_var("OAUTH_CLIENT_NAME").unwrap_or_else(|| id.clone());
    let redirect_uris = svod_kernel::config::str_var("OAUTH_REDIRECT_URIS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    Some(Client {
        id,
        name,
        redirect_uris,
        ttl_hours: svod_kernel::config::str_var("OAUTH_TOKEN_TTL_HOURS"),
    })
}

/// The client is known and the redirect URI is allowed (exact string match).
fn check(client_id: &str, redirect_uri: &str) -> ApiResult<Client> {
    let c = client().ok_or_else(|| AppError::BadRequest("app sign-in is disabled".into()))?;
    if c.id != client_id {
        return Err(AppError::BadRequest("unknown application".into()));
    }
    if !c.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err(AppError::BadRequest(
            "return URL is not allowed for this application".into(),
        ));
    }
    Ok(c)
}

struct Pending {
    user_id: String,
    username: String,
    owner_name: String,
    role: String,
    client_id: String,
    redirect_uri: String,
    challenge: String,
    expires: Timestamp,
}

#[derive(Default)]
struct Codes(Mutex<HashMap<String, Pending>>);

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/oauth/client", get(client_info))
        .route("/oauth/authorize", post(authorize))
        .route("/oauth/token", post(token))
        .layer(Extension(Arc::new(Codes::default())))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(client_info, authorize, token),
    components(schemas(AuthorizeRequest, TokenRequest))
)]
pub(crate) struct OAuthApi;

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ClientQuery {
    client_id: String,
    redirect_uri: String,
}

/// For the consent screen: the application’s name, and whether the request is valid at all.
#[utoipa::path(get,path="/api/v1/oauth/client",tag="auth",params(ClientQuery),
    responses((status=200,body=Object),(status=400)))]
async fn client_info(Query(q): Query<ClientQuery>) -> ApiResult<Json<serde_json::Value>> {
    let c = check(&q.client_id, &q.redirect_uri)?;
    Ok(Json(
        json!({ "name": c.name, "scope": SCOPE_DRAFTS, "ttlHours": c.ttl_hours }),
    ))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
struct AuthorizeRequest {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    state: String,
}

/// The user clicked “Allow.” Browser session only: a token (including one issued by this same
/// sign-in) cannot grant access to itself.
#[utoipa::path(post,path="/api/v1/oauth/authorize",tag="auth",request_body=AuthorizeRequest,
    responses((status=200,body=Object),(status=400),(status=401),(status=403)))]
async fn authorize(
    Extension(codes): Extension<Arc<Codes>>,
    headers: HeaderMap,
    CurrentUser(user): CurrentUser,
    Json(req): Json<AuthorizeRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    if headers.contains_key(header::AUTHORIZATION) || user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    check(&req.client_id, &req.redirect_uri)?;
    if req.code_challenge_method != "S256" || req.code_challenge.len() < 43 {
        return Err(AppError::BadRequest(
            "PKCE required: code_challenge_method=S256".into(),
        ));
    }
    if !req.scope.is_empty() && req.scope != SCOPE_DRAFTS {
        return Err(AppError::BadRequest(
            "only the drafts scope is available to this application".into(),
        ));
    }
    let code = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let now = Timestamp::now();
    {
        let mut m = codes.0.lock().map_err(svod_kernel::storage::internal)?;
        m.retain(|_, p| p.expires > now);
        m.insert(
            code.clone(),
            Pending {
                user_id: user.uid.clone(),
                username: user.sub.clone(),
                owner_name: user.name.clone(),
                role: user.role.key().to_string(),
                client_id: req.client_id,
                redirect_uri: req.redirect_uri.clone(),
                challenge: req.code_challenge,
                expires: now + SignedDuration::from_secs(CODE_TTL_SECS),
            },
        );
    }
    let sep = if req.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut redirect = format!("{}{sep}code={code}", req.redirect_uri);
    if !req.state.is_empty() {
        redirect.push_str(&format!("&state={}", enc(&req.state)));
    }
    Ok(Json(json!({ "redirect": redirect })))
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn pkce_ok(verifier: &str, challenge: &str) -> bool {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest) == challenge
}

#[derive(Deserialize, utoipa::ToSchema)]
struct TokenRequest {
    grant_type: String,
    code: String,
    redirect_uri: String,
    client_id: String,
    code_verifier: String,
}

/// Error in RFC 6749 §5.2 format, understood by existing OAuth clients.
fn oauth_error(code: &str, desc: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": code, "error_description": desc })),
    )
        .into_response()
}

fn server_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "server_error" })),
    )
        .into_response()
}

/// Exchange a code for a token. A token lifetime configuration error does not consume the code;
/// ordinary exchange failures still consume it.
#[utoipa::path(post,path="/api/v1/oauth/token",tag="auth",
    request_body(content=TokenRequest,content_type="application/x-www-form-urlencoded"),
    responses((status=200,body=Object),(status=400)))]
async fn token(
    State(cx): State<AuthCtx>,
    Extension(codes): Extension<Arc<Codes>>,
    Form(req): Form<TokenRequest>,
) -> Response {
    if req.grant_type != "authorization_code" {
        return oauth_error(
            "unsupported_grant_type",
            "only authorization_code is supported",
        );
    }
    exchange_code(cx.api_tokens.as_ref(), &codes, req, client().as_ref()).await
}

async fn exchange_code(
    api_tokens: &dyn ApiTokenRepo,
    codes: &Codes,
    req: TokenRequest,
    client: Option<&Client>,
) -> Response {
    let (p, c, ttl_secs, expires, now) = {
        let Ok(mut m) = codes.0.lock() else {
            return server_error();
        };
        let Entry::Occupied(entry) = m.entry(req.code) else {
            return oauth_error("invalid_grant", "code is unknown or already used");
        };
        let p = entry.get();
        let now = Timestamp::now();
        if p.expires <= now
            || p.client_id != req.client_id
            || p.redirect_uri != req.redirect_uri
            || !pkce_ok(&req.code_verifier, &p.challenge)
        {
            entry.remove();
            return oauth_error(
                "invalid_grant",
                "code has expired or does not match the request",
            );
        }
        let Some(c) = client.filter(|c| c.id == p.client_id) else {
            entry.remove();
            return oauth_error("invalid_client", "application is no longer registered");
        };
        let Some((ttl_secs, expires)) = c.token_expiry(now) else {
            tracing::error!("OAUTH_TOKEN_TTL_HOURS exceeds the supported range");
            return server_error();
        };
        (entry.remove(), c, ttl_secs, expires, now)
    };
    let plaintext = crate::api_token::gen_plaintext();
    let created = api_tokens
        .create_api_token(ApiTokenNew {
            user_id: p.user_id,
            username: p.username,
            owner_name: p.owner_name,
            name: format!("{} (login {})", c.name, now.strftime("%d.%m.%Y %H:%M UTC")),
            role: p.role,
            token_hash: hash_token(&plaintext),
            expires_at: Some(expires),
            scope: SCOPE_DRAFTS.into(),
        })
        .await;
    match created {
        Ok(_) => Json(json!({
            "access_token": plaintext,
            "token_type": "Bearer",
            "expires_in": ttl_secs,
            "scope": SCOPE_DRAFTS,
        }))
        .into_response(),
        Err(_) => server_error(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636() {
        // Example from Appendix B of RFC 7636.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(pkce_ok(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_ok(
            "other",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }

    #[test]
    fn state_is_url_encoded() {
        assert_eq!(enc("a b&c=d"), "a%20b%26c%3Dd");
    }

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const REDIRECT: &str = "https://example.test/oauth";

    fn exchange_fixture() -> (Codes, Client) {
        let codes = Codes(Mutex::new(HashMap::from([(
            "code".into(),
            Pending {
                user_id: "user".into(),
                username: "user".into(),
                owner_name: "User".into(),
                role: "user".into(),
                client_id: "app".into(),
                redirect_uri: REDIRECT.into(),
                challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                expires: Timestamp::MAX,
            },
        )])));
        let client = Client {
            id: "app".into(),
            name: "App".into(),
            redirect_uris: vec![REDIRECT.into()],
            ttl_hours: None,
        };
        (codes, client)
    }

    fn request(verifier: &str) -> TokenRequest {
        TokenRequest {
            grant_type: "authorization_code".into(),
            code: "code".into(),
            redirect_uri: REDIRECT.into(),
            client_id: "app".into(),
            code_verifier: verifier.into(),
        }
    }

    async fn response_json(response: Response) -> anyhow::Result<serde_json::Value> {
        let body = axum::body::to_bytes(response.into_body(), 1024).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    #[tokio::test]
    async fn token_exchange_keeps_code_on_ttl_overflow() -> anyhow::Result<()> {
        let repo = crate::pg::MemAuth::default();
        let (codes, mut client) = exchange_fixture();

        for ttl in [
            "1000000000",          // Timestamp out of range.
            "9223372036854775807", // Overflow while converting hours to seconds.
            "9223372036854775808", // Overflow while reading hours.
        ] {
            client.ttl_hours = Some(ttl.into());
            let res = exchange_code(&repo, &codes, request(VERIFIER), Some(&client)).await;
            assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR, "{ttl}");
            assert_eq!(
                response_json(res).await?,
                json!({ "error": "server_error" })
            );
        }

        client.ttl_hours = None;
        let res = exchange_code(&repo, &codes, request(VERIFIER), Some(&client)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = response_json(res).await?;
        assert_eq!(body["expires_in"], json!(28_800));
        assert_eq!(body["token_type"], json!("Bearer"));
        assert_eq!(body["scope"], json!(SCOPE_DRAFTS));
        let secret = body["access_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("access token missing"))?;
        let tokens = repo.list_api_tokens("user").await?;
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].token_hash, hash_token(secret));
        assert!(tokens[0].expires_at.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn token_exchange_consumes_code_on_invalid_verifier() -> anyhow::Result<()> {
        let repo = crate::pg::MemAuth::default();
        let (codes, client) = exchange_fixture();

        let res = exchange_code(&repo, &codes, request("other"), Some(&client)).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(res).await?["error"], json!("invalid_grant"));
        let res = exchange_code(&repo, &codes, request(VERIFIER), Some(&client)).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(res).await?["error"], json!("invalid_grant"));
        Ok(())
    }
}
