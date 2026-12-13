//! Минимальный OAuth 2.0 (authorization code + PKCE S256) для внешнего
//! приложения ИИ-помощника: приложение отправляет человека в реестр, тот входит
//! и разрешает доступ, приложение получает токен «только черновики» ОТ ИМЕНИ
//! этого человека. Черновики, созданные помощником, записываются на него.
//!
//! Клиент один и задаётся окружением: `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_NAME`,
//! `OAUTH_REDIRECT_URIS` (через запятую, точное совпадение),
//! `OAUTH_TOKEN_TTL_HOURS` (срок токена, по умолчанию 8). Без `OAUTH_CLIENT_ID`
//! вход для приложений выключен.
//!
//! shortcut: коды живут в памяти процесса (60 с); при нескольких репликах API
//! или перезапуске посреди входа человеку придётся нажать «Разрешить» ещё раз.
use std::collections::HashMap;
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
use crate::store::ApiTokenNew;

const CODE_TTL_SECS: i64 = 60;

struct Client {
    id: String,
    name: String,
    redirect_uris: Vec<String>,
    ttl_hours: i64,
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
    let ttl_hours = svod_kernel::config::str_var("OAUTH_TOKEN_TTL_HOURS")
        .and_then(|v| v.parse().ok())
        .filter(|h: &i64| *h > 0)
        .unwrap_or(8);
    Some(Client {
        id,
        name,
        redirect_uris,
        ttl_hours,
    })
}

/// Клиент известен и адрес возврата разрешён (точное совпадение строки).
fn check(client_id: &str, redirect_uri: &str) -> ApiResult<Client> {
    let c = client().ok_or_else(|| AppError::BadRequest("вход для приложений выключен".into()))?;
    if c.id != client_id {
        return Err(AppError::BadRequest("неизвестное приложение".into()));
    }
    if !c.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err(AppError::BadRequest(
            "адрес возврата приложению не разрешён".into(),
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

#[derive(Deserialize)]
struct ClientQuery {
    client_id: String,
    redirect_uri: String,
}

/// Для экрана согласия: как зовут приложение (и годится ли запрос вообще).
async fn client_info(Query(q): Query<ClientQuery>) -> ApiResult<Json<serde_json::Value>> {
    let c = check(&q.client_id, &q.redirect_uri)?;
    Ok(Json(
        json!({ "name": c.name, "scope": SCOPE_DRAFTS, "ttlHours": c.ttl_hours }),
    ))
}

#[derive(Deserialize)]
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

/// Человек нажал «Разрешить». Только из сессии браузера: токен (в том числе
/// выданный этим же входом) не может разрешать доступ сам себе.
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
            "нужен PKCE: code_challenge_method=S256".into(),
        ));
    }
    if !req.scope.is_empty() && req.scope != SCOPE_DRAFTS {
        return Err(AppError::BadRequest(
            "приложению доступна только область drafts".into(),
        ));
    }
    let code = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let now = Timestamp::now();
    {
        let mut m = codes.0.lock().unwrap();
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

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    code: String,
    redirect_uri: String,
    client_id: String,
    code_verifier: String,
}

/// Ошибка в форме RFC 6749 §5.2 — её понимают готовые клиенты OAuth.
fn oauth_error(code: &str, desc: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": code, "error_description": desc })),
    )
        .into_response()
}

/// Обмен кода на токен. Код одноразовый: изымается до проверок, так что
/// повтор с тем же кодом (даже после ошибки) не пройдёт.
async fn token(
    State(cx): State<AuthCtx>,
    Extension(codes): Extension<Arc<Codes>>,
    Form(req): Form<TokenRequest>,
) -> Response {
    if req.grant_type != "authorization_code" {
        return oauth_error(
            "unsupported_grant_type",
            "поддерживается только authorization_code",
        );
    }
    let Some(p) = codes.0.lock().unwrap().remove(&req.code) else {
        return oauth_error("invalid_grant", "код неизвестен или уже использован");
    };
    if p.expires <= Timestamp::now()
        || p.client_id != req.client_id
        || p.redirect_uri != req.redirect_uri
        || !pkce_ok(&req.code_verifier, &p.challenge)
    {
        return oauth_error("invalid_grant", "код просрочен или не совпадает с запросом");
    }
    let Some(c) = client().filter(|c| c.id == p.client_id) else {
        return oauth_error("invalid_client", "приложение больше не зарегистрировано");
    };
    let plaintext = format!(
        "mytask_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let ttl = SignedDuration::from_hours(c.ttl_hours);
    let expires = Timestamp::now() + ttl;
    let created = cx
        .api_tokens
        .create_api_token(ApiTokenNew {
            user_id: p.user_id,
            username: p.username,
            owner_name: p.owner_name,
            name: format!(
                "{} (вход {})",
                c.name,
                Timestamp::now().strftime("%d.%m.%Y %H:%M UTC")
            ),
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
            "expires_in": ttl.as_secs(),
            "scope": SCOPE_DRAFTS,
        }))
        .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "server_error" })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_по_rfc7636() {
        // Пример из приложения B RFC 7636.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(pkce_ok(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_ok(
            "другой",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }

    #[test]
    fn state_кодируется_и_не_ломает_адрес() {
        assert_eq!(enc("a b&c=d"), "a%20b%26c%3Dd");
    }
}
