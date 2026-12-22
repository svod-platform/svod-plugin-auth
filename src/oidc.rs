//! OIDC-клиент (Keycloak): Authorization Code + PKCE, реализован вручную поверх
//! reqwest + jsonwebtoken. После валидации id_token claims маппятся в `AuthUser`,
//! выдаётся наша session-cookie (тот же шов, что у локального входа).
//!
//! Поток: `GET /auth/oidc/login` → редирект на Keycloak (PKCE/state/nonce в
//! подписанной tx-cookie) → Keycloak → `GET /auth/oidc/callback` → обмен кода,
//! валидация id_token (подпись по JWKS, iss/aud/exp/nonce) → session-cookie → SPA.
/// Настройки OIDC-клиента (Keycloak). Все обязательны при включении.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// URL realm-а: http://localhost:8081/realms/airegistry
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Куда Keycloak вернёт код: .../api/v1/auth/oidc/callback
    pub redirect_uri: String,
    /// Куда увести браузер после успешного входа (SPA).
    pub post_login_url: String,
}

use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::{
    Json,
    extract::Query,
    http::{HeaderMap, header},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use svod_kernel::AppState;

pub(crate) mod managed;

pub(crate) fn routes() -> axum::Router<AppState> {
    use crate::user_admin;
    use axum::routing::{delete, get, post};
    axum::Router::new()
        .route("/auth/oidc/login", get(managed::login))
        .route("/auth/oidc/callback", get(callback))
        .route("/auth/oidc/logout", post(managed::logout))
        .route(
            "/admin/oidc-role-grants",
            get(user_admin::list_oidc_grants).post(user_admin::create_oidc_grant),
        )
        .route(
            "/admin/oidc-role-grants/{id}",
            delete(user_admin::delete_oidc_grant),
        )
}

const TX_COOKIE: &str = "oidc_tx";
const TX_PATH: &str = "/api/v1/auth/oidc";
/// id_token хранится для end-session (id_token_hint при выходе).
const ID_COOKIE: &str = "oidc_id";
const ID_PATH: &str = "/api/v1/auth";
/// Метка выхода: случайный state, с которым ЕЛК вернёт браузер после
/// завершения своей сессии. Лежит в куке на пути колбэка — колбэк по ней
/// отличает возврат после выхода от входа.
const LOGOUT_COOKIE: &str = "oidc_logout";

struct Runtime {
    cfg: OidcConfig,
    auth_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: Option<String>,
    secret: String,
    http: reqwest::Client,
    jwks: RwLock<Option<KeyCache>>,
}

// RwLock+Arc (не OnceLock): Runtime переинициализируется на лету при сохранении
// настроек ЕЛК в админке (DB + env-override) с повторным discovery. Читатели
// берут owned Arc и держат его через .await (lock сразу отпускается).
pub(crate) struct Client {
    runtime: RwLock<Option<Arc<Runtime>>>,
    secret: String,
    auto_redirect: bool,
}
svod_kernel::port!(Client, "OidcRuntime");

impl Client {
    pub(crate) fn new(secret: String) -> Self {
        Self {
            runtime: RwLock::new(None),
            secret,
            auto_redirect: !svod_kernel::config::flag("DISABLE_OIDC_AUTO_REDIRECT"),
        }
    }

    fn runtime(&self) -> Option<Arc<Runtime>> {
        self.runtime
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    async fn configure(&self, cfg: Option<OidcConfig>) -> Result<(), String> {
        let runtime = match cfg {
            Some(cfg) => Some(Arc::new(
                build_runtime(cfg, self.secret.clone())
                    .await
                    .ok_or_else(|| {
                        "OIDC discovery не удался: проверьте issuer и доступность Keycloak"
                            .to_owned()
                    })?,
            )),
            None => None,
        };
        *self
            .runtime
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = runtime;
        Ok(())
    }
}

pub fn auto_redirect_enabled(state: &AppState) -> bool {
    state
        .get::<Client>()
        .is_some_and(|client| client.auto_redirect && client.runtime().is_some())
}

#[derive(Deserialize)]
struct Discovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: Option<String>,
}

/// Discovery (.well-known) и сборка Runtime. None — issuer недоступен/некорректен
/// (остаётся локальный вход).
async fn build_runtime(cfg: OidcConfig, secret: String) -> Option<Runtime> {
    // Таймаут: чтобы сохранение настроек ЕЛК с недоступным issuer не висло.
    let http = reqwest::Client::builder()
        .tls_certs_only(builtin_roots())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default();
    let url = format!(
        "{}/.well-known/openid-configuration",
        cfg.issuer.trim_end_matches('/')
    );
    match http.get(&url).send().await {
        Ok(resp) => match resp.error_for_status() {
            Ok(resp) => match resp.json::<Discovery>().await {
                Ok(d) => {
                    tracing::info!("OIDC enabled: issuer {}", cfg.issuer);
                    Some(Runtime {
                        jwks: RwLock::new(None),
                        cfg,
                        auth_endpoint: d.authorization_endpoint,
                        token_endpoint: d.token_endpoint,
                        jwks_uri: d.jwks_uri,
                        end_session_endpoint: d.end_session_endpoint,
                        secret,
                        http,
                    })
                }
                Err(e) => {
                    tracing::error!("OIDC discovery: invalid response ({e})");
                    None
                }
            },
            Err(e) => {
                tracing::error!("OIDC discovery: {e}; local login only");
                None
            }
        },
        Err(e) => {
            tracing::error!("OIDC discovery unreachable ({e}); local login only");
            None
        }
    }
}

/// Изменить настройки OIDC зарегистрированного приложения. Если discovery не
/// удался, прежние настройки остаются в силе.
pub async fn reconfigure(state: &AppState, cfg: Option<OidcConfig>) -> Result<(), String> {
    state
        .get::<Client>()
        .ok_or_else(|| "OidcPlugin не подключён".to_owned())?
        .configure(cfg)
        .await
}

pub fn enabled(state: &AppState) -> bool {
    runtime(state).is_some()
}

fn runtime(state: &AppState) -> Option<Arc<Runtime>> {
    state.get::<Client>()?.runtime()
}

fn b64url(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// SPA-страница входа (origin из post_login_url + /login) — для возврата ошибок.
fn front_login(rt: &Runtime) -> String {
    let u = &rt.cfg.post_login_url;
    if let Some(idx) = u.find("://")
        && let Some(slash) = u[idx + 3..].find('/')
    {
        return format!("{}/login", &u[..idx + 3 + slash]);
    }
    format!("{u}/login")
}

// ── tx-cookie (state/nonce/verifier, подписана нашим секретом) ────────────────
#[derive(Serialize, Deserialize)]
struct Tx {
    state: String,
    nonce: String,
    verifier: String,
    exp: u64,
}

fn encode_tx(
    rt: &Runtime,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> jsonwebtoken::errors::Result<String> {
    let tx = Tx {
        state: state.into(),
        nonce: nonce.into(),
        verifier: verifier.into(),
        exp: jsonwebtoken::get_current_timestamp() + 600,
    };
    encode(
        &Header::default(),
        &tx,
        &EncodingKey::from_secret(rt.secret.as_bytes()),
    )
}
fn decode_tx(rt: &Runtime, token: &str) -> Option<Tx> {
    let v = Validation {
        // Аудиторию проверяем сами (см. валидацию id_token) — здесь только подпись.
        validate_aud: false,
        ..Default::default()
    };
    decode::<Tx>(token, &DecodingKey::from_secret(rt.secret.as_bytes()), &v)
        .ok()
        .map(|d| d.claims)
}

/// Доступные провайдеры входа (для выбора способа на SPA).
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthProviders {
    /// Доступен ли вход через ЕЛК (OIDC настроен).
    pub oidc: bool,
    /// Разрешён ли самописный вход (логин/пароль).
    pub local_login: bool,
    /// Авто-редирект на ЕЛК при отключённом локальном входе.
    pub oidc_auto_redirect: bool,
    pub oidc_logout_post: bool,
    pub credentials_change_ends_session: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf: Option<CsrfTransport>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct CsrfTransport {
    pub cookie: String,
    pub header: String,
}

fn start_login(state: &AppState, jar: CookieJar, secure: bool) -> Response {
    let Some(rt) = runtime(state) else {
        return Redirect::to("/login?error=oidc_disabled").into_response();
    };
    // PKCE: verifier — 64 hex-символа (два uuid), challenge = base64url(sha256).
    let verifier = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let challenge = b64url(Sha256::digest(verifier.as_bytes()));
    let state = uuid::Uuid::new_v4().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();

    let e = |s: &str| urlencoding::encode(s).into_owned();
    let scope = if svod_kernel::config::flag("SVOD_OIDC_LINK_VERIFIED_EMAIL") {
        "openid profile email"
    } else {
        "openid profile"
    };
    let auth_url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        rt.auth_endpoint,
        e(&rt.cfg.client_id),
        e(&rt.cfg.redirect_uri),
        e(scope),
        e(&state),
        e(&nonce),
        e(&challenge),
    );
    let Ok(transaction) = encode_tx(&rt, &state, &nonce, &verifier) else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let cookie = Cookie::build((TX_COOKIE, transaction))
        .path(TX_PATH)
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build();
    (jar.add(cookie), Redirect::to(&auth_url)).into_response()
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct TokenResp {
    id_token: String,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}
#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    n: String,
    e: String,
}

#[derive(Deserialize)]
struct IdClaims {
    sub: Option<String>,
    preferred_username: String,
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    nonce: Option<String>,
}

/// Колбэк OIDC: обмен кода, валидация id_token, выдача session-cookie.
#[utoipa::path(
    get, path = "/api/v1/auth/oidc/callback", tag = "auth",
    description = "Колбэк ЕЛК: проверяет код/state/nonce, валидирует id_token (JWKS), ставит cookie-сессию и редиректит в приложение (или на /login?error при ошибке).",
    params(
        ("code" = Option<String>, Query, description = "Код авторизации от Keycloak"),
        ("state" = Option<String>, Query, description = "CSRF/PKCE state")
    ),
    responses((status = 303, description = "Редирект в приложение (успех) или на /login?error"))
)]
pub async fn callback(
    axum::extract::State(cx): axum::extract::State<crate::AuthCtx>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    client: crate::geoip::ClientIp,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(rt) = runtime(&cx.platform) else {
        return Redirect::to("/login?error=oidc_disabled").into_response();
    };
    let fail = |jar: CookieJar, reason: &str| -> Response {
        let cleared = jar.remove(Cookie::build(TX_COOKIE).path(TX_PATH).build());
        (
            cleared,
            Redirect::to(&format!("{}?error={reason}", front_login(&rt))),
        )
            .into_response()
    };

    // Возврат после выхода из ЕЛК. Адрес возврата после выхода ЕЛК принимает
    // только из списка адресов колбэка клиента, отдельного у нас нет — поэтому
    // ЕЛК присылает браузер сюда же, без кода и с нашей меткой.
    let mark = jar.get(LOGOUT_COOKIE).map(|c| c.value().to_string());
    if is_logout_return(q.code.as_deref(), q.state.as_deref(), mark.as_deref()) {
        let jar = jar.remove(Cookie::build(LOGOUT_COOKIE).path(TX_PATH).build());
        return (jar, Redirect::to(&format!("{}?logout=1", front_login(&rt)))).into_response();
    }

    if q.error.is_some() {
        return fail(jar, "keycloak");
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return fail(jar, "bad_callback");
    };
    let Some(tx) = jar.get(TX_COOKIE).and_then(|c| decode_tx(&rt, c.value())) else {
        return fail(jar, "no_tx");
    };
    if tx.state != state {
        return fail(jar, "state_mismatch");
    }

    let token = match exchange_code(&rt, &code, &tx.verifier).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("OIDC code exchange: {e}");
            return fail(jar, "token");
        }
    };
    let claims = match validate_id_token(&rt, &token.id_token, &tx.nonce).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("OIDC id_token validation: {e}");
            return fail(jar, "idtoken");
        }
    };

    match managed::complete(&cx, &rt, &claims, client, &headers, jar.clone()).await {
        Ok(jar) => finish_login(jar, token.id_token, &rt, managed::secure(&cx.platform)),
        Err(error) => {
            tracing::warn!(%error, "Cannot establish OIDC session");
            fail(jar, "user")
        }
    }
}

async fn record_login(
    cx: &crate::AuthCtx,
    username: &str,
    client: crate::geoip::ClientIp,
    headers: &axum::http::HeaderMap,
) {
    let (user_agent, browser, os) = crate::handlers::agent(headers);
    let _ = cx
        .logins
        .log_login_event(crate::store::LoginEventNew {
            username: username.to_owned(),
            method: "oidc".into(),
            success: true,
            ip: client.0.map(|ip| ip.to_string()),
            user_agent,
            browser,
            os,
        })
        .await;
}

fn finish_login(jar: CookieJar, id_token: String, rt: &Runtime, secure: bool) -> Response {
    // id_token сохраняем для корректного выхода (end-session id_token_hint).
    let id_cookie = Cookie::build((ID_COOKIE, id_token))
        .path(ID_PATH)
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build();

    let jar = jar
        .remove(Cookie::build(TX_COOKIE).path(TX_PATH).build())
        .add(id_cookie);
    (jar, Redirect::to(&rt.cfg.post_login_url)).into_response()
}

fn end_session(state: &AppState, jar: CookieJar, secure: bool, headers: &HeaderMap) -> Response {
    // Полный выход: гасим и нашу сессию, и сессию ЕЛК.
    //
    // Раньше гасили только свою. Сессия ЕЛК оставалась, и следующий человек за
    // тем же компьютером, нажав «Войти», попадал внутрь под чужой учёткой без
    // пароля. Единый вход ВШЭ общий, поэтому выход завершает его и в остальных
    // сервисах вуза — это осознанно, решение 05.10.2026.
    let id_token = jar.get(ID_COOKIE).map(|c| c.value().to_string());
    let jar = jar.remove(Cookie::build(ID_COOKIE).path(ID_PATH).build());
    let to_elk = runtime(state).and_then(|rt| {
        let end = rt.end_session_endpoint.as_deref()?;
        let state = uuid::Uuid::new_v4().simple().to_string();
        let url = end_session_url(
            end,
            &rt.cfg.client_id,
            &rt.cfg.redirect_uri,
            id_token.as_deref(),
            &state,
        )?;
        Some((url, state))
    });
    match to_elk {
        Some((url, state)) => {
            let mark = Cookie::build((LOGOUT_COOKIE, state))
                .path(TX_PATH)
                .http_only(true)
                .same_site(SameSite::Lax)
                .secure(secure)
                .build();
            logout_response(jar.add(mark), &url, headers)
        }
        // ЕЛК выключен или не отдал адрес выхода — выходим только у себя.
        // Метка «только что вышли» не даёт странице входа сразу увести на ЕЛК.
        None => logout_response(jar, "/login?logout=1", headers),
    }
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LogoutRedirect<'a> {
    redirect_url: &'a str,
}

fn logout_response(jar: CookieJar, url: &str, headers: &HeaderMap) -> Response {
    let cache = [(header::CACHE_CONTROL, "no-store")];
    if headers
        .get(header::ACCEPT)
        .is_some_and(|v| v == "application/json")
    {
        (jar, cache, Json(LogoutRedirect { redirect_url: url })).into_response()
    } else {
        (jar, cache, Redirect::to(url)).into_response()
    }
}

/// Адрес выхода ЕЛК.
///
/// `post_logout_redirect_uri` — наш адрес колбэка: другого ЕЛК не примет,
/// список адресов выхода у клиента совпадает со списком адресов колбэка
/// (проверено 05.10.2026: колбэк — 302, страница входа и корень — 400).
///
/// `id_token_hint` передаём, когда он есть: без него Keycloak при живой сессии
/// показывает свою страницу «Вы уверены, что хотите выйти?».
fn end_session_url(
    end_session: &str,
    client_id: &str,
    redirect_uri: &str,
    id_token: Option<&str>,
    state: &str,
) -> Option<String> {
    let mut params = vec![
        ("client_id", client_id),
        ("post_logout_redirect_uri", redirect_uri),
        ("state", state),
    ];
    if let Some(t) = id_token {
        params.push(("id_token_hint", t));
    }
    reqwest::Url::parse_with_params(end_session, &params)
        .ok()
        .map(String::from)
}

/// Это возврат после выхода, а не вход: кода нет, а state совпадает с меткой,
/// которую мы поставили при выходе. Метка случайная — постоянная строка дала
/// бы разлогинить человека любой ссылкой на колбэк.
fn is_logout_return(code: Option<&str>, state: Option<&str>, mark: Option<&str>) -> bool {
    code.is_none() && state.is_some() && state == mark
}

async fn exchange_code(rt: &Runtime, code: &str, verifier: &str) -> anyhow::Result<TokenResp> {
    let resp = rt
        .http
        .post(&rt.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", rt.cfg.redirect_uri.as_str()),
            ("client_id", rt.cfg.client_id.as_str()),
            ("client_secret", rt.cfg.client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await?
        .error_for_status()?;
    Ok(resp.json::<TokenResp>().await?)
}

async fn validate_id_token(
    rt: &Runtime,
    id_token: &str,
    expected_nonce: &str,
) -> anyhow::Result<IdClaims> {
    let header = jsonwebtoken::decode_header(id_token)?;
    let kid = header
        .kid
        .ok_or_else(|| anyhow::anyhow!("id_token без kid"))?;
    let jwks: Jwks = rt
        .http
        .get(&rt.jwks_uri)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let key = jwks
        .keys
        .into_iter()
        .find(|k| k.kid.as_deref() == Some(&kid))
        .ok_or_else(|| anyhow::anyhow!("kid не найден в JWKS"))?;
    let dk = DecodingKey::from_rsa_components(&key.n, &key.e)?;

    let mut val = Validation::new(Algorithm::RS256);
    val.set_audience(&[rt.cfg.client_id.as_str()]);
    val.set_issuer(&[rt.cfg.issuer.as_str()]);
    let data = decode::<IdClaims>(id_token, &dk, &val)?;

    if data.claims.nonce.as_deref() != Some(expected_nonce) {
        return Err(anyhow::anyhow!("nonce не совпал"));
    }
    Ok(data.claims)
}

// ── Bearer-токены OAuth: доступ для внешних клиентов (ChatGPT и подобные) ────
//
// Зачем. Клиенты вроде ChatGPT ходят в MCP по OAuth: человек входит под собой,
// клиент получает access-token и шлёт его в `Authorization: Bearer`. До сих пор
// такой токен у нас не принимался, и единственным способом дать доступ было
// выдать API-токен — общий, под одной учёткой. Двое людей в двух чатах работали
// бы правами `badlord` (админ), и в журнале обе сессии выглядели бы одинаково.
//
// ЧТО ЗДЕСЬ ПРОВЕРЯЕТСЯ И ПОЧЕМУ ИМЕННО ЭТО:
//
// 1. Подпись по JWKS издателя. Алгоритм ЗАДАЁМ САМИ (RS256), а не берём из
//    заголовка токена: иначе подделыватель объявит `alg: none` или подсунет
//    HS256, где нашим «ключом» окажется публичный ключ, который он и так знает.
// 2. Издатель. Токен чужого realm-а нам никто.
// 3. Срок. Проверяет `Validation` по `exp`.
// 4. Адресат (`aud`) из OIDC_BEARER_AUDIENCE. Если список пуст, Bearer отключён.
// 5. Связь (issuer, sub) с активной учётной записью из auth_oidc_subjects.
//
// Права берутся из НАШЕЙ учётки, а не из ролей в токене: роли в Keycloak
// принадлежат Keycloak, а кто у нас менеджер — знаем мы.

/// Кому должен быть выдан Bearer-токен провайдера: значения `aud` через запятую.
/// Для MCP это адрес ресурса из его метаданных (RFC 9728), например
/// `https://mcp.example.ru/mcp`; в Keycloak его кладёт в токен audience-mapper
/// клиента.
fn bearer_audience() -> Vec<String> {
    parse_audiences(svod_kernel::config::str_var("OIDC_BEARER_AUDIENCE").as_deref())
}

fn parse_audiences(v: Option<&str>) -> Vec<String> {
    v.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Сколько держим ключи издателя. Ходить за JWKS на каждый запрос нельзя: это
/// сетевой вызов на каждый вызов API. Час — компромисс: ротация ключей у
/// Keycloak редка, а неизвестный `kid` мы всё равно перечитываем сразу.
const JWKS_TTL: Duration = Duration::from_secs(3600);

struct KeyCache {
    retrieved: std::time::Instant,
    keys: Arc<Vec<Jwk>>,
}

#[derive(Deserialize)]
struct AccessClaims {
    sub: Option<String>,
}

/// Ключи издателя: из памяти, если свежие. `force` — перечитать не глядя на срок
/// (зовём, когда `kid` из токена не нашёлся: скорее всего, ключи повернули).
async fn jwks_keys(rt: &Runtime, force: bool) -> Option<Arc<Vec<Jwk>>> {
    if !force
        && let Ok(g) = rt.jwks.read()
        && let Some(cache) = g.as_ref()
        && cache.retrieved.elapsed() < JWKS_TTL
    {
        return Some(cache.keys.clone());
    }
    let jwks: Jwks = rt
        .http
        .get(&rt.jwks_uri)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    let keys = Arc::new(jwks.keys);
    if let Ok(mut g) = rt.jwks.write() {
        *g = Some(KeyCache {
            retrieved: std::time::Instant::now(),
            keys: keys.clone(),
        });
    }
    Some(keys)
}

/// Проверить access-token и достать из него логин. `None` — токен не наш.
async fn verify_access_token(
    rt: &Runtime,
    token: &str,
    audiences: &[String],
) -> Option<AccessClaims> {
    let validation = validation(&rt.cfg.issuer, audiences)?;
    let header = jsonwebtoken::decode_header(token).ok()?;
    let kid = header.kid?;
    // Сначала из памяти; не нашли ключ — перечитываем и пробуем ещё раз.
    let mut keys = jwks_keys(rt, false).await?;
    if !keys.iter().any(|k| k.kid.as_deref() == Some(&kid)) {
        keys = jwks_keys(rt, true).await?;
    }
    let key = keys.iter().find(|k| k.kid.as_deref() == Some(&kid))?;
    let dk = DecodingKey::from_rsa_components(&key.n, &key.e).ok()?;

    // Алгоритм, издатель и адресат заданы приложением.
    decode::<AccessClaims>(token, &dk, &validation)
        .ok()
        .map(|d| d.claims)
}

/// Правила проверки токена — отдельно, чтобы их можно было прочитать и проверить
/// тестом, а не выискивать среди сетевых вызовов.
fn validation(issuer: &str, audience: &[String]) -> Option<Validation> {
    if audience.is_empty() {
        return None;
    }
    let mut val = Validation::new(Algorithm::RS256);
    val.set_issuer(&[issuer]);
    val.set_audience(audience);
    Some(val)
}

#[cfg(test)]
mod bearer_tests {
    use super::*;
    #[test]
    fn validation_pins_algorithm_and_issuer() -> anyhow::Result<()> {
        let v = validation("https://auth.example/realms/x", &["svc".into()])
            .ok_or_else(|| anyhow::anyhow!("no validation for configured audience"))?;
        assert!(v.algorithms.contains(&Algorithm::RS256));
        assert_eq!(v.algorithms.len(), 1, "ровно один алгоритм, без выбора");
        assert!(v.validate_aud);
        assert!(v.iss.is_some(), "издатель обязан проверяться");
        Ok(())
    }

    #[test]
    fn parses_configured_audiences() {
        assert!(parse_audiences(None).is_empty());
        assert!(parse_audiences(Some(" , ")).is_empty());
        assert_eq!(
            parse_audiences(Some("https://mcp.example/mcp, other")),
            vec!["https://mcp.example/mcp".to_string(), "other".to_string()]
        );
    }

    // Подписываем настоящим RSA-ключом и проверяем тем же путём, что и в бою:
    // `decode` с нашими правилами. Так проверяется поведение, а не поле структуры.
    // Закрытый ключ — PKCS#1 DER; открытый задаём компонентами `n`/`e`, ровно
    // как он приходит из JWKS Keycloak.
    const ЗАКРЫТЫЙ: &[u8] = include_bytes!("../testdata/rsa_private.der");
    const МОДУЛЬ: &str = include_str!("../testdata/rsa_n.txt");
    const ИЗДАТЕЛЬ: &str = "https://auth.example/realms/x";

    fn test_token(aud: serde_json::Value) -> jsonwebtoken::errors::Result<String> {
        let claims = serde_json::json!({
            "iss": ИЗДАТЕЛЬ,
            "exp": jsonwebtoken::get_current_timestamp() + 600,
            "aud": aud,
            "preferred_username": "badlord",
        });
        encode(
            &Header::new(Algorithm::RS256),
            &claims,
            &EncodingKey::from_rsa_der(ЗАКРЫТЫЙ),
        )
    }

    fn accepts_token(t: &str, адресаты: &[&str]) -> jsonwebtoken::errors::Result<bool> {
        let адресаты: Vec<String> = адресаты.iter().map(|s| s.to_string()).collect();
        let Some(validation) = validation(ИЗДАТЕЛЬ, &адресаты) else {
            return Ok(false);
        };
        Ok(decode::<AccessClaims>(
            t,
            &DecodingKey::from_rsa_components(МОДУЛЬ, "AQAB")?,
            &validation,
        )
        .is_ok())
    }

    #[test]
    fn configured_audience_rejects_tokens_for_other_apps() -> anyhow::Result<()> {
        let мой = "https://mcp.example/mcp";
        assert!(accepts_token(
            &test_token(serde_json::json!(["account", мой]))?,
            &[мой]
        )?);
        assert!(accepts_token(&test_token(serde_json::json!(мой))?, &[мой])?);
        assert!(!accepts_token(
            &test_token(serde_json::json!("account"))?,
            &[мой]
        )?);
        assert!(!accepts_token(
            &test_token(serde_json::json!(["account", "grafana"]))?,
            &[мой]
        )?);
        Ok(())
    }

    #[test]
    fn unconfigured_audience_disables_bearer_login() {
        assert!(validation(ИЗДАТЕЛЬ, &[]).is_none());
    }
}

#[cfg(test)]
mod logout_tests {
    use super::*;

    const END: &str = "https://saml.hse.ru/realms/hse/protocol/openid-connect/logout";
    const CB: &str = "https://aicatalog.hse.ru/api/v1/auth/oidc/callback";

    fn query(url: &str) -> anyhow::Result<std::collections::HashMap<String, String>> {
        Ok(reqwest::Url::parse(url)?
            .query_pairs()
            .into_owned()
            .collect())
    }

    #[tokio::test]
    async fn logout_uses_the_same_destination_and_cookies_in_both_response_modes()
    -> anyhow::Result<()> {
        use axum::{body::to_bytes, http::StatusCode};

        let jar = CookieJar::new().add(Cookie::new("logout_marker", "done"));
        let mut headers = HeaderMap::new();
        let redirect = logout_response(jar.clone(), END, &headers);
        assert_eq!(redirect.status(), StatusCode::SEE_OTHER);
        assert_eq!(redirect.headers()[header::LOCATION], END);

        headers.insert(header::ACCEPT, "application/json".parse()?);
        let json = logout_response(jar, END, &headers);
        assert_eq!(json.status(), StatusCode::OK);
        assert!(!json.headers().contains_key(header::LOCATION));
        assert_eq!(json.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(redirect.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(json.headers()[header::SET_COOKIE], "logout_marker=done");
        assert_eq!(
            json.headers()[header::SET_COOKIE],
            redirect.headers()[header::SET_COOKIE]
        );
        let body = to_bytes(json.into_body(), 4 * 1024).await?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body)?,
            serde_json::json!({ "redirectUrl": END })
        );
        Ok(())
    }

    #[test]
    fn end_session_url_returns_to_callback_with_state_and_hint() -> anyhow::Result<()> {
        let url = end_session_url(END, "rai", CB, Some("id.tok.en"), "s1")
            .ok_or_else(|| anyhow::anyhow!("missing logout URL"))?;
        assert!(url.starts_with(END));
        let q = query(&url)?;
        assert_eq!(q["client_id"], "rai");
        // Другой адрес ЕЛК не примет: список адресов выхода = список колбэков.
        assert_eq!(q["post_logout_redirect_uri"], CB);
        assert_eq!(q["state"], "s1");
        // Без подсказки Keycloak спрашивает «Вы уверены?» при живой сессии.
        assert_eq!(q["id_token_hint"], "id.tok.en");
        Ok(())
    }

    #[test]
    fn end_session_url_without_id_token_still_logs_out() -> anyhow::Result<()> {
        // Кука с id_token могла пропасть — выход всё равно идёт через ЕЛК,
        // пусть и с его страницей подтверждения.
        let q = query(
            &end_session_url(END, "rai", CB, None, "s1")
                .ok_or_else(|| anyhow::anyhow!("missing logout URL"))?,
        )?;
        assert!(!q.contains_key("id_token_hint"));
        assert_eq!(q["post_logout_redirect_uri"], CB);
        Ok(())
    }

    #[test]
    fn logout_return_needs_matching_mark_and_no_code() {
        assert!(is_logout_return(None, Some("s1"), Some("s1")));
        // Чужая или подставленная метка — не выход: иначе разлогинить
        // человека можно было бы любой ссылкой на колбэк.
        assert!(!is_logout_return(None, Some("s1"), Some("s2")));
        assert!(!is_logout_return(None, Some("s1"), None));
        assert!(!is_logout_return(None, None, None));
        // С кодом это вход, даже если state совпал.
        assert!(!is_logout_return(Some("code"), Some("s1"), Some("s1")));
    }
}

/// Встроенные корни Mozilla (`webpki-root-certs`): не зависим от того, положены ли
/// в контейнер системные сертификаты. DER для rustls не разбирается — ошибок нет.
fn builtin_roots() -> impl Iterator<Item = reqwest::Certificate> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .flat_map(|c| reqwest::Certificate::from_der(c))
}
