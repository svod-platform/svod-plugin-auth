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

use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use axum::{
    Json,
    extract::Query,
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use svod_kernel::domain::access::Role;

pub(crate) mod managed;

pub(crate) fn provide(platform: &mut svod_kernel::platform::Platform) {
    platform.provide::<dyn svod_kernel::session::OidcTokenResolver>(Arc::new(BearerResolver {
        users: platform.require::<dyn crate::store::UserRepo>(),
    }));
}

pub(crate) fn configure(settings: &svod_kernel::domain::settings::Settings) {
    let cfg = crate::oidc_config(settings);
    let secret = std::env::var("AUTH_SECRET").unwrap_or_default();
    let auto = !svod_kernel::config::flag("DISABLE_OIDC_AUTO_REDIRECT");
    tokio::spawn(init(cfg, secret, auto));
}

pub(crate) fn routes(server_sessions: bool) -> axum::Router<svod_kernel::AppState> {
    use crate::user_admin;
    use axum::routing::{delete, get};
    axum::Router::new()
        .route(
            "/auth/oidc/login",
            if server_sessions {
                get(managed::login)
            } else {
                get(login)
            },
        )
        .route("/auth/oidc/callback", get(callback))
        .route(
            "/auth/oidc/logout",
            if server_sessions {
                axum::routing::post(managed::logout)
            } else {
                get(logout)
            },
        )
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
}

// RwLock+Arc (не OnceLock): Runtime переинициализируется на лету при сохранении
// настроек ЕЛК в админке (DB + env-override) с повторным discovery. Читатели
// берут owned Arc и держат его через .await (lock сразу отпускается).
static RT: RwLock<Option<Arc<Runtime>>> = RwLock::new(None);
static AUTO_REDIRECT: OnceLock<bool> = OnceLock::new();
/// Секрет подписи tx-cookie — сохраняется на старте, чтобы `reconfigure` мог
/// пересобрать Runtime без проброса секрета из хендлера настроек.
static SECRET: OnceLock<String> = OnceLock::new();

/// Авто-редирект на ЕЛК при отключённом локальном входе (вместо показа кнопки).
pub fn auto_redirect_enabled() -> bool {
    AUTO_REDIRECT.get().copied().unwrap_or(true)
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

/// Discovery при старте. Если OIDC выключен или Keycloak недоступен — остаётся
/// только локальный вход (флаг `enabled()` = false).
pub async fn init(cfg: Option<OidcConfig>, secret: String, auto_redirect: bool) {
    init_runtime(cfg, secret, auto_redirect, false).await;
}

async fn init_runtime(cfg: Option<OidcConfig>, secret: String, auto_redirect: bool, managed: bool) {
    let _ = AUTO_REDIRECT.set(auto_redirect);
    let _ = SECRET.set(secret.clone());
    let rt = match cfg {
        None => {
            tracing::info!("OIDC disabled (issuer not set) — local login");
            None
        }
        Some(cfg) => build_runtime(cfg, secret).await,
    };
    if !managed && rt.is_some() && bearer_audience().is_empty() {
        tracing::warn!(
            "Bearer-токены провайдера принимаются без проверки адресата: \
             задайте {АДРЕСАТ}, чтобы не пускать токены чужих приложений realm-а"
        );
    }
    *RT.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = rt.map(Arc::new);
}

/// Переинициализация при сохранении настроек ЕЛК в админке. Возвращает `Err`,
/// если ЕЛК сконфигурирован, но discovery не удался — прежний Runtime при этом
/// сохраняется (вход не ломается).
pub async fn reconfigure(cfg: Option<OidcConfig>) -> Result<(), String> {
    let secret = SECRET.get().cloned().unwrap_or_default();
    match cfg {
        None => {
            *RT.write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            tracing::info!("OIDC disabled via settings — local login");
            Ok(())
        }
        Some(cfg) => match build_runtime(cfg, secret).await {
            Some(r) => {
                *RT.write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(r));
                Ok(())
            }
            None => Err(
                "OIDC discovery не удался: проверьте issuer и доступность Keycloak. \
                 Прежняя конфигурация ЕЛК сохранена."
                    .into(),
            ),
        },
    }
}

pub fn enabled() -> bool {
    RT.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some()
}
fn rt() -> Option<Arc<Runtime>> {
    RT.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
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
}

/// Доступные способы входа (ЕЛК / локальный) — для SPA. Публично.
#[utoipa::path(
    get, path = "/api/v1/auth/providers", tag = "auth",
    description = "Доступные способы входа (ЕЛК / локальный) и поведение авто-редиректа.",
    responses((status = 200, body = AuthProviders))
)]
pub async fn providers() -> Json<AuthProviders> {
    Json(AuthProviders {
        oidc: enabled(),
        local_login: crate::handlers::local_login_enabled(),
        oidc_auto_redirect: auto_redirect_enabled(),
    })
}

/// Старт входа через ЕЛК: PKCE/state/nonce → редирект на Keycloak.
#[utoipa::path(
    get, path = "/api/v1/auth/oidc/login", tag = "auth",
    description = "Старт входа через ЕЛК (Keycloak, Authorization Code + PKCE) — 303-редирект на страницу входа Keycloak.",
    responses((status = 303, description = "Редирект на Keycloak (или на /login?error при выключенном OIDC)"))
)]
pub async fn login(jar: CookieJar) -> Response {
    start_login(jar, crate::handlers::cookie_secure())
}

fn start_login(jar: CookieJar, secure: bool) -> Response {
    let Some(rt) = rt() else {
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
    let auth_url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope=openid%20profile&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        rt.auth_endpoint,
        e(&rt.cfg.client_id),
        e(&rt.cfg.redirect_uri),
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
    let Some(rt) = rt() else {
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

    if cx.platform.get::<crate::OidcPlugin>().is_some() {
        return match managed::complete(&cx, &rt, &claims, client, &headers, jar.clone()).await {
            Ok(jar) => finish_login(jar, token.id_token, &rt, managed::secure(&cx.platform)),
            Err(error) => {
                tracing::warn!(%error, "Cannot establish OIDC session");
                fail(jar, "user")
            }
        };
    }

    // sub нашей сессии = preferred_username (= created_by в сидах), а не uuid sub.
    let name = claims
        .name
        .clone()
        .unwrap_or_else(|| claims.preferred_username.clone());
    // Роль берём ИЗ НАШЕЙ БД, а не из ролей чужого realm Keycloak: при первом входе
    // заводим пользователя как Reader, дальше роль назначает админ в «Пользователях».
    // Второй элемент — прежний логин, если запись подхватили по почте: тогда за
    // человеком нужно перенести и то, что подписано логином (уведомления).
    let (lu, renamed_from) = match cx
        .users
        .upsert_oidc_user(&claims.preferred_username, &name, claims.email.as_deref())
        .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!("OIDC upsert user: {e}");
            return fail(jar, "user");
        }
    };
    if !lu.active {
        return fail(jar, "inactive");
    }
    // Логин сменился — двигаем за человеком чужие данные, подписанные логином
    // (уведомления и т.п.). Свои таблицы auth перенёс уже сам, в хранилище.
    if let Some(prev) = renamed_from {
        let moved =
            svod_kernel::authorship::reassign(&cx.platform, prev.clone(), lu.username.clone())
                .await;
        if moved > 0 {
            tracing::info!(
                "ЕЛК: перенесено записей {moved} с логина {prev} на {}",
                lu.username
            );
        }
        // Личность в API-токенах — снимок на момент их создания, и он остаётся
        // со старым логином: `/me` по токену показывал бы прежнее имя, тогда
        // как авторство записей уже переехало. Токены найдутся по стабильному
        // uid — секрет для этого не нужен.
        match cx
            .api_tokens
            .refresh_api_token_owner(&lu.id.to_string(), &lu.username, &lu.name, &lu.role)
            .await
        {
            Ok(n) if n > 0 => tracing::info!("ЕЛК: обновлён снимок личности в {n} API-токенах"),
            Ok(_) => {}
            Err(e) => tracing::warn!("снимок личности в API-токенах не обновлён: {e}"),
        }
    }
    record_login(&cx, &claims.preferred_username, client, &headers).await;
    let role = Role::new(lu.role.clone());
    // uid актора = наш LocalUser.id — совпадает с тем, что кладёт Directory для
    // OIDC-юзера (source=oidc), чтобы uid→username резолвился. Логин сессии
    // (`sub`) остаётся preferred_username, как и прежде — домен пока читает его.
    let uid = lu.id.to_string();
    let Ok(session) =
        crate::handlers::issue_cookie(&cx, client, &uid, &claims.preferred_username, &name, role)
    else {
        return fail(jar, "session");
    };
    finish_login(
        jar.add(session),
        token.id_token,
        &rt,
        crate::handlers::cookie_secure(),
    )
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

/// Выход через ЕЛК: очистка cookie + end-session в Keycloak.
#[utoipa::path(
    get, path = "/api/v1/auth/oidc/logout", tag = "auth",
    description = "Выход: очищает cookie-сессию и, если вход был через ЕЛК, уводит браузер на end-session Keycloak (завершает SSO-сессию); иначе — на страницу входа.",
    responses((status = 303, description = "Редирект на end-session Keycloak или на страницу входа"))
)]
pub async fn logout(jar: CookieJar) -> Response {
    end_session(
        jar.remove(Cookie::build(crate::handlers::COOKIE).path("/").build()),
        crate::handlers::cookie_secure(),
    )
}

fn end_session(jar: CookieJar, secure: bool) -> Response {
    // Полный выход: гасим и нашу сессию, и сессию ЕЛК.
    //
    // Раньше гасили только свою. Сессия ЕЛК оставалась, и следующий человек за
    // тем же компьютером, нажав «Войти», попадал внутрь под чужой учёткой без
    // пароля. Единый вход ВШЭ общий, поэтому выход завершает его и в остальных
    // сервисах вуза — это осознанно, решение 05.10.2026.
    let id_token = jar.get(ID_COOKIE).map(|c| c.value().to_string());
    let jar = jar.remove(Cookie::build(ID_COOKIE).path(ID_PATH).build());
    let to_elk = rt().and_then(|rt| {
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
            (jar.add(mark), Redirect::to(&url)).into_response()
        }
        // ЕЛК выключен или не отдал адрес выхода — выходим только у себя.
        // Метка «только что вышли» не даёт странице входа сразу увести на ЕЛК.
        None => (jar, Redirect::to("/login?logout=1")).into_response(),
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
// 4. Адресат (`aud`), если задан `OIDC_BEARER_AUDIENCE`. Без этой проверки
//    годится токен, выданный ЛЮБОМУ приложению того же realm-а: человек вошёл
//    в соседний сервис, а его токен открывает и нас. Настройка, а не правило по
//    умолчанию: пока клиенты регистрировались динамически, адресат заранее не
//    был известен, и продукты платформы, которые на это опираются, не должны
//    потерять вход с обновлением плагина.
// 5. ЧЕЛОВЕК ДОЛЖЕН БЫТЬ У НАС. Это главное ограничение, и оно не техническое,
//    а по смыслу: токен нашего realm-а может получить кто угодно, кого туда
//    пустят. Проверки подписи мало. Пускаем только тех, у кого есть активная
//    локальная учётка. Незнакомец с технически валидным токеном остаётся гостем.
//
// Права берутся из НАШЕЙ учётки, а не из ролей в токене: роли в Keycloak
// принадлежат Keycloak, а кто у нас менеджер — знаем мы.

/// Кому должен быть выдан Bearer-токен провайдера: значения `aud` через запятую.
/// Для MCP это адрес ресурса из его метаданных (RFC 9728), например
/// `https://mcp.example.ru/mcp`; в Keycloak его кладёт в токен audience-mapper
/// клиента.
const АДРЕСАТ: &str = "OIDC_BEARER_AUDIENCE";

fn bearer_audience() -> Vec<String> {
    parse_audiences(svod_kernel::config::str_var(АДРЕСАТ).as_deref())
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
    issuer: String,
    retrieved: std::time::Instant,
    keys: Arc<Vec<Jwk>>,
}
static JWKS_CACHE: RwLock<Option<KeyCache>> = RwLock::new(None);

#[derive(Deserialize)]
struct AccessClaims {
    sub: Option<String>,
    /// Логин человека у провайдера. Ему должен соответствовать наш `username`.
    preferred_username: Option<String>,
    /// Запасной вариант, если провайдер не отдал логин.
    #[serde(default)]
    email: Option<String>,
}

/// Ключи издателя: из памяти, если свежие. `force` — перечитать не глядя на срок
/// (зовём, когда `kid` из токена не нашёлся: скорее всего, ключи повернули).
async fn jwks_keys(rt: &Runtime, force: bool) -> Option<Arc<Vec<Jwk>>> {
    if !force
        && let Ok(g) = JWKS_CACHE.read()
        && let Some(cache) = g.as_ref()
        && cache.issuer == rt.cfg.issuer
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
    if let Ok(mut g) = JWKS_CACHE.write() {
        *g = Some(KeyCache {
            issuer: rt.cfg.issuer.clone(),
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
    let header = jsonwebtoken::decode_header(token).ok()?;
    let kid = header.kid?;
    // Сначала из памяти; не нашли ключ — перечитываем и пробуем ещё раз.
    let mut keys = jwks_keys(rt, false).await?;
    if !keys.iter().any(|k| k.kid.as_deref() == Some(&kid)) {
        keys = jwks_keys(rt, true).await?;
    }
    let key = keys.iter().find(|k| k.kid.as_deref() == Some(&kid))?;
    let dk = DecodingKey::from_rsa_components(&key.n, &key.e).ok()?;

    // Алгоритм наш, не из токена. Адресат — если задан, см. вводный комментарий.
    decode::<AccessClaims>(token, &dk, &validation(&rt.cfg.issuer, audiences))
        .ok()
        .map(|d| d.claims)
}

/// Правила проверки токена — отдельно, чтобы их можно было прочитать и проверить
/// тестом, а не выискивать среди сетевых вызовов.
fn validation(issuer: &str, audience: &[String]) -> Validation {
    let mut val = Validation::new(Algorithm::RS256);
    val.set_issuer(&[issuer]);
    if audience.is_empty() {
        val.validate_aud = false;
    } else {
        val.set_audience(audience);
    }
    val
}

/// Резолвер Bearer-токенов провайдера для ядра.
pub struct BearerResolver {
    pub users: Arc<dyn crate::store::UserRepo>,
}

#[async_trait::async_trait]
impl svod_kernel::session::OidcTokenResolver for BearerResolver {
    async fn resolve(
        &self,
        bearer: &str,
        model: Option<Arc<svod_kernel::authz::RoleModel>>,
    ) -> Option<svod_kernel::domain::access::AuthUser> {
        // Похоже ли это вообще на JWT: три части через точку. Дешёвая отсечка,
        // чтобы не дёргать разбор на каждой опечатке в заголовке.
        if bearer.split('.').count() != 3 {
            return None;
        }
        let rt = rt()?;
        let claims = verify_access_token(&rt, bearer, &bearer_audience()).await?;
        let логин = claims.preferred_username.or(claims.email)?;

        identity_of(self.users.as_ref(), &логин, model).await
    }
}

/// Логин от провайдера → наша личность. Вынесено из резолвера, потому что это и
/// есть решающее правило доступа: чужой человек с валидной подписью нам никто.
async fn identity_of(
    users: &dyn crate::store::UserRepo,
    логин: &str,
    model: Option<Arc<svod_kernel::authz::RoleModel>>,
) -> Option<svod_kernel::domain::access::AuthUser> {
    // Учёток у нас девять, поэтому перебор списка дешевле отдельной ручки в
    // хранилище. Появятся сотни — завести поиск по логину в UserRepo.
    let u = users
        .list_local_users()
        .await
        .ok()?
        .into_iter()
        .find(|u| u.username == логин)?;
    // Отключённая учётка не пускается: иначе отобранный доступ живёт ровно
    // столько, сколько не истёк выданный провайдером токен.
    if !u.active {
        return None;
    }
    Some(svod_kernel::domain::access::AuthUser {
        uid: u.id.to_string(),
        sub: u.username,
        name: u.name,
        role: svod_kernel::domain::access::Role::new(u.role),
        model,
    })
}

#[cfg(test)]
mod bearer_tests {
    use super::*;
    use crate::pg::MemAuth;
    use crate::store::{LocalUserNew, UserRepo};

    async fn test_store_with_user(
        username: &str,
        role: &str,
        active: bool,
    ) -> anyhow::Result<MemAuth> {
        let m = MemAuth::default();
        let u = m
            .create_local_user(LocalUserNew {
                username: username.into(),
                name: "Человек".into(),
                email: None,
                role: role.into(),
                password_hash: String::new(),
                created_by: "тест".into(),
            })
            .await?;
        if !active {
            m.update_local_user(
                u.id,
                u.username.clone(),
                u.name.clone(),
                None,
                u.role.clone(),
                false,
            )
            .await?;
        }
        Ok(m)
    }

    /// Алгоритм задаём мы, а не токен. Иначе подделыватель объявит `alg: none`
    /// либо HS256, где «ключом» станет публичный ключ, известный всем.
    #[test]
    fn validation_pins_algorithm_and_issuer() {
        let v = validation("https://auth.example/realms/x", &[]);
        assert!(v.algorithms.contains(&Algorithm::RS256));
        assert_eq!(v.algorithms.len(), 1, "ровно один алгоритм, без выбора");
        assert!(!v.validate_aud, "адресат не задан — не сверяем, как раньше");
        assert!(v.iss.is_some(), "издатель обязан проверяться");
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
        Ok(decode::<AccessClaims>(
            t,
            &DecodingKey::from_rsa_components(МОДУЛЬ, "AQAB")?,
            &validation(ИЗДАТЕЛЬ, &адресаты),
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
    fn unconfigured_audience_accepts_any_recipient() -> anyhow::Result<()> {
        assert!(accepts_token(
            &test_token(serde_json::json!("account"))?,
            &[]
        )?);
        Ok(())
    }

    /// Главное ограничение: пускаем только своих. Провайдер может выдать токен
    /// кому угодно из своего каталога — у нас работают девять человек.
    #[tokio::test]
    async fn unknown_user_is_denied() -> anyhow::Result<()> {
        let m = test_store_with_user("badlord", "admin", true).await?;
        assert!(identity_of(&m, "посторонний", None).await.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn known_user_keeps_local_role() -> anyhow::Result<()> {
        let m = test_store_with_user("h.salekh", "manager", true).await?;
        let u = identity_of(&m, "h.salekh", None)
            .await
            .ok_or_else(|| anyhow::anyhow!("known user missing"))?;
        assert_eq!(u.sub, "h.salekh");
        assert_eq!(
            u.role.key(),
            "manager",
            "роль берём из НАШЕЙ учётки, а не из токена"
        );
        Ok(())
    }

    /// Отключённая учётка не должна жить до истечения чужого токена.
    #[tokio::test]
    async fn disabled_account_is_denied() -> anyhow::Result<()> {
        let m = test_store_with_user("уволенный", "employee", false).await?;
        assert!(identity_of(&m, "уволенный", None).await.is_none());
        Ok(())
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
