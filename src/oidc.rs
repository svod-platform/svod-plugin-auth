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

const TX_COOKIE: &str = "oidc_tx";
const TX_PATH: &str = "/api/v1/auth/oidc";
/// id_token хранится для end-session (id_token_hint при выходе).
const ID_COOKIE: &str = "oidc_id";
const ID_PATH: &str = "/api/v1/auth";

struct Runtime {
    cfg: OidcConfig,
    auth_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    // Сейчас не используется (выход локальный), храним на случай возврата SSO-logout,
    // когда у клиента зарегистрируют post-logout redirect URI.
    #[allow(dead_code)]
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
    let _ = AUTO_REDIRECT.set(auto_redirect);
    let _ = SECRET.set(secret.clone());
    let rt = match cfg {
        None => {
            tracing::info!("OIDC disabled (issuer not set) — local login");
            None
        }
        Some(cfg) => build_runtime(cfg, secret).await,
    };
    *RT.write().unwrap() = rt.map(Arc::new);
}

/// Переинициализация при сохранении настроек ЕЛК в админке. Возвращает `Err`,
/// если ЕЛК сконфигурирован, но discovery не удался — прежний Runtime при этом
/// сохраняется (вход не ломается).
pub async fn reconfigure(cfg: Option<OidcConfig>) -> Result<(), String> {
    let secret = SECRET.get().cloned().unwrap_or_default();
    match cfg {
        None => {
            *RT.write().unwrap() = None;
            tracing::info!("OIDC disabled via settings — local login");
            Ok(())
        }
        Some(cfg) => match build_runtime(cfg, secret).await {
            Some(r) => {
                *RT.write().unwrap() = Some(Arc::new(r));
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
    RT.read().unwrap().is_some()
}
fn rt() -> Option<Arc<Runtime>> {
    RT.read().unwrap().clone()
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

fn encode_tx(rt: &Runtime, state: &str, nonce: &str, verifier: &str) -> String {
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
    .expect("jwt encode")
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
    let cookie = Cookie::build((TX_COOKIE, encode_tx(&rt, &state, &nonce, &verifier)))
        .path(TX_PATH)
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(crate::handlers::cookie_secure())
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
    // Журнал входа через ЕЛК (best-effort).
    let (ip, ua, browser, os) = crate::handlers::client_meta(&headers);
    let _ = cx
        .logins
        .log_login_event(crate::store::LoginEventNew {
            username: claims.preferred_username.clone(),
            method: "oidc".into(),
            success: true,
            ip,
            user_agent: ua,
            browser,
            os,
        })
        .await;
    let role = Role::new(lu.role.clone());
    // uid актора = наш LocalUser.id — совпадает с тем, что кладёт Directory для
    // OIDC-юзера (source=oidc), чтобы uid→username резолвился. Логин сессии
    // (`sub`) остаётся preferred_username, как и прежде — домен пока читает его.
    let uid = lu.id.to_string();
    let session = crate::handlers::session_cookie(
        cx.session.as_ref(),
        &uid,
        &claims.preferred_username,
        &name,
        role,
    );
    // id_token сохраняем для корректного выхода (end-session id_token_hint).
    let id_cookie = Cookie::build((ID_COOKIE, token.id_token))
        .path(ID_PATH)
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(crate::handlers::cookie_secure())
        .build();

    let jar = jar
        .remove(Cookie::build(TX_COOKIE).path(TX_PATH).build())
        .add(session)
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
    // Локальный выход: чистим наши cookie и возвращаемся на страницу входа.
    // End-session Keycloak НЕ вызываем: (1) post-logout redirect не зарегистрирован
    // у клиента и даёт ошибку; (2) единый SSO ВШЭ общий для всех сервисов вуза —
    // гасить его при выходе из одного приложения не нужно (разлогинило бы везде).
    let jar = jar
        .remove(Cookie::build(crate::handlers::COOKIE).path("/").build())
        .remove(Cookie::build(ID_COOKIE).path(ID_PATH).build());
    // Метка «только что вышли»: без неё страница входа при выключенном локальном
    // входе сразу уводит на ЕЛК, где сессия Keycloak жива, — и человек мгновенно
    // оказывается внутри снова. Со стороны это выглядит как «кнопка не работает».
    (jar, Redirect::to("/login?logout=1")).into_response()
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
