//! OIDC client (Keycloak): Authorization Code + PKCE, implemented manually over reqwest +
//! jsonwebtoken. After validating id_token claims, map them to `AuthUser` and issue our
//! session-cookie (the same seam used by local sign-in).
//!
//! Flow: `GET /auth/oidc/login` → redirect to Keycloak (PKCE/state/nonce in a signed tx-cookie) →
//! Keycloak → `GET /auth/oidc/callback` → exchange code, validate id_token (signature via JWKS,
//! iss/aud/exp/nonce) → session-cookie → SPA.
/// OIDC client settings (Keycloak). All are required when enabled.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// OIDC realm URL, for example `https://id.example.org/realms/service`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Where Keycloak sends the code: .../api/v1/auth/oidc/callback
    pub redirect_uri: String,
    /// Where to redirect the browser after successful sign-in (SPA).
    pub post_login_url: String,
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("post_login_url", &self.post_login_url)
            .finish_non_exhaustive()
    }
}

use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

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
pub use uuid::Uuid as ProviderRevision;

pub enum ProviderConfig {
    Unchanged,
    Changed {
        revision: ProviderRevision,
        config: OidcConfig,
    },
}

#[async_trait::async_trait]
pub trait ConfigSource: Send + Sync {
    async fn current(&self, known: Option<ProviderRevision>) -> Option<ProviderConfig>;
}
svod_kernel::port!(dyn ConfigSource, "OidcConfigSource");

impl OidcConfig {
    pub fn from_provider_settings(value: &serde_json::Value) -> Result<Self, &'static str> {
        let mut cfg = Self::deserialize(value).map_err(|_| "invalid OIDC settings")?;
        if cfg.client_secret.ends_with('\n') {
            cfg.client_secret.pop();
            if cfg.client_secret.ends_with('\r') {
                cfg.client_secret.pop();
            }
        }
        let issuer = https_url(&cfg.issuer).ok_or("OIDC issuer must be an HTTPS URL")?;
        let redirect = https_url(&cfg.redirect_uri).ok_or("OIDC callback must be an HTTPS URL")?;
        if issuer.query().is_some()
            || redirect.query().is_some()
            || redirect.path() != "/api/v1/auth/oidc/callback"
            || https_url(&cfg.post_login_url).is_none()
            || cfg.client_id.trim().is_empty()
            || cfg.client_secret.trim().is_empty()
        {
            return Err("invalid OIDC issuer, client credentials or redirect URLs");
        }
        Ok(cfg)
    }

    pub async fn check_provider(&self) -> Result<(), &'static str> {
        discover(self, true)
            .await
            .map(|_| ())
            .ok_or(DISCOVERY_FAILED)
    }
}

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
/// id_token is stored for end-session (id_token_hint on sign-out).
const ID_COOKIE: &str = "oidc_id";
const ID_PATH: &str = "/api/v1/auth";
/// Random `state` distinguishes a return from the provider after sign-out from a new sign-in. It is
/// stored in a cookie scoped to the callback path.
const LOGOUT_COOKIE: &str = "oidc_logout";

struct Runtime {
    cfg: OidcConfig,
    revision: Option<ProviderRevision>,
    auth_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: Option<String>,
    secret: String,
    http: reqwest::Client,
    jwks: RwLock<Option<KeyCache>>,
}

// RwLock+Arc (not OnceLock): Runtime is reinitialized on the fly when OIDC settings are saved in
// the admin UI (DB + env-override), with discovery run again. Readers get an owned Arc and hold it
// across .await (the lock is released immediately).
pub(crate) struct Client {
    runtime: RwLock<Option<Arc<Runtime>>>,
    source: OnceLock<Arc<dyn ConfigSource>>,
    refresh: tokio::sync::Mutex<Option<(ProviderRevision, Instant)>>,
    secret: String,
    auto_redirect: bool,
}
svod_kernel::port!(Client, "OidcRuntime");

impl Client {
    pub(crate) fn new(secret: String) -> Self {
        Self {
            runtime: RwLock::new(None),
            source: OnceLock::new(),
            refresh: tokio::sync::Mutex::new(None),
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

    pub(crate) fn bind(&self, state: &AppState) {
        if let Some(source) = state.get::<dyn ConfigSource>() {
            let _ = self.source.set(source);
        }
    }

    async fn live_runtime(&self) -> Option<Arc<Runtime>> {
        let previous = self.runtime();
        let Some(source) = self.source.get() else {
            return previous;
        };
        let revision = previous.as_ref().and_then(|rt| rt.revision);
        let ProviderConfig::Changed { revision, config } = source.current(revision).await? else {
            return previous;
        };
        let mut failed = self.refresh.lock().await;
        if let Some(rt) = self.runtime().filter(|rt| rt.revision == Some(revision)) {
            return self.is_current(&rt).await.then_some(rt);
        }
        if failed.is_some_and(|(key, until)| key == revision && Instant::now() < until)
            || !matches!(
                source.current(Some(revision)).await,
                Some(ProviderConfig::Unchanged)
            )
        {
            return None;
        }
        let runtime = build_runtime(config, self.secret.clone(), Some(revision)).await;
        let Some(runtime) = runtime else {
            *failed = Some((revision, Instant::now() + Duration::from_secs(5)));
            return None;
        };
        if !self.is_current(&runtime).await {
            return None;
        }
        *failed = None;
        let runtime = Arc::new(runtime);
        self.install(Some(runtime.clone()));
        Some(runtime)
    }

    async fn is_current(&self, runtime: &Runtime) -> bool {
        match self.source.get() {
            Some(source) => matches!(
                source.current(runtime.revision).await,
                Some(ProviderConfig::Unchanged)
            ),
            None => true,
        }
    }

    async fn configure(&self, cfg: Option<OidcConfig>) -> Result<(), String> {
        if self.source.get().is_some() {
            return Err("OIDC is configured by the bound dynamic provider".into());
        }
        let runtime = match cfg {
            Some(cfg) => Some(Arc::new(
                build_runtime(cfg, self.secret.clone(), None)
                    .await
                    .ok_or_else(|| DISCOVERY_FAILED.to_owned())?,
            )),
            None => None,
        };
        self.install(runtime);
        Ok(())
    }

    fn install(&self, runtime: Option<Arc<Runtime>>) {
        *self
            .runtime
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = runtime;
    }
}

pub fn auto_redirect_enabled(state: &AppState) -> bool {
    state
        .get::<Client>()
        .is_some_and(|client| client.auto_redirect && client.runtime().is_some())
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: Option<String>,
}

const DISCOVERY_FAILED: &str = "OIDC discovery failed; check the issuer and its availability";

fn https_url(value: &str) -> Option<reqwest::Url> {
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let url = reqwest::Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

impl Discovery {
    fn valid(&self, issuer: &str, strict: bool) -> bool {
        self.issuer == issuer
            && (!strict
                || [
                    Some(self.authorization_endpoint.as_str()),
                    Some(self.token_endpoint.as_str()),
                    Some(self.jwks_uri.as_str()),
                    self.end_session_endpoint.as_deref(),
                ]
                .into_iter()
                .flatten()
                .all(|url| https_url(url).is_some()))
    }
}

async fn discover(cfg: &OidcConfig, strict: bool) -> Option<(reqwest::Client, Discovery)> {
    let http = reqwest::Client::builder()
        .tls_certs_only(builtin_roots())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .ok()?;
    let url = format!(
        "{}/.well-known/openid-configuration",
        cfg.issuer.trim_end_matches('/')
    );
    let mut response = http
        .get(&url)
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > 64 * 1024 - data.len() {
            return None;
        }
        data.extend_from_slice(&chunk);
    }
    let metadata = serde_json::from_slice::<Discovery>(&data).ok()?;
    metadata
        .valid(&cfg.issuer, strict)
        .then_some((http, metadata))
}

async fn build_runtime(
    cfg: OidcConfig,
    secret: String,
    revision: Option<ProviderRevision>,
) -> Option<Runtime> {
    let (http, discovery) = discover(&cfg, revision.is_some()).await?;
    Some(Runtime {
        jwks: RwLock::new(None),
        cfg,
        revision,
        auth_endpoint: discovery.authorization_endpoint,
        token_endpoint: discovery.token_endpoint,
        jwks_uri: discovery.jwks_uri,
        end_session_endpoint: discovery.end_session_endpoint,
        secret,
        http,
    })
}

/// Update settings for the registered OIDC application. If discovery fails, the previous settings
/// remain in effect.
pub async fn reconfigure(state: &AppState, cfg: Option<OidcConfig>) -> Result<(), String> {
    state
        .get::<Client>()
        .ok_or_else(|| "OidcPlugin is not connected".to_owned())?
        .configure(cfg)
        .await
}

pub fn enabled(state: &AppState) -> bool {
    state
        .get::<Client>()
        .is_some_and(|client| client.runtime().is_some())
}

pub(crate) async fn interactive_enabled(state: &AppState) -> bool {
    runtime(state).await.is_some()
}

async fn runtime(state: &AppState) -> Option<Arc<Runtime>> {
    state.get::<Client>()?.live_runtime().await
}

fn b64url(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// SPA sign-in page (origin from post_login_url + /login)—for returning errors.
fn front_login(rt: &Runtime) -> String {
    let u = &rt.cfg.post_login_url;
    if let Some(idx) = u.find("://")
        && let Some(slash) = u[idx + 3..].find('/')
    {
        return format!("{}/login", &u[..idx + 3 + slash]);
    }
    format!("{u}/login")
}

// ── tx-cookie (state/nonce/verifier, signed with our secret) ────────────────
#[derive(Serialize, Deserialize)]
struct Tx {
    state: String,
    nonce: String,
    verifier: String,
    #[serde(default)]
    revision: Option<ProviderRevision>,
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
        revision: rt.revision,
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
        // We verify the audience ourselves (see id_token validation)—only the signature is checked
        // here.
        validate_aud: false,
        ..Default::default()
    };
    decode::<Tx>(token, &DecodingKey::from_secret(rt.secret.as_bytes()), &v)
        .ok()
        .map(|d| d.claims)
        .filter(|tx| tx.revision == rt.revision)
}

/// Available sign-in providers (for choosing a method in the SPA).
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthProviders {
    /// Whether OIDC sign-in is configured.
    pub oidc: bool,
    /// Whether custom sign-in (username/password) is allowed.
    pub local_login: bool,
    /// Redirect to the OIDC provider if local sign-in is disabled.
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

async fn start_login(state: &AppState, jar: CookieJar, secure: bool) -> Response {
    let Some(rt) = runtime(state).await else {
        return Redirect::to("/login?error=oidc_disabled").into_response();
    };
    // PKCE: verifier is 64 hex characters (two uuid values); challenge = base64url(sha256).
    let verifier = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let challenge = b64url(Sha256::digest(verifier.as_bytes()));
    let state = uuid::Uuid::new_v4().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();

    let scope = if svod_kernel::config::flag("SVOD_OIDC_LINK_VERIFIED_EMAIL") {
        "openid profile email"
    } else {
        "openid profile"
    };
    let Ok(mut auth_url) = reqwest::Url::parse(&rt.auth_endpoint) else {
        return Redirect::to("/login?error=oidc_disabled").into_response();
    };
    auth_url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", &rt.cfg.client_id),
        ("redirect_uri", &rt.cfg.redirect_uri),
        ("scope", scope),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let Ok(transaction) = encode_tx(&rt, &state, &nonce, &verifier) else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let cookie = Cookie::build((TX_COOKIE, transaction))
        .path(TX_PATH)
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build();
    (jar.add(cookie), Redirect::to(auth_url.as_str())).into_response()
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

/// OIDC callback: exchange code, validate id_token, issue session-cookie.
#[utoipa::path(
    get, path = "/api/v1/auth/oidc/callback", tag = "auth",
    description = "OIDC callback: validate code/state/nonce, validate id_token (JWKS), set the session cookie, and redirect to the application (or to /login?error on failure).",
    params(
        ("code" = Option<String>, Query, description = "Authorization code from Keycloak"),
        ("state" = Option<String>, Query, description = "CSRF/PKCE state")
    ),
    responses((status = 303, description = "Redirect to the application on success, or to /login?error"))
)]
pub async fn callback(
    axum::extract::State(cx): axum::extract::State<crate::AuthCtx>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    client: crate::geoip::ClientIp,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(oidc) = cx.platform.get::<Client>() else {
        return Redirect::to("/login?error=oidc_disabled").into_response();
    };
    let Some(rt) = oidc.live_runtime().await else {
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

    // On logout, the provider redirects the browser to the same address as on login, but without an
    // authorization code and with a session-terminated marker.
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

    if !oidc.is_current(&rt).await {
        return fail(jar, "oidc_changed");
    }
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
    // Store `id_token` to support proper logout (`end-session id_token_hint`).
    let hint = if let Some(revision) = rt.revision {
        format!("{revision}:{id_token}")
    } else {
        id_token
    };
    let id_cookie = Cookie::build((ID_COOKIE, hint))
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

async fn end_session(
    state: &AppState,
    jar: CookieJar,
    secure: bool,
    headers: &HeaderMap,
) -> Response {
    // End the provider session so the next sign-in from this device does not reuse it.
    // Other applications that share the provider session may also be signed out.
    let provider_logout = runtime(state).await.and_then(|rt| {
        let end = rt.end_session_endpoint.as_deref()?;
        let state = uuid::Uuid::new_v4().simple().to_string();
        let hint = jar.get(ID_COOKIE).and_then(|cookie| {
            let value = cookie.value();
            match rt.revision {
                Some(revision) => {
                    let (key, hint) = value.split_once(':')?;
                    (key.parse::<ProviderRevision>().ok()? == revision).then_some(hint)
                }
                None => (!value.contains(':')).then_some(value),
            }
        });
        let url = end_session_url(end, &rt.cfg.client_id, &rt.cfg.redirect_uri, hint, &state)?;
        Some((url, state))
    });
    let jar = jar.remove(Cookie::build(ID_COOKIE).path(ID_PATH).build());
    match provider_logout {
        Some((url, state)) => {
            let mark = Cookie::build((LOGOUT_COOKIE, state))
                .path(TX_PATH)
                .http_only(true)
                .same_site(SameSite::Lax)
                .secure(secure)
                .build();
            logout_response(jar.add(mark), &url, headers)
        }
        // The logout query flag prevents automatic sign-in when the provider has no logout URL.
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

/// The OIDC provider's session termination URL.
///
/// Use the client's callback URL for `post_logout_redirect_uri`. Register it with the provider as
/// an allowed post-logout URL.
///
/// Pass `id_token_hint` when available: without it, Keycloak displays its “Are you sure you want to
/// log out?” page while the session is still active.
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

/// This is a post-logout redirect, not a login: there is no code, and `state` matches the marker we
/// set on logout. The marker is random; a fixed string would let anyone log out a user with any
/// link to the callback.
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
        .ok_or_else(|| anyhow::anyhow!("id_token has no kid"))?;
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
        .ok_or_else(|| anyhow::anyhow!("kid not found in JWKS"))?;
    let dk = DecodingKey::from_rsa_components(&key.n, &key.e)?;

    let mut val = Validation::new(Algorithm::RS256);
    val.set_audience(&[rt.cfg.client_id.as_str()]);
    val.set_issuer(&[rt.cfg.issuer.as_str()]);
    let data = decode::<IdClaims>(id_token, &dk, &val)?;

    if data.claims.nonce.as_deref() != Some(expected_nonce) {
        return Err(anyhow::anyhow!("nonce does not match"));
    }
    Ok(data.claims)
}

// An external OAuth client sends `Authorization: Bearer` on behalf of the user. Each request is
// validated and audited under that user's account.
//
// Token validation:
//
// 1. Verify the signature using the issuer's JWKS. SET THE ALGORITHM OURSELVES (RS256); do not take
//    it from the token
//    header. Otherwise, an attacker could declare `alg: none` or supply HS256, using our public key
//    as the “secret” they already know.
// 2. Issuer. We do not accept a token from another realm.
// 3. Expiration. `Validation` checks `exp`.
// 4. Audience (`aud`) from OIDC_BEARER_AUDIENCE. If the list is empty, Bearer is disabled.
// 5. Map `(issuer, sub)` to an active account in auth_oidc_subjects.
//
// Permissions come from the local account, not the provider token's roles.

/// Comma-separated allowed `aud` values for provider Bearer tokens. The token audience must match
/// the requested resource.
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

/// How long to cache issuer keys. Fetching JWKS on every request would mean a network call for
/// every API call. One hour is a compromise: Keycloak rarely rotates keys, and we re-fetch
/// immediately for an unknown `kid` anyway.
const JWKS_TTL: Duration = Duration::from_secs(3600);

struct KeyCache {
    retrieved: std::time::Instant,
    keys: Arc<Vec<Jwk>>,
}

#[derive(Deserialize)]
struct AccessClaims {
    sub: Option<String>,
}

/// Issuer keys: use the in-memory cache if fresh. `force` re-fetches regardless of age (called when
/// the token's `kid` is missing: the keys have probably rotated).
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

/// Validate the access token and extract the login. `None` means the token is not ours.
async fn verify_access_token(
    rt: &Runtime,
    token: &str,
    audiences: &[String],
) -> Option<AccessClaims> {
    let validation = validation(&rt.cfg.issuer, audiences)?;
    let header = jsonwebtoken::decode_header(token).ok()?;
    let kid = header.kid?;
    // Check memory first; if the key is missing, re-fetch and try again.
    let mut keys = jwks_keys(rt, false).await?;
    if !keys.iter().any(|k| k.kid.as_deref() == Some(&kid)) {
        keys = jwks_keys(rt, true).await?;
    }
    let key = keys.iter().find(|k| k.kid.as_deref() == Some(&kid))?;
    let dk = DecodingKey::from_rsa_components(&key.n, &key.e).ok()?;

    // The application sets the algorithm, issuer, and audience.
    decode::<AccessClaims>(token, &dk, &validation)
        .ok()
        .map(|d| d.claims)
}

/// Keep token validation rules separate so they can be inspected and tested instead of being buried
/// among network calls.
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
    fn dynamic_configuration_requires_https_and_redacts_credentials() -> anyhow::Result<()> {
        let mut settings = serde_json::json!({
            "issuer": "https://id.example/realms/corp",
            "client_id": "service",
            "client_secret": "fixture-password\r\n",
            "redirect_uri": "https://service.example/api/v1/auth/oidc/callback",
            "post_login_url": "https://service.example"
        });
        let parse = |value: &serde_json::Value| {
            OidcConfig::from_provider_settings(value).map_err(anyhow::Error::msg)
        };
        let config = parse(&settings)?;
        assert_eq!(config.client_secret, "fixture-password");
        assert!(!format!("{config:?}").contains("fixture-password"));
        settings["issuer"] = "https://name:password@id.example/realms/corp".into();
        assert!(parse(&settings).is_err());
        settings["issuer"] = "https://id.example/realms/corp".into();
        settings["redirect_uri"] = "http://service.example/api/v1/auth/oidc/callback".into();
        assert!(parse(&settings).is_err());
        Ok(())
    }

    #[test]
    fn dynamic_discovery_rejects_another_issuer_or_downgraded_endpoints() {
        let issuer = "https://id.example/realms/corp";
        let mut metadata = Discovery {
            issuer: issuer.into(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            end_session_endpoint: None,
        };
        assert!(metadata.valid(issuer, true));
        assert!(!metadata.valid("https://id.example/realms/other", true));
        metadata.token_endpoint = "http://id.example/token".into();
        assert!(!metadata.valid(issuer, true));
    }

    #[test]
    fn validation_pins_algorithm_and_issuer() -> anyhow::Result<()> {
        let v = validation("https://auth.example/realms/x", &["svc".into()])
            .ok_or_else(|| anyhow::anyhow!("no validation for configured audience"))?;
        assert!(v.algorithms.contains(&Algorithm::RS256));
        assert_eq!(
            v.algorithms.len(),
            1,
            "exactly one algorithm, no negotiation"
        );
        assert!(v.validate_aud);
        assert!(v.iss.is_some(), "issuer must be verified");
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

    // Generate a fresh test-only RSA key pair in memory, so the registry package can run tests
    // without shipping a private key fixture. jsonwebtoken signs with PKCS#1 DER and verifies
    // with the public modulus/exponent, as provided by an OIDC JWKS.
    const ISSUER: &str = "https://auth.example/realms/x";

    fn test_keys() -> anyhow::Result<(EncodingKey, DecodingKey)> {
        use aws_lc_rs::{
            encoding::{AsDer, Pkcs8V1Der},
            rsa::{KeyPair, KeySize, PublicKeyComponents},
            signature::KeyPair as _,
        };

        let pair = KeyPair::generate(KeySize::Rsa2048)
            .map_err(|_| anyhow::anyhow!("failed to generate test RSA key"))?;
        let public = PublicKeyComponents::from(pair.public_key());
        let pkcs8: Pkcs8V1Der<'static> = pair
            .as_der()
            .map_err(|_| anyhow::anyhow!("failed to serialize test RSA key"))?;
        let private = pkcs8::PrivateKeyInfo::try_from(pkcs8.as_ref())
            .map_err(|_| anyhow::anyhow!("failed to parse test RSA key"))?;
        Ok((
            EncodingKey::from_rsa_der(private.private_key),
            DecodingKey::from_rsa_components(&b64url(public.n), &b64url(public.e))?,
        ))
    }

    fn test_token(
        aud: serde_json::Value,
        key: &EncodingKey,
    ) -> jsonwebtoken::errors::Result<String> {
        let claims = serde_json::json!({
            "iss": ISSUER,
            "exp": jsonwebtoken::get_current_timestamp() + 600,
            "aud": aud,
            "preferred_username": "badlord",
        });
        encode(&Header::new(Algorithm::RS256), &claims, key)
    }

    fn accepts_token(
        t: &str,
        audiences: &[&str],
        key: &DecodingKey,
    ) -> jsonwebtoken::errors::Result<bool> {
        let audiences: Vec<String> = audiences.iter().map(|s| s.to_string()).collect();
        let Some(validation) = validation(ISSUER, &audiences) else {
            return Ok(false);
        };
        Ok(decode::<AccessClaims>(t, key, &validation).is_ok())
    }

    #[test]
    fn configured_audience_rejects_tokens_for_other_apps() -> anyhow::Result<()> {
        let audience = "https://mcp.example/mcp";
        let (signing, verifying) = test_keys()?;
        assert!(accepts_token(
            &test_token(serde_json::json!(["account", audience]), &signing)?,
            &[audience],
            &verifying,
        )?);
        assert!(accepts_token(
            &test_token(serde_json::json!(audience), &signing)?,
            &[audience],
            &verifying,
        )?);
        assert!(!accepts_token(
            &test_token(serde_json::json!("account"), &signing)?,
            &[audience],
            &verifying,
        )?);
        assert!(!accepts_token(
            &test_token(serde_json::json!(["account", "grafana"]), &signing)?,
            &[audience],
            &verifying,
        )?);
        Ok(())
    }

    #[test]
    fn unconfigured_audience_disables_bearer_login() {
        assert!(validation(ISSUER, &[]).is_none());
    }
}

#[cfg(test)]
mod logout_tests {
    use super::*;

    const END: &str = "https://id.example/realms/corp/protocol/openid-connect/logout";
    const CB: &str = "https://service.example/api/v1/auth/oidc/callback";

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

    #[tokio::test]
    async fn logout_without_a_provider_clears_the_hint_and_returns_the_login_url()
    -> anyhow::Result<()> {
        use axum::{body::to_bytes, http::StatusCode};
        use svod_kernel::platform::Platform;

        let app = Arc::new(Platform::new());
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, format!("{ID_COOKIE}=id.tok.en").parse()?);
        headers.insert(header::ACCEPT, "application/json".parse()?);
        let jar = CookieJar::from_headers(&headers);

        let response = end_session(&app, jar, true, &headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = Cookie::parse(response.headers()[header::SET_COOKIE].to_str()?)?;
        assert_eq!(cookie.name(), ID_COOKIE);
        assert_eq!(cookie.path(), Some(ID_PATH));
        assert_eq!(cookie.max_age(), Some(time::Duration::ZERO));
        let body = to_bytes(response.into_body(), 4 * 1024).await?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body)?,
            serde_json::json!({ "redirectUrl": "/login?logout=1" })
        );
        Ok(())
    }

    #[test]
    fn end_session_url_returns_to_callback_with_state_and_hint() -> anyhow::Result<()> {
        let url = end_session_url(END, "service", CB, Some("id.tok.en"), "s1")
            .ok_or_else(|| anyhow::anyhow!("missing logout URL"))?;
        assert!(url.starts_with(END));
        let q = query(&url)?;
        assert_eq!(q["client_id"], "service");
        // After logout, the browser returns to the registered client URL.
        assert_eq!(q["post_logout_redirect_uri"], CB);
        assert_eq!(q["state"], "s1");
        // Without a hint, Keycloak asks “Are you sure?” while the session is still active.
        assert_eq!(q["id_token_hint"], "id.tok.en");
        Ok(())
    }

    #[test]
    fn end_session_url_without_id_token_still_logs_out() -> anyhow::Result<()> {
        // Without the `id_token` cookie, the provider may ask to confirm logout.
        let q = query(
            &end_session_url(END, "service", CB, None, "s1")
                .ok_or_else(|| anyhow::anyhow!("missing logout URL"))?,
        )?;
        assert!(!q.contains_key("id_token_hint"));
        assert_eq!(q["post_logout_redirect_uri"], CB);
        Ok(())
    }

    #[test]
    fn logout_return_needs_matching_mark_and_no_code() {
        assert!(is_logout_return(None, Some("s1"), Some("s1")));
        // A foreign or forged marker is not a logout: otherwise, anyone could log out a user with
        // any link to the callback.
        assert!(!is_logout_return(None, Some("s1"), Some("s2")));
        assert!(!is_logout_return(None, Some("s1"), None));
        assert!(!is_logout_return(None, None, None));
        // With a code, this is a login, even if `state` matches.
        assert!(!is_logout_return(Some("code"), Some("s1"), Some("s1")));
    }
}

/// Use Mozilla's built-in roots (`webpki-root-certs`): this avoids depending on system certificates
/// being installed in the container. DER parsing for rustls does not fail; there are no errors.
fn builtin_roots() -> impl Iterator<Item = reqwest::Certificate> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .flat_map(|c| reqwest::Certificate::from_der(c))
}
