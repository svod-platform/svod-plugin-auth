use super::{Revision, Sessions};
use crate::{
    AuthCtx, PasswordPolicy,
    attempts::{AttemptError, Attempts},
    geoip::ClientIp,
    handlers::{self, LoginRequest, LoginResponse, TotpCodeRequest},
    store::{LocalUserAuth, LoginEventNew},
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use diesel::{
    OptionalExtension, sql_query,
    sql_types::{Text, Uuid as SqlUuid},
};
use diesel_async::RunQueryDsl;
use jsonwebtoken::{
    DecodingKey, EncodingKey, Header, Validation, decode, encode, get_current_timestamp,
};
use serde::{Deserialize, Serialize};
use svod_kernel::{
    domain::access::Role,
    error::{ApiResult, AppError},
    session::CurrentUser,
    storage::internal,
};
use uuid::Uuid;

pub(crate) fn password_routes() -> axum::Router<svod_kernel::AppState> {
    use axum::routing::post;
    axum::Router::new()
        .route("/auth/login", post(password))
        .route(
            "/auth/password/change",
            post(crate::password::change_password),
        )
}

pub(crate) fn totp_routes() -> axum::Router<svod_kernel::AppState> {
    use axum::routing::post;
    axum::Router::new()
        .route("/auth/login/totp", post(factor))
        .route("/auth/totp/enable", post(enable))
        .route("/auth/totp/disable", post(disable))
}

impl IntoResponse for AttemptError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(err) => err.into_response(),
            Self::Limited => (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error":"Too many attempts. Try again later."})),
            )
                .into_response(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Challenge {
    sub: String,
    uid: Uuid,
    revision: i64,
    jti: Uuid,
    exp: u64,
}

impl Sessions {
    async fn revision(&self, user: &LocalUserAuth) -> ApiResult<i64> {
        let mut db = self.pool.get().await.map_err(internal)?;
        let row = sql_query("SELECT auth_revision FROM local_users WHERE id=$1 AND username=$2 AND active AND password_hash=$3")
            .bind::<SqlUuid,_>(user.id).bind::<Text,_>(&user.username).bind::<Text,_>(&user.password_hash)
            .get_result::<Revision>(&mut *db).await.optional().map_err(internal)?.ok_or(AppError::Unauthorized)?;
        Ok(row.auth_revision)
    }
}

async fn log(cx: &AuthCtx, username: &str, headers: &HeaderMap, client: ClientIp, success: bool) {
    let (user_agent, browser, os) = handlers::agent(headers);
    if let Err(e) = cx
        .logins
        .log_login_event(LoginEventNew {
            username: username.to_owned(),
            method: "local".into(),
            success,
            user_agent,
            browser,
            os,
            ip: client.0.map(|ip| ip.to_string()),
        })
        .await
    {
        tracing::warn!(error=%e, "Cannot record login event");
    }
}

type LoginResult = Result<(CookieJar, Json<LoginResponse>), AttemptError>;

async fn check_factor(cx: &AuthCtx, user: &CurrentUser) -> Result<(), AttemptError> {
    if user.0.is_guest() {
        return Err(AppError::Unauthorized.into());
    }
    cx.platform.require::<Attempts>().factor(&user.0.sub).await
}

#[utoipa::path(
    post, path = "/api/v1/auth/totp/enable", tag = "auth",
    description = "Verify the code and enable 2FA. Returns recovery codes (shown once).",
    request_body = TotpCodeRequest,
    responses(
        (status = 200, body = handlers::TotpEnableResponse, headers(("Set-Cookie" = String))),
        (status = 400), (status = 401), (status = 429, body = svod_kernel::error::ErrorBody)
    )
)]
pub(crate) async fn enable(
    State(cx): State<AuthCtx>,
    user: CurrentUser,
    jar: CookieJar,
    req: Json<TotpCodeRequest>,
) -> Result<(CookieJar, Json<handlers::TotpEnableResponse>), AttemptError> {
    check_factor(&cx, &user).await?;
    let sessions = cx.platform.require::<Sessions>();
    let result = handlers::totp_enable(State(cx), user, req).await?;
    Ok((sessions.clear(jar), result))
}

#[utoipa::path(
    post, path = "/api/v1/auth/totp/disable", tag = "auth",
    description = "Disable 2FA (requires a valid authenticator code or recovery code).",
    request_body = TotpCodeRequest,
    responses(
        (status = 204, headers(("Set-Cookie" = String))),
        (status = 400), (status = 401), (status = 404), (status = 429, body = svod_kernel::error::ErrorBody)
    )
)]
pub(crate) async fn disable(
    State(cx): State<AuthCtx>,
    user: CurrentUser,
    jar: CookieJar,
    req: Json<TotpCodeRequest>,
) -> Result<(StatusCode, CookieJar), AttemptError> {
    check_factor(&cx, &user).await?;
    let sessions = cx.platform.require::<Sessions>();
    let result = handlers::totp_disable(State(cx), user, req).await?;
    Ok((result, sessions.clear(jar)))
}

async fn complete(
    cx: &AuthCtx,
    jar: CookieJar,
    headers: HeaderMap,
    client: ClientIp,
    user: LocalUserAuth,
    revision: i64,
) -> LoginResult {
    let sessions = cx.platform.require::<Sessions>();
    let jar = sessions
        .establish(jar, &headers, client, user.id, "local", revision)
        .await?
        .add(sessions.policy.make_cookie("pre2fa", String::new(), 0));
    log(cx, &user.username, &headers, client, true).await;
    Ok((
        jar,
        Json(LoginResponse {
            user: Some(handlers::info(
                &user.username,
                &user.name,
                Role::new(user.role),
                None,
            )),
            two_factor_required: false,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/v1/auth/login", tag = "auth",
    description = "Local username/password sign-in (accepts a username OR email address); sets a session cookie.",
    params(("User-Agent" = Option<String>, Header)),
    request_body = LoginRequest,
    responses(
        (status = 200, body = LoginResponse, headers(("Set-Cookie" = String))),
        (status = 400, description = "Invalid JSON", body = String, content_type = "text/plain"),
        (status = 401), (status = 403), (status = 409),
        (status = 413, body = String, content_type = "text/plain"),
        (status = 415, body = String, content_type = "text/plain"),
        (status = 422, body = String, content_type = "text/plain"),
        (status = 429, body = svod_kernel::error::ErrorBody), (status = 503)
    )
)]
pub(crate) async fn password(
    State(cx): State<AuthCtx>,
    jar: CookieJar,
    headers: HeaderMap,
    client: ClientIp,
    Json(req): Json<LoginRequest>,
) -> LoginResult {
    if !handlers::local_login_enabled() {
        return Err(AppError::Forbidden.into());
    }
    let input = req.username.trim();
    let user = cx.users.find_local_user_auth(input).await?;
    let login = user.as_ref().map_or(input, |u| u.username.as_str());
    let attempts = cx.platform.require::<Attempts>();
    attempts.login(client.0, login).await?;
    let sessions = cx.platform.require::<Sessions>();
    let policy = cx.platform.require::<PasswordPolicy>();
    let login_service = cx.platform.require::<crate::providers::PasswordLogin>();
    let hash = user
        .as_ref()
        .map_or(&login_service.dummy_hash, |u| &u.password_hash);
    let valid = policy.verify(req.password, hash.clone()).await?;
    if !valid || !user.as_ref().is_some_and(|u| u.active) {
        attempts.failed(login).await?;
        log(&cx, login, &headers, client, false).await;
        return Err(AppError::Unauthorized.into());
    }
    let user = user.ok_or(AppError::Unauthorized)?;
    let revision = sessions.revision(&user).await?;
    policy.check_age(&sessions.pool, user.id).await?;
    attempts.success(&user.username).await?;
    if cx
        .totp_repo
        .get_user_totp(&user.username)
        .await?
        .is_some_and(|t| t.enabled)
    {
        if cx.platform.get::<crate::TotpPlugin>().is_none() {
            return Err(AppError::NotConfigured(
                "The auth-totp module is required for this account".into(),
            )
            .into());
        }
        let challenge = Challenge {
            sub: user.username,
            uid: user.id,
            revision,
            jti: Uuid::new_v4(),
            exp: get_current_timestamp() + 300,
        };
        let token = encode(
            &Header::default(),
            &challenge,
            &EncodingKey::from_secret(cx.session.signing_secret().as_bytes()),
        )
        .map_err(internal)?;
        return Ok((
            jar.add(sessions.policy.make_cookie("pre2fa", token, 300)),
            Json(LoginResponse {
                user: None,
                two_factor_required: true,
            }),
        ));
    }
    complete(&cx, jar, headers, client, user, revision).await
}

#[utoipa::path(
    post, path = "/api/v1/auth/login/totp", tag = "auth",
    description = "Sign-in step 2: second-factor code (from an authenticator app or a recovery code). Requires a pre2fa cookie.",
    params(("User-Agent" = Option<String>, Header)),
    request_body = TotpCodeRequest,
    responses(
        (status = 200, body = LoginResponse, headers(("Set-Cookie" = String))),
        (status = 400, description = "Invalid JSON", body = String, content_type = "text/plain"),
        (status = 401), (status = 403), (status = 409),
        (status = 413, body = String, content_type = "text/plain"),
        (status = 415, body = String, content_type = "text/plain"),
        (status = 422, body = String, content_type = "text/plain"),
        (status = 429, body = svod_kernel::error::ErrorBody)
    )
)]
pub(crate) async fn factor(
    State(cx): State<AuthCtx>,
    jar: CookieJar,
    headers: HeaderMap,
    client: ClientIp,
    Json(req): Json<TotpCodeRequest>,
) -> LoginResult {
    if !handlers::local_login_enabled() {
        return Err(AppError::Forbidden.into());
    }
    let raw = jar.get("pre2fa").ok_or(AppError::Unauthorized)?.value();
    let validation = Validation {
        leeway: 0,
        ..Validation::default()
    };
    let proof = decode::<Challenge>(
        raw,
        &DecodingKey::from_secret(cx.session.signing_secret().as_bytes()),
        &validation,
    )
    .map_err(|_| AppError::Unauthorized)?
    .claims;
    let attempts = cx.platform.require::<Attempts>();
    attempts.factor(&proof.sub).await?;
    let user = cx
        .users
        .find_local_user_auth(&proof.sub)
        .await?
        .filter(|u| u.active && u.id == proof.uid && u.username == proof.sub)
        .ok_or(AppError::Unauthorized)?;
    let sessions = cx.platform.require::<Sessions>();
    if sessions.revision(&user).await? != proof.revision {
        return Err(AppError::Unauthorized.into());
    }
    let t = cx
        .totp_repo
        .get_user_totp(&user.username)
        .await?
        .filter(|t| t.enabled)
        .ok_or(AppError::Unauthorized)?;
    if !crate::totp::verify(&t.secret, &req.code)
        && !cx
            .totp_repo
            .consume_recovery_code(&user.username, &handlers::hash_recovery(&req.code))
            .await?
    {
        log(&cx, &user.username, &headers, client, false).await;
        return Err(AppError::Unauthorized.into());
    }
    attempts
        .consume_factor(&user.username, &proof.jti.to_string(), &req.code)
        .await?;
    complete(&cx, jar, headers, client, user, proof.revision).await
}
