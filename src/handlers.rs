//! Промежуточная локальная аутентификация (cookie + JWT).
//! Базовые аккаунты захардкожены (демо). Шов под будущий Keycloak:
//! на выходе — `AuthUser`, источник личности заменяется без правок хендлеров.
use crate::{
    AuthCtx,
    geoip::{ClientIp, GeoIp, SessionLocation},
};
use std::sync::OnceLock;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use jiff::{Timestamp, tz::TimeZoneDatabase};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::dto::{ForgotPasswordRequest, RegisterInfo, RegisterRequest};
use crate::store::{LocalUserNew, LoginEventNew};
use crate::user_admin::norm_username;
use sha2::{Digest, Sha256};
use svod_kernel::datetime::utc_rfc3339;
use svod_kernel::domain::access::Role;
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::CurrentUser;

// Сессионное ядро (cookie-имя + декод токена) переехало в kernel::session;
// реэкспорт под прежними путями (`crate::handlers::{COOKIE, decode_token}`).
use crate::jwt::JwtSession;
pub use svod_kernel::session::{COOKIE, Session};

struct Account {
    username: String,
    name: String,
    email: String,
    role: Role,
    password_hash: String,
}

struct AuthState {
    accounts: Vec<Account>,
    local_login_enabled: bool,
}

static AUTH: OnceLock<AuthState> = OnceLock::new();
/// Помечать ли cookie флагом `Secure` (включается за HTTPS через `COOKIE_SECURE`).
static COOKIE_SECURE: OnceLock<bool> = OnceLock::new();

/// Разрешён ли самописный вход по логину/паролю (иначе — только ЕЛК/Keycloak).
pub fn local_login_enabled() -> bool {
    AUTH.get().map(|s| s.local_login_enabled).unwrap_or(true)
}

/// Нужно ли ставить флаг `Secure` на cookie (за HTTPS). Используется и OIDC-модулем.
pub fn cookie_secure() -> bool {
    COOKIE_SECURE.get().copied().unwrap_or(false)
}

/// Демо-аккаунты (пароль у всех `demo`). Логины совпадают с `created_by` в сидах —
/// владение картами привязывается корректно. Только для dev/демо.
fn demo_accounts(default_role: &str) -> Vec<Account> {
    let h = |p: &str| password_auth::generate_hash(p);
    let a = |username: &str, name: &str, role: Role| Account {
        username: username.into(),
        name: name.into(),
        email: format!("{username}@hse.ru"),
        role,
        password_hash: h("demo"),
    };
    vec![
        a("e.sokolova", "Е. М. Соколова", Role::new("author")),
        a("d.orlov", "Д. П. Орлов", Role::new("author")),
        a("p.vasilev", "П. Р. Васильев", Role::new("author")),
        a("m.koroleva", "М. В. Королёва", Role::new("moderator")),
        a("admin", "Администратор", Role::new("admin")),
        a("reader", "Читатель", Role::new(default_role)),
    ]
}

fn bootstrap_role(
    model: Option<&svod_kernel::authz::RoleModel>,
    configured: Option<&str>,
) -> anyhow::Result<Role> {
    let Some(id) = configured else {
        return Ok(Role::new("admin"));
    };
    let id = id.trim();
    anyhow::ensure!(
        model.is_some_and(|m| m.assignable(id) && m.has_cap(id, svod_kernel::authz::caps::ADMIN)),
        "BOOTSTRAP_ADMIN_ROLE must be an assignable administrator role"
    );
    Ok(Role::new(id))
}

/// Инициализация при старте: секрет JWT + локальные аккаунты.
/// - `seed_demo` — добавить демо-аккаунты (dev/демо). В проде выключено.
/// - `bootstrap_admin` — стартовый админ из env для прода без OIDC (логин, пароль).
///
/// В проде с OIDC локальных аккаунтов может не быть вовсе — вход через Keycloak,
/// роль admin приходит из realm-роли.
/// Прочитать СВОИ переменные окружения и подняться.
///
/// Раньше их разбирала оболочка и передавала сюда пятью аргументами — то есть
/// хост знал, что нужно входу, и добавление ручки требовало правки общей
/// структуры конфигурации. Теперь плагин читает своё сам.
///
/// - `AUTH_SECRET` — секрет подписи сессий (в проде обязателен: с дефолтным
///   значением JWT подделывается тривиально);
/// - `BOOTSTRAP_ADMIN_USER`/`BOOTSTRAP_ADMIN_PASSWORD` — стартовый админ для
///   прода без ЕЛК;
/// - `BOOTSTRAP_ADMIN_ROLE`: ключ назначаемой роли с возможностью `admin`;
/// - `DISABLE_LOCAL_LOGIN` — оставить только вход через ЕЛК;
/// - `COOKIE_SECURE` — флаг `Secure` у cookie сессии (только за HTTPS).
pub fn init_from_env(
    install: svod_kernel::platform::Install,
    model: Option<&svod_kernel::authz::RoleModel>,
) -> anyhow::Result<JwtSession> {
    init_profile(install, model, false)
}

pub(crate) fn init_profile(
    install: svod_kernel::platform::Install,
    model: Option<&svod_kernel::authz::RoleModel>,
    local_only: bool,
) -> anyhow::Result<JwtSession> {
    use svod_kernel::config::{flag, secret_var, str_var};

    let prod = install.prod_mode;
    let secret = match secret_var("AUTH_SECRET").filter(|s| !s.trim().is_empty()) {
        Some(s) => s,
        None if prod || local_only => anyhow::bail!(
            "AUTH_SECRET must be set to a strong secret in production \
             (PROD_MODE=true); refusing to start with the dev default"
        ),
        None => DEV_SECRET.to_string(),
    };
    let bootstrap_admin = match (
        str_var("BOOTSTRAP_ADMIN_USER"),
        secret_var("BOOTSTRAP_ADMIN_PASSWORD"),
    ) {
        (Some(u), Some(p)) if !local_only => {
            let configured = str_var("BOOTSTRAP_ADMIN_ROLE");
            Some((u, p, bootstrap_role(model, configured.as_deref())?))
        }
        _ => None,
    };
    HAS_BOOTSTRAP_ADMIN.store(
        bootstrap_admin.is_some(),
        std::sync::atomic::Ordering::Relaxed,
    );
    init_accounts(
        install.demo_data,
        bootstrap_admin,
        !flag("DISABLE_LOCAL_LOGIN"),
        flag("COOKIE_SECURE"),
        model.map(|m| m.default).unwrap_or("reader"),
    );
    let session = JwtSession::new(secret);
    Ok(if local_only {
        session.process_local()
    } else {
        session
    })
}

/// Секрет для разработки. Экран первичной настройки проверяет, что в проде
/// используется не он.
pub const DEV_SECRET: &str = "dev-insecure-secret-change-me";

/// Задан ли стартовый администратор (нужно экрану первичной настройки).
static HAS_BOOTSTRAP_ADMIN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn has_bootstrap_admin() -> bool {
    HAS_BOOTSTRAP_ADMIN.load(std::sync::atomic::Ordering::Relaxed)
}

/// Используется ли сильный секрет сессий (не дефолт разработки).
pub fn strong_secret(session: Option<&dyn Session>) -> bool {
    session.is_some_and(|s| !s.is_dev_secret(DEV_SECRET))
}

pub fn init(
    seed_demo: bool,
    bootstrap_admin: Option<(String, String)>,
    local_login_enabled: bool,
    cookie_secure: bool,
    default_role: &str,
) {
    init_accounts(
        seed_demo,
        bootstrap_admin.map(|(u, p)| (u, p, Role::new("admin"))),
        local_login_enabled,
        cookie_secure,
        default_role,
    );
}

fn init_accounts(
    seed_demo: bool,
    bootstrap_admin: Option<(String, String, Role)>,
    local_login_enabled: bool,
    cookie_secure: bool,
    default_role: &str,
) {
    let _ = COOKIE_SECURE.set(cookie_secure);
    let mut accounts = if seed_demo {
        demo_accounts(default_role)
    } else {
        Vec::new()
    };
    if let Some((username, password, role)) = bootstrap_admin {
        tracing::info!("bootstrap admin account enabled: {username}");
        accounts.retain(|a| a.username != username); // не дублируем демо-admin
        accounts.push(Account {
            email: format!("{username}@local"),
            name: "Администратор".into(),
            role,
            password_hash: password_auth::generate_hash(&password),
            username,
        });
    }
    let _ = AUTH.set(AuthState {
        accounts,
        local_login_enabled,
    });
}

#[cfg(test)]
mod role_tests {
    use super::*;
    use svod_kernel::authz::{RoleDef, RoleModel, caps};

    #[test]
    fn bootstrap_accepts_custom_admin_but_not_regular_or_anonymous_roles() -> anyhow::Result<()> {
        assert!(bootstrap_role(None, None)?.is("admin"));
        assert!(bootstrap_role(None, Some("operator")).is_err());
        let mut model = RoleModel {
            roles: vec![RoleDef {
                id: "operator",
                label_ru: "Оператор",
                label_en: "Operator",
                caps: &[caps::ADMIN],
                clearance: 1,
            }],
            anonymous: "visitor",
            default: "reader",
        };
        assert!(bootstrap_role(Some(&model), Some("operator"))?.is("operator"));
        assert!(bootstrap_role(Some(&model), Some("missing")).is_err());
        assert_eq!(admin_audience(Some(&model)), ["operator"]);
        model.anonymous = "operator";
        assert!(bootstrap_role(Some(&model), Some("operator")).is_err());
        assert!(admin_audience(Some(&model)).is_empty());
        model.anonymous = "visitor";
        model.roles[0].caps = &[];
        assert!(bootstrap_role(Some(&model), Some("operator")).is_err());
        Ok(())
    }
}

fn auth_state() -> &'static AuthState {
    static EMPTY: AuthState = AuthState {
        accounts: Vec::new(),
        local_login_enabled: false,
    };
    AUTH.get().unwrap_or(&EMPTY)
}

// Клеймы промежуточного pre-2FA токена (короткоживущий, на том же секрете, что
// и сессия — берётся из kernel::session). Основная сессия кодируется/декодируется
// в ядре (kernel::session::{encode_session, decode_token}).
#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    name: String,
    role: String,
    exp: u64,
}

/// Куки нашей сессии (JWT) для произвольной личности. Используется и локальным
/// входом, и OIDC-колбэком (после маппинга claims Keycloak → `AuthUser`).
pub fn session_cookie(
    session: &dyn Session,
    uid: &str,
    sub: &str,
    name: &str,
    role: Role,
) -> Cookie<'static> {
    cookie(session.encode(uid, sub, name, role))
}

pub(crate) fn issue_cookie(
    cx: &AuthCtx,
    client: ClientIp,
    uid: &str,
    sub: &str,
    name: &str,
    role: Role,
) -> ApiResult<Cookie<'static>> {
    let location = client
        .0
        .and_then(|ip| cx.platform.require::<GeoIp>().lookup(ip));
    let token = cx
        .platform
        .require::<JwtSession>()
        .issue(uid, sub, name, role, location)
        .map_err(svod_kernel::storage::internal)?;
    Ok(cookie(token))
}

fn cookie(token: String) -> Cookie<'static> {
    Cookie::build((COOKIE, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(cookie_secure())
        .build()
}

// ── DTO ──────────────────────────────────────────────────────────
#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserInfo {
    pub username: String,
    pub name: String,
    pub role: String,
    /// Email из справочника (встроенные аккаунты) или БД (локальные) — может
    /// отсутствовать. Наружу отдаётся только авторизованным (см. me/users).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Аватар (ключ/URL в общем хранилище); None — фронт рисует инициалы.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    /// Часовой пояс (IANA), как он записан в учётке. Пусто — не задан.
    ///
    /// Отдаём наружу, чтобы браузер понимал: сообщать ли серверу свой
    /// определённый пояс. Иначе выбор, сделанный на одном устройстве, затирался
    /// бы определением с другого.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    #[serde(flatten)]
    pub user: UserInfo,
    pub uid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_location: Option<SessionLocation>,
}

/// Роль продукта в справочнике для клиента: машинный идентификатор и подписи.
///
/// Состав ролей объявляет продукт (`RoleModel`), и до этого справочника
/// клиент его не знал: оболочка держала свой список из пяти ролей реестра ИИ
/// и всё незнакомое подписывала «Читатель» — руководитель проекта в
/// Репозитории (самая массовая роль 1.0, 518 назначений) видел себя читателем.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleInfo {
    /// Идентификатор роли — он же приходит в `/me` и в адресатах событий.
    pub id: String,
    pub label_ru: String,
    pub label_en: String,
}

#[utoipa::path(
    get, path = "/api/v1/roles", tag = "auth",
    description = "Состав ролей этой установки: идентификаторы и подписи.",
    responses((status = 200, body = [RoleInfo]))
)]
pub async fn roles(
    State(_cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> Json<Vec<RoleInfo>> {
    // Справочник открыт всем, включая гостя: подписи ролей не тайна, а экрану
    // входа и админке они нужны до того, как человек вошёл.
    let Some(model) = user.model.as_deref() else {
        return Json(Vec::new());
    };
    Json(
        model
            .roles
            .iter()
            .map(|r| RoleInfo {
                id: r.id.to_string(),
                label_ru: r.label_ru.to_string(),
                label_en: r.label_en.to_string(),
            })
            .collect(),
    )
}

/// Ответ входа: либо пользователь (вход завершён), либо требование второго фактора.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UserInfo>,
    pub two_factor_required: bool,
}

/// Код второго фактора (из приложения или резервный).
#[derive(Deserialize, ToSchema)]
pub struct TotpCodeRequest {
    pub code: String,
}

/// Данные для добавления TOTP в приложение (QR + ручной ввод).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpSetupResponse {
    pub qr: String,
    pub url: String,
    pub secret: String,
}

/// Статус 2FA пользователя.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpStatusResponse {
    pub enabled: bool,
    pub recovery_remaining: i64,
}

/// Резервные коды, выданные один раз при включении 2FA.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpEnableResponse {
    pub recovery_codes: Vec<String>,
}

pub(crate) fn info(user_sub: &str, name: &str, role: Role, email: Option<String>) -> UserInfo {
    info_av(user_sub, name, role, email, None)
}

fn info_av(
    user_sub: &str,
    name: &str,
    role: Role,
    email: Option<String>,
    avatar_url: Option<String>,
) -> UserInfo {
    UserInfo {
        username: user_sub.into(),
        name: name.into(),
        role: role.key().into(),
        email: email.filter(|e| !e.trim().is_empty()),
        avatar_url: avatar_url.filter(|a| !a.trim().is_empty()),
        timezone: None,
    }
}

/// Справочник пользователей (без секретов) — для выбора владельца и т.п.
/// Справочник учёток в минимальном виде ядра (логин + имя) — регистрируется в
/// `app::build_app` как источник `kernel::directory` для плагинов каталога.
pub fn directory_entries() -> Vec<svod_kernel::directory::DirectoryEntry> {
    auth_state()
        .accounts
        .iter()
        .map(|a| svod_kernel::directory::DirectoryEntry {
            // Встроенные аккаунты (демо/bootstrap) не имеют строки в БД —
            // стабильный uid для них = логин (совпадает с uid, выданным в сессию).
            uid: a.username.clone(),
            username: a.username.clone(),
            name: a.name.clone(),
            email: Some(a.email.clone()).filter(|e| !e.trim().is_empty()),
            role: a.role.key().to_string(),
            // Встроенные аккаунты аватаров не имеют.
            avatar_url: None,
            // И пояса тоже: это служебные учётки, сроки им не напоминают.
            timezone: None,
        })
        .collect()
}

pub fn directory() -> Vec<UserInfo> {
    auth_state()
        .accounts
        .iter()
        .map(|a| info(&a.username, &a.name, a.role.clone(), Some(a.email.clone())))
        .collect()
}

/// Email пользователя по логину (для email-канала уведомлений). Шов под Keycloak:
/// позже адреса берутся из профиля/директории, не из захардкоженных аккаунтов.
pub fn email_of(username: &str) -> Option<String> {
    auth_state()
        .accounts
        .iter()
        .find(|a| a.username == username)
        .map(|a| a.email.clone())
}

// ── Хендлеры ─────────────────────────────────────────────────────
/// Клиентские метаданные из заголовков (за nginx): (ip, user_agent, браузер, ОС).
pub fn client_meta(
    headers: &HeaderMap,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let hv = |k: &str| {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    // За nginx реальный IP клиента — в X-Forwarded-For (первый в списке) / X-Real-IP.
    let ip = hv("x-forwarded-for")
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .or_else(|| hv("x-real-ip").map(str::to_string));
    let (ua, browser, os) = agent(headers);
    (ip, ua, browser, os)
}

pub(crate) fn agent(headers: &HeaderMap) -> (Option<String>, Option<String>, Option<String>) {
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let (browser, os) = match ua.as_deref().and_then(|u| {
        woothee::parser::Parser::new()
            .parse(u)
            .map(|r| (r.name.to_string(), r.os.to_string()))
    }) {
        Some((b, o)) => (Some(b), Some(o)),
        None => (None, None),
    };
    (ua, browser, os)
}

/// Порог антиперебора: N неудачных попыток за окно (минут) → временная блокировка.
const LOGIN_MAX_FAILS: i64 = 10;
const LOGIN_WINDOW_MIN: i64 = 15;

#[utoipa::path(
    post, path = "/api/v1/auth/login", tag = "auth",
    description = "Локальный вход по логину/паролю (принимает логин ИЛИ почту) — ставит cookie-сессию.",
    request_body = LoginRequest,
    responses((status = 200, body = LoginResponse), (status = 401), (status = 403), (status = 409), (status = 429))
)]
pub async fn login(
    State(cx): State<AuthCtx>,
    jar: CookieJar,
    headers: HeaderMap,
    client: ClientIp,
    Json(req): Json<LoginRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    if !local_login_enabled() {
        // Самописный вход отключён — только ЕЛК/Keycloak.
        return Err(AppError::Forbidden);
    }
    let ip = client.0.map(|ip| ip.to_string());
    let (ua, browser, os) = agent(&headers);
    let ident = req.username.trim().to_string();

    // Антиперебор: слишком много неудач за окно — блокируем (не проверяя пароль).
    if cx
        .logins
        .recent_failed_logins(&ident, LOGIN_WINDOW_MIN)
        .await
        .unwrap_or(0)
        >= LOGIN_MAX_FAILS
    {
        let _ = cx
            .logins
            .log_login_event(LoginEventNew {
                username: ident.clone(),
                method: "local".into(),
                success: false,
                ip,
                user_agent: ua,
                browser,
                os,
            })
            .await;
        return Err(AppError::BadRequest(
            "Слишком много неудачных попыток входа. Повторите через несколько минут.".into(),
        ));
    }

    // Проверка личности: сперва встроенные аккаунты (демо / bootstrap-админ), затем БД.
    // Кортеж: (uid, username, name, role). uid — стабильный актор: у встроенных
    // аккаунтов = логин, у локальных из БД = id учётки.
    let authed: Option<(String, String, String, Role)> = if let Some(acc) = auth_state()
        .accounts
        .iter()
        .find(|a| a.username == ident)
        .filter(|a| password_auth::verify_password(&req.password, &a.password_hash).is_ok())
    {
        Some((
            acc.username.clone(),
            acc.username.clone(),
            acc.name.clone(),
            acc.role.clone(),
        ))
    } else if let Some(u) = cx.users.find_local_user_auth(&ident).await?
        && u.active
        && password_auth::verify_password(&req.password, &u.password_hash).is_ok()
    {
        Some((
            u.id.to_string(),
            u.username,
            u.name,
            Role::new(u.role.clone()),
        ))
    } else {
        None
    };

    let Some((uid, username, name, role)) = authed else {
        // Неудача — журналируем под введённым идентификатором.
        let _ = cx
            .logins
            .log_login_event(LoginEventNew {
                username: ident,
                method: "local".into(),
                success: false,
                ip,
                user_agent: ua,
                browser,
                os,
            })
            .await;
        return Err(AppError::Unauthorized);
    };

    // Второй фактор включён — вход НЕ завершаем: ставим короткоживущую pre2fa-cookie,
    // фронт запрашивает код и дергает /auth/login/totp. Успех журналируем на шаге 2.
    if let Some(t) = cx.totp_repo.get_user_totp(&username).await?
        && t.enabled
    {
        return Ok((
            jar.add(pre2fa_cookie(cx.session.as_ref(), &username)?),
            Json(LoginResponse {
                user: None,
                two_factor_required: true,
            }),
        ));
    }

    // Обычный вход (2FA нет) — журналируем успех и ставим сессию.
    let _ = cx
        .logins
        .log_login_event(LoginEventNew {
            username: username.clone(),
            method: "local".into(),
            success: true,
            ip,
            user_agent: ua,
            browser,
            os,
        })
        .await;
    let cookie = issue_cookie(&cx, client, &uid, &username, &name, role.clone())?;
    Ok((
        jar.add(cookie),
        Json(LoginResponse {
            user: Some(info(&username, &name, role, email_of(&username))),
            two_factor_required: false,
        }),
    ))
}

// ── Двухфакторная аутентификация (TOTP) ─────────────────────────
const PRE2FA_COOKIE: &str = "pre2fa";
pub(crate) const PRE2FA_ROLE: &str = "__pre2fa__";

/// Короткоживущая (5 мин) cookie после успешного пароля, но до второго фактора.
fn pre2fa_cookie(session: &dyn Session, sub: &str) -> ApiResult<Cookie<'static>> {
    let claims = Claims {
        sub: sub.to_string(),
        name: String::new(),
        role: PRE2FA_ROLE.to_string(),
        exp: jsonwebtoken::get_current_timestamp() + 300,
    };
    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(session.signing_secret().as_bytes()),
    )
    .map_err(svod_kernel::storage::internal)?;
    Ok(Cookie::build((PRE2FA_COOKIE, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(cookie_secure())
        .build())
}

/// Достать логин из pre2fa-cookie (валидная подпись + маркер + не истёк).
fn decode_pre2fa(session: &dyn Session, jar: &CookieJar) -> Option<String> {
    let token = jar.get(PRE2FA_COOKIE)?.value().to_string();
    let data = decode::<Claims>(
        &token,
        &DecodingKey::from_secret(session.signing_secret().as_bytes()),
        &Validation::default(),
    )
    .ok()?;
    (data.claims.role == PRE2FA_ROLE).then_some(data.claims.sub)
}

/// Сгенерировать читаемые резервные коды (формат XXXX-XXXX).
fn gen_recovery_codes(n: usize) -> Vec<String> {
    (0..n)
        .map(|_| {
            let h = uuid::Uuid::new_v4().simple().to_string();
            format!("{}-{}", &h[0..4], &h[4..8]).to_uppercase()
        })
        .collect()
}

/// Нормализованный sha256-хэш резервного кода (регистр/дефисы не важны).
pub(crate) fn hash_recovery(code: &str) -> String {
    let norm = code.trim().to_uppercase().replace('-', "");
    Sha256::digest(norm.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Разрешить (uid, имя, роль) по логину: встроенные аккаунты, затем локальные из
/// БД. `uid` — стабильный актор: у встроенных = логин, у локальных = id учётки.
async fn resolve_identity(cx: &AuthCtx, username: &str) -> Option<(String, String, Role)> {
    if let Some(acc) = auth_state()
        .accounts
        .iter()
        .find(|a| a.username == username)
    {
        return Some((username.to_string(), acc.name.clone(), acc.role.clone()));
    }
    match cx.users.find_local_user_auth(username).await {
        Ok(Some(u)) if u.active => Some((u.id.to_string(), u.name, Role::new(u.role.clone()))),
        _ => None,
    }
}

#[utoipa::path(
    get, path = "/api/v1/auth/totp/status", tag = "auth",
    description = "Статус 2FA текущего пользователя (включена ли, сколько резервных кодов осталось).",
    responses((status = 200, body = TotpStatusResponse), (status = 401))
)]
pub async fn totp_status(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<TotpStatusResponse>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let enabled = matches!(cx.totp_repo.get_user_totp(&user.sub).await?, Some(t) if t.enabled);
    let recovery_remaining = if enabled {
        cx.totp_repo.count_recovery_codes(&user.sub).await?
    } else {
        0
    };
    Ok(Json(TotpStatusResponse {
        enabled,
        recovery_remaining,
    }))
}

#[utoipa::path(
    post, path = "/api/v1/auth/totp/setup", tag = "auth",
    description = "Начать подключение 2FA: сгенерировать секрет и QR (ещё не включает).",
    responses((status = 200, body = TotpSetupResponse), (status = 400), (status = 401))
)]
pub async fn totp_setup(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<TotpSetupResponse>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    if matches!(cx.totp_repo.get_user_totp(&user.sub).await?, Some(t) if t.enabled) {
        return Err(AppError::BadRequest(
            "Двухфакторная уже включена — сначала отключите её".into(),
        ));
    }
    let secret = crate::totp::generate_secret_b32();
    cx.totp_repo
        .set_user_totp(&user.sub, &secret, false)
        .await?;
    let (qr, url) = crate::totp::qr_and_url(&secret, &user.sub).map_err(AppError::Internal)?;
    Ok(Json(TotpSetupResponse { qr, url, secret }))
}

#[utoipa::path(
    post, path = "/api/v1/auth/totp/enable", tag = "auth",
    description = "Подтвердить код и включить 2FA. Возвращает резервные коды (показываются один раз).",
    request_body = TotpCodeRequest,
    responses((status = 200, body = TotpEnableResponse), (status = 400), (status = 401))
)]
pub async fn totp_enable(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<Json<TotpEnableResponse>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let t = cx
        .totp_repo
        .get_user_totp(&user.sub)
        .await?
        .ok_or_else(|| AppError::BadRequest("Сначала начните настройку 2FA".into()))?;
    if !crate::totp::verify(&t.secret, &req.code) {
        return Err(AppError::BadRequest("Неверный код".into()));
    }
    cx.totp_repo
        .set_user_totp(&user.sub, &t.secret, true)
        .await?;
    let codes = gen_recovery_codes(10);
    let hashes = codes.iter().map(|c| hash_recovery(c)).collect();
    cx.totp_repo.set_recovery_codes(&user.sub, hashes).await?;
    Ok(Json(TotpEnableResponse {
        recovery_codes: codes,
    }))
}

#[utoipa::path(
    post, path = "/api/v1/auth/totp/disable", tag = "auth",
    description = "Отключить 2FA (нужен действующий код из приложения или резервный код).",
    request_body = TotpCodeRequest,
    responses((status = 204), (status = 400), (status = 401))
)]
pub async fn totp_disable(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<StatusCode> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let t = cx
        .totp_repo
        .get_user_totp(&user.sub)
        .await?
        .ok_or(AppError::NotFound)?;
    let ok = crate::totp::verify(&t.secret, &req.code)
        || cx
            .totp_repo
            .consume_recovery_code(&user.sub, &hash_recovery(&req.code))
            .await?;
    if !ok {
        return Err(AppError::BadRequest("Неверный код".into()));
    }
    cx.totp_repo.delete_user_totp(&user.sub).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post, path = "/api/v1/auth/login/totp", tag = "auth",
    description = "Шаг 2 входа: код второго фактора (из приложения или резервный). Нужна pre2fa-cookie.",
    request_body = TotpCodeRequest,
    responses((status = 200, body = LoginResponse), (status = 401), (status = 403), (status = 409), (status = 429))
)]
pub async fn login_totp(
    State(cx): State<AuthCtx>,
    jar: CookieJar,
    headers: HeaderMap,
    client: ClientIp,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let Some(username) = decode_pre2fa(cx.session.as_ref(), &jar) else {
        return Err(AppError::Unauthorized);
    };
    let ip = client.0.map(|ip| ip.to_string());
    let (ua, browser, os) = agent(&headers);
    let t = cx.totp_repo.get_user_totp(&username).await?;
    let ok = match &t {
        Some(t) if t.enabled => {
            crate::totp::verify(&t.secret, &req.code)
                || cx
                    .totp_repo
                    .consume_recovery_code(&username, &hash_recovery(&req.code))
                    .await?
        }
        _ => false,
    };
    let _ = cx
        .logins
        .log_login_event(LoginEventNew {
            username: username.clone(),
            method: "local".into(),
            success: ok,
            ip,
            user_agent: ua,
            browser,
            os,
        })
        .await;
    if !ok {
        return Err(AppError::Unauthorized);
    }
    let Some((uid, name, role)) = resolve_identity(&cx, &username).await else {
        return Err(AppError::Unauthorized);
    };
    let jar = jar
        .remove(Cookie::build(PRE2FA_COOKIE).path("/").build())
        .add(issue_cookie(
            &cx,
            client,
            &uid,
            &username,
            &name,
            role.clone(),
        )?);
    Ok((
        jar,
        Json(LoginResponse {
            user: Some(info(&username, &name, role, email_of(&username))),
            two_factor_required: false,
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth",
    description = "Выход — очищает cookie-сессию.",
    responses((status = 200)))]
pub async fn logout(State(cx): State<AuthCtx>, jar: CookieJar) -> CookieJar {
    if let Some(cookie) = jar.get(COOKIE) {
        cx.platform.require::<JwtSession>().revoke(cookie.value());
    }
    // path должен совпадать с установленным при логине, иначе cookie не удалится.
    jar.remove(Cookie::build(COOKIE).path("/").build())
}

#[utoipa::path(
    get, path = "/api/v1/auth/register/{token}", tag = "auth",
    description = "Проверка ссылки регистрации: роль и срок, если ссылка действительна.",
    params(("token" = String, Path,)),
    responses((status = 200, body = RegisterInfo), (status = 400), (status = 404), (status = 409))
)]
pub async fn register_info(
    State(cx): State<AuthCtx>,
    Path(token): Path<String>,
) -> ApiResult<Json<RegisterInfo>> {
    let t = cx
        .registration
        .find_registration_token(&token)
        .await?
        .ok_or(AppError::NotFound)?;
    if t.used_at.is_some() {
        return Err(AppError::Conflict("Ссылка уже использована".into()));
    }
    if t.expires_at <= Timestamp::now() {
        return Err(AppError::BadRequest("Срок действия ссылки истёк".into()));
    }
    Ok(Json(RegisterInfo {
        role: t.role,
        expires_at: utc_rfc3339(t.expires_at),
    }))
}

#[utoipa::path(
    post, path = "/api/v1/auth/register/{token}", tag = "auth",
    description = "Регистрация по одноразовой ссылке: пользователь задаёт логин/имя/пароль; роль берётся из ссылки. Ставит cookie-сессию.",
    params(("token" = String, Path,)),
    request_body = RegisterRequest,
    responses((status = 200, body = UserInfo), (status = 400), (status = 409))
)]
pub async fn register(
    State(cx): State<AuthCtx>,
    jar: CookieJar,
    client: ClientIp,
    Path(token): Path<String>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<(CookieJar, Json<UserInfo>)> {
    register_with_meta(
        State(cx),
        jar,
        client,
        HeaderMap::new(),
        Path(token),
        Json(req),
    )
    .await
}

pub(crate) async fn register_with_meta(
    State(cx): State<AuthCtx>,
    jar: CookieJar,
    client: ClientIp,
    headers: HeaderMap,
    Path(token): Path<String>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<(CookieJar, Json<UserInfo>)> {
    let username = norm_username(&req.username)?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("Имя обязательно".into()));
    }
    // Почта необязательна; пустую строку не сохраняем. Нормализуем к нижнему регистру.
    let email = req
        .email
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    // Атомарно занимаем токен (одноразовость + срок). Роль берём из токена.
    let role_key = cx
        .registration
        .reserve_registration_token(&token, &username)
        .await?
        .ok_or_else(|| {
            AppError::BadRequest("Ссылка недействительна, уже использована или истекла".into())
        })?;
    let role = Role::new(role_key.clone());
    let password_hash = match crate::PasswordPolicy::for_new_user(&cx, req.password).await {
        Ok(hash) => hash,
        Err(error) => {
            cx.registration.release_registration_token(&token).await?;
            return Err(error);
        }
    };
    let created = cx
        .users
        .create_local_user(LocalUserNew {
            username: username.clone(),
            name: name.clone(),
            email,
            role: role_key,
            password_hash,
            created_by: "регистрация по ссылке".into(),
        })
        .await;
    match created {
        Ok(u) => {
            let jar = if let Some(sessions) = cx.platform.get::<crate::sessions::Sessions>() {
                sessions
                    .establish(jar, &headers, client, u.id, "registration", 0)
                    .await?
            } else {
                jar.add(issue_cookie(
                    &cx,
                    client,
                    &u.id.to_string(),
                    &username,
                    &name,
                    role.clone(),
                )?)
            };
            Ok((jar, Json(info(&username, &name, role, email_of(&username)))))
        }
        Err(e) => {
            // Логин занят / иная ошибка — освобождаем токен, чтобы ссылка не «сгорела».
            let _ = cx.registration.release_registration_token(&token).await;
            Err(e)
        }
    }
}

fn admin_audience(model: Option<&svod_kernel::authz::RoleModel>) -> Vec<String> {
    let Some(model) = model else {
        return vec!["admin".into()];
    };
    model
        .roles
        .iter()
        .filter(|r| model.assignable(r.id) && r.caps.contains(&svod_kernel::authz::caps::ADMIN))
        .map(|r| r.id.to_string())
        .collect()
}

/// Заявка на сброс пароля: пользователь оставляет свою почту, администраторы
/// получают уведомление и сбрасывают пароль вручную (автосброс — позже). Ответ
/// всегда обобщённый — не раскрываем, есть ли такой пользователь.
#[utoipa::path(
    post, path = "/api/v1/auth/forgot-password", tag = "auth",
    description = "Заявка на сброс пароля по почте; администраторы получают уведомление.",
    request_body = ForgotPasswordRequest,
    responses((status = 200))
)]
pub async fn forgot_password(
    State(cx): State<AuthCtx>,
    Json(req): Json<crate::dto::ForgotPasswordRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let email = req.email.trim().to_lowercase();
    if !email.is_empty() {
        let users = cx.users.list_local_users().await.unwrap_or_default();
        let matched = users.iter().find(|u| {
            u.source == "local"
                && u.email.as_deref().map(str::to_lowercase).as_deref() == Some(email.as_str())
        });
        let who = matched
            .map(|u| format!("{} ({email})", u.username))
            .unwrap_or_else(|| email.clone());
        // Событие, а не запись в чужую таблицу: КОМУ показать и как доставить
        // (в интерфейсе, письмом) — дело плагина уведомлений. Раньше вход сам
        // собирал список администраторов и писал строки в его хранилище, то
        // есть зависел от него компиляцией.
        let mut ev = svod_kernel::events::Event::admin(
            "auth",
            "password_reset_request".into(),
            who.clone(),
            utc_rfc3339(Timestamp::now()),
        );
        ev.message = format!("Запрос на сброс пароля: {who}");
        ev.audience_roles = admin_audience(
            cx.platform
                .get::<svod_kernel::authz::RoleModel>()
                .as_deref(),
        );
        svod_kernel::events::notify(&cx.platform, &ev, "").await;
        svod_kernel::events::publish(&cx.platform, ev);
        tracing::info!(
            "password reset request for {email} (matched local user: {})",
            matched.is_some()
        );
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[utoipa::path(
    get, path = "/api/v1/me", tag = "auth",
    description = "Текущий пользователь сессии (профиль и роль); 401 для гостя.",
    responses((status = 200, body = SessionInfo), (status = 401))
)]
pub async fn me(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    jar: CookieJar,
) -> ApiResult<Json<SessionInfo>> {
    me_with_session(State(cx), CurrentUser(user), jar, None).await
}

pub(crate) async fn me_with_session(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    jar: CookieJar,
    current: Option<axum::Extension<crate::sessions::Current>>,
) -> ApiResult<Json<SessionInfo>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let session_location = match current {
        Some(axum::Extension(session)) => session.location,
        None => jar.get(COOKIE).and_then(|cookie| {
            cx.platform
                .require::<JwtSession>()
                .location(cookie.value(), user.uid())
        }),
    };
    let profile = if let Some(email) = email_of(&user.sub) {
        info(&user.sub, &user.name, user.role, Some(email))
    } else {
        let local = cx
            .users
            .find_local_user_by_uid(user.uid())
            .await?
            .filter(|u| u.active)
            .ok_or(AppError::Unauthorized)?;
        let mut profile = info_av(
            &local.username,
            &local.name,
            user.role,
            local.email,
            local.avatar_url,
        );
        profile.timezone = local.timezone.filter(|z| !z.trim().is_empty());
        profile
    };
    Ok(Json(SessionInfo {
        user: profile,
        uid: user.uid,
        session_location,
    }))
}

/// Справочник учёток (для выбора при выдаче персонального доступа и т.п.).
/// Только для авторизованных (внешних пользователей нет — заказчик подтвердил).
#[utoipa::path(
    get, path = "/api/v1/users", tag = "auth",
    responses((status = 200, body = [UserInfo]), (status = 401))
)]
pub async fn users(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<UserInfo>>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let mut list = directory();
    for u in cx.users.list_local_users().await? {
        if u.active && !list.iter().any(|x| x.username == u.username) {
            list.push(UserInfo {
                username: u.username,
                name: u.name,
                role: u.role,
                email: u.email.filter(|e| !e.trim().is_empty()),
                avatar_url: u.avatar_url.filter(|a| !a.trim().is_empty()),
                // Чужой пояс в общем списке не нужен и наружу не идёт.
                timezone: None,
            });
        }
    }
    Ok(Json(list))
}

/// Профиль коллеги по логину (для авторизованных). Идентичность на проводе —
/// username, поэтому и профиль по username, а не по внутреннему uid.
#[utoipa::path(
    get, path = "/api/v1/users/{username}", tag = "auth",
    params(("username" = String, Path, description = "логин пользователя")),
    responses((status = 200, body = UserInfo), (status = 401), (status = 404))
)]
pub async fn user_profile(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(username): Path<String>,
) -> ApiResult<Json<UserInfo>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let uname = username.trim();
    // Встроенные аккаунты — из справочника (с email).
    if let Some(info) = directory().into_iter().find(|u| u.username == uname) {
        return Ok(Json(info));
    }
    // Локальные — из БД (только активные).
    if let Some(u) = cx
        .users
        .list_local_users()
        .await?
        .into_iter()
        .find(|u| u.username == uname && u.active)
    {
        return Ok(Json(UserInfo {
            username: u.username,
            name: u.name,
            role: u.role,
            email: u.email.filter(|e| !e.trim().is_empty()),
            avatar_url: u.avatar_url.filter(|a| !a.trim().is_empty()),
            timezone: None,
        }));
    }
    Err(AppError::NotFound)
}

/// Тело запроса смены собственного часового пояса.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TimeZoneRequest {
    /// IANA-имя пояса (`Europe/Moscow`). Пусто/None — снять, считать по умолчанию.
    #[serde(default)]
    pub timezone: Option<String>,
}

/// Задать/снять свой часовой пояс.
///
/// Пояс нужен НЕ экрану — экран и так знает пояс устройства. Он нужен фоновым
/// работам: напоминания о сроках считают календарные сутки («срок завтра»), а
/// календарь у каждого свой. Пока пояс жил только в localStorage браузера,
/// обход мерил всех одним сдвигом.
#[utoipa::path(
    put, path = "/api/v1/me/timezone", tag = "auth",
    description = "Задать/снять свой часовой пояс (IANA).",
    request_body = TimeZoneRequest,
    responses((status = 200), (status = 400), (status = 401))
)]
pub async fn set_my_timezone(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<TimeZoneRequest>,
) -> ApiResult<axum::http::StatusCode> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let id = uuid::Uuid::parse_str(&user.uid)
        .map_err(|_| AppError::BadRequest("пояс доступен только локальным учёткам".into()))?;
    let tz = parse_timezone(req.timezone.as_deref())?;
    if !cx.users.set_local_user_timezone(id, tz).await? {
        return Err(AppError::NotFound);
    }
    Ok(axum::http::StatusCode::NO_CONTENT)
}

fn parse_timezone(timezone: Option<&str>) -> ApiResult<Option<String>> {
    let Some(name) = timezone.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    // Сверяем точное имя из встроенной базы: Jiff ищет без учёта регистра.
    if !TimeZoneDatabase::bundled()
        .available()
        .any(|id| id.as_str() == name)
    {
        return Err(AppError::BadRequest(format!(
            "неизвестный часовой пояс: {name}"
        )));
    }
    Ok(Some(name.to_owned()))
}

/// Тело запроса смены собственного аватара.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AvatarRequest {
    /// Ключ/URL картинки из общего загрузчика (`/api/v1/uploads/…`). Пусто/None — снять аватар.
    #[serde(default)]
    pub avatar_url: Option<String>,
}

/// Установить/снять собственный аватар. Только локальные учётки (у встроенных
/// демо-аккаунтов нет строки в БД). Путь — по uid текущей сессии.
#[utoipa::path(
    put, path = "/api/v1/me/avatar", tag = "auth",
    description = "Задать/снять свой аватар (ключ из общего загрузчика).",
    request_body = AvatarRequest,
    responses((status = 200, body = UserInfo), (status = 400), (status = 401))
)]
pub async fn set_my_avatar(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<AvatarRequest>,
) -> ApiResult<Json<UserInfo>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    // uid локальной учётки = её id (uuid). Встроенные аккаунты (uid = логин) не
    // редактируемы — у них нет строки в local_users.
    let id = uuid::Uuid::parse_str(&user.uid)
        .map_err(|_| AppError::BadRequest("аватар доступен только локальным учёткам".into()))?;
    let avatar = req
        .avatar_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if !cx.users.set_local_user_avatar(id, avatar.clone()).await? {
        return Err(AppError::NotFound);
    }
    let email = cx
        .users
        .list_local_users()
        .await
        .ok()
        .and_then(|us| us.into_iter().find(|u| u.id == id).and_then(|u| u.email));
    Ok(Json(info_av(
        &user.sub,
        &user.name,
        user.role.clone(),
        email,
        avatar,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timezone_preserves_case_and_aliases() -> anyhow::Result<()> {
        for name in [
            "Europe/Moscow",
            "UTC",
            "Etc/GMT+3",
            "US/Eastern",
            "Europe/Kiev",
        ] {
            assert_eq!(parse_timezone(Some(name))?.as_deref(), Some(name));
        }
        assert_eq!(
            parse_timezone(Some("  US/Eastern "))?.as_deref(),
            Some("US/Eastern")
        );
        for name in [
            "europe/Moscow",
            "utc",
            "+03:00",
            "Etc/Unknown",
            "Mars/Olympus",
        ] {
            assert!(matches!(
                parse_timezone(Some(name)),
                Err(AppError::BadRequest(_))
            ));
        }
        assert_eq!(parse_timezone(None)?, None);
        assert_eq!(parse_timezone(Some(" \t"))?, None);
        Ok(())
    }
}
