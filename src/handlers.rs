//! Профили, каталог пользователей и операции с учётными записями.
use crate::{
    AuthCtx,
    geoip::{ClientIp, SessionLocation},
};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum_extra::extract::cookie::CookieJar;
use jiff::{Timestamp, tz::TimeZoneDatabase};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::dto::{ForgotPasswordRequest, RegisterInfo, RegisterRequest};
use crate::store::LocalUserNew;
use crate::user_admin::norm_username;
use sha2::{Digest, Sha256};
use svod_kernel::datetime::utc_rfc3339;
use svod_kernel::domain::access::Role;
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::CurrentUser;

/// Разрешён ли вход по паролю, если продукт подключил PasswordPlugin.
pub fn local_login_enabled() -> bool {
    !svod_kernel::config::flag("DISABLE_LOCAL_LOGIN")
}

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
            let sessions = cx.platform.require::<crate::sessions::Sessions>();
            let jar = sessions
                .establish(jar, &headers, client, u.id, "registration", 0)
                .await?;
            Ok((jar, Json(info(&u.username, &u.name, role, u.email))))
        }
        Err(e) => {
            // Логин занят / иная ошибка — освобождаем токен, чтобы ссылка не «сгорела».
            let _ = cx.registration.release_registration_token(&token).await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod role_tests {
    use super::*;
    use svod_kernel::authz::{RoleDef, RoleModel, caps};

    #[test]
    fn password_reset_audience_includes_custom_admin_roles() {
        let model = RoleModel {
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
        assert_eq!(admin_audience(Some(&model)), ["operator"]);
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
    current: Option<axum::Extension<crate::sessions::Current>>,
) -> ApiResult<Json<SessionInfo>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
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
    let session_location = current.and_then(|axum::Extension(session)| session.location);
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
    let mut list = Vec::new();
    for u in cx.users.list_local_users().await? {
        if u.active {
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
