//! Управление локальными пользователями (admin): список, создание, изменение
//! роли/активности, смена пароля, удаление. Дополняют вход по логину/паролю
//! (break-glass, когда ЕЛК недоступен). username = identity (created_by).
use crate::AuthCtx;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::dto::{
    CreateOidcRoleGrantRequest, CreateTokenRequest, CreateUserRequest, LocalUserView,
    LoginEventView, OidcRoleGrantView, RegistrationTokenView, SetPasswordRequest,
    UpdateUserRequest,
};
use crate::store::{
    LocalUser, LocalUserNew, LoginEvent, OidcRoleGrant, OidcRoleGrantNew, RegistrationToken,
    RegistrationTokenNew,
};
use svod_kernel::datetime::{now_str, utc_rfc3339};
use svod_kernel::domain::access::AuthUser;
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::CurrentUser;

pub(crate) fn require_admin(user: &AuthUser) -> ApiResult<()> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    if !user.can(svod_kernel::authz::caps::ADMIN) {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

fn view(u: LocalUser) -> LocalUserView {
    view_with_login(u, None)
}

/// То же, но с последним успешным входом. Отдельная функция, потому что при
/// создании и правке пользователя входа ещё/уже нет смысла искать — сведения
/// нужны только списку.
fn view_with_login(u: LocalUser, last: Option<&LoginEvent>) -> LocalUserView {
    LocalUserView {
        id: u.id,
        username: u.username,
        name: u.name,
        email: u.email,
        role: u.role,
        active: u.active,
        created_at: utc_rfc3339(u.created_at),
        created_by: u.created_by,
        source: u.source,
        last_login_at: last.map(|e| utc_rfc3339(e.occurred_at)),
        last_login_method: last.map(|e| e.method.clone()),
        avatar_url: u.avatar_url.filter(|a| !a.trim().is_empty()),
    }
}

/// Валидная назначаемая роль (не гость) → машинный ключ.
pub fn valid_role(model: Option<&svod_kernel::authz::RoleModel>, s: &str) -> ApiResult<String> {
    // Состав ролей объявляет проект — сверяем с ЕГО моделью, а не с перечислением.
    // Модель приходит из реестра служб приложения (раньше — из глобала).
    let invalid = || AppError::BadRequest("Недопустимая роль".into());
    let model = model.ok_or_else(invalid)?;
    let id = s.trim();
    // Сохраняем точный ключ продукта и прежний ввод «Admin» для роли «admin».
    let role = model.role(id).or_else(|| model.role(&id.to_lowercase()));
    role.filter(|r| model.assignable(r.id))
        .map(|r| r.id.to_string())
        .ok_or_else(invalid)
}

fn keeps_admin(model: Option<&svod_kernel::authz::RoleModel>, role: &str, active: bool) -> bool {
    active && model.is_some_and(|m| m.has_cap(role, svod_kernel::authz::caps::ADMIN))
}

/// Минимальные требования к паролю.
pub fn check_password(p: &str) -> ApiResult<()> {
    if p.chars().count() < 8 {
        return Err(AppError::BadRequest(
            "Пароль должен быть не короче 8 символов".into(),
        ));
    }
    Ok(())
}

/// Нормализация логина: нижний регистр, латиница/цифры/`._-@`.
pub fn norm_username(s: &str) -> ApiResult<String> {
    let u = s.trim().to_lowercase();
    if u.is_empty()
        || !u
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
    {
        return Err(AppError::BadRequest(
            "Логин: латинские буквы, цифры и символы . _ - @".into(),
        ));
    }
    Ok(u)
}

#[utoipa::path(
    get, path = "/api/v1/admin/users", tag = "setup",
    description = "Список локальных пользователей (admin).",
    responses((status = 200, body = [LocalUserView]), (status = 401), (status = 403))
)]
pub async fn list_users(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<LocalUserView>>> {
    require_admin(&user)?;
    let users = cx.users.list_local_users().await?;
    let last = cx.logins.last_successful_logins().await?;
    Ok(Json(
        users
            .into_iter()
            .map(|u| {
                let e = last.get(&u.username).cloned();
                view_with_login(u, e.as_ref())
            })
            .collect(),
    ))
}

#[utoipa::path(
    post, path = "/api/v1/admin/users", tag = "setup",
    description = "Создать локального пользователя с начальным паролем (admin).",
    request_body = CreateUserRequest,
    responses((status = 201, body = LocalUserView), (status = 400), (status = 401), (status = 403), (status = 409))
)]
pub async fn create_user(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<LocalUserView>)> {
    require_admin(&user)?;
    let username = norm_username(&req.username)?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("Имя обязательно".into()));
    }
    let role = valid_role(user.model.as_deref(), &req.role)?;
    let password_hash = crate::PasswordPolicy::for_new_user(&cx, req.password).await?;
    let email = req
        .email
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());
    let created = cx
        .users
        .create_local_user(LocalUserNew {
            username,
            name,
            email,
            role,
            password_hash,
            created_by: user.sub.clone(),
        })
        .await?;
    notify_user_changed(&cx, &created.username, &user);
    Ok((StatusCode::CREATED, Json(view(created))))
}

#[utoipa::path(
    patch, path = "/api/v1/admin/users/{id}", tag = "setup",
    description = "Изменить имя/роль/активность локального пользователя (admin).",
    params(("id" = Uuid, Path,)),
    request_body = UpdateUserRequest,
    responses((status = 200, body = LocalUserView), (status = 400), (status = 401), (status = 403), (status = 404))
)]
pub async fn update_user(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResult<Json<LocalUserView>> {
    require_admin(&user)?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("Имя обязательно".into()));
    }
    let role = valid_role(user.model.as_deref(), &req.role)?;
    let users = cx.users.list_local_users().await?;
    let target = users
        .iter()
        .find(|u| u.id == id)
        .ok_or(AppError::NotFound)?
        .clone();
    // Защита от самоблокировки: нельзя снять с себя админа или деактивировать себя.
    if target.username == user.sub && !keeps_admin(user.model.as_deref(), &role, req.active) {
        return Err(AppError::BadRequest(
            "Нельзя снять роль администратора или деактивировать собственную учётную запись".into(),
        ));
    }
    // Смена логина: нормализуем, проверяем уникальность, переносим ссылки владения.
    let new_username = match &req.username {
        Some(u) => norm_username(u)?,
        None => target.username.clone(),
    };
    if new_username != target.username {
        if users
            .iter()
            .any(|x| x.id != id && x.username == new_username)
        {
            return Err(AppError::BadRequest("Такой логин уже занят".into()));
        }
        svod_kernel::authorship::reassign(
            &cx.platform,
            target.username.clone(),
            new_username.clone(),
        )
        .await;
    }
    // Почта: отсутствует — не трогаем; пустая — очищаем; иначе — ставим (в нижнем регистре).
    let email = match &req.email {
        Some(e) => {
            let t = e.trim().to_lowercase();
            (!t.is_empty()).then_some(t)
        }
        None => target.email.clone(),
    };
    let updated = cx
        .users
        .update_local_user(id, new_username, name, email, role, req.active)
        .await?
        .ok_or(AppError::NotFound)?;
    if !updated.active || target.role != updated.role || target.username != updated.username {
        cx.platform
            .require::<crate::jwt::JwtSession>()
            .revoke_user(id);
    }
    // Личность в API-токенах — снимок на момент создания, и он не следил за
    // учёткой: после переименования `/me` по токену показывал прежний логин, а
    // после смены роли понижённый администратор сохранял прежние права, пока
    // ходил токеном. Обновляем снимок по стабильному uid при любом изменении.
    match cx
        .api_tokens
        .refresh_api_token_owner(
            &updated.id.to_string(),
            &updated.username,
            &updated.name,
            &updated.role,
        )
        .await
    {
        Ok(n) if n > 0 => tracing::info!("обновлён снимок личности в {n} API-токенах"),
        Ok(_) => {}
        Err(e) => tracing::warn!("снимок личности в API-токенах не обновлён: {e}"),
    }
    // Live-обновление: админам — перерисовать список, затронутому пользователю
    // (по логину в code) — перечитать /me, если сменили роль/активность.
    notify_user_changed(&cx, &updated.username, &user);
    Ok(Json(view(updated)))
}

/// Публикует событие «пользователь изменён» в шину live-обновлений.
fn notify_user_changed(cx: &AuthCtx, username: &str, actor: &AuthUser) {
    svod_kernel::events::publish(
        &cx.platform,
        svod_kernel::events::Event::admin(
            "user.changed",
            username.to_string(),
            actor.name.clone(),
            now_str(),
        ),
    );
}

#[utoipa::path(
    get, path = "/api/v1/admin/users/{id}/logins", tag = "setup",
    description = "Журнал входов пользователя (браузер/ОС/IP/метод/успех), свежие сначала. Admin.",
    params(("id" = Uuid, Path,)),
    responses((status = 200, body = [LoginEventView]), (status = 401), (status = 403), (status = 404))
)]
pub async fn user_logins(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<crate::dto::LoginEventView>>> {
    require_admin(&user)?;
    let target = cx
        .users
        .list_local_users()
        .await?
        .into_iter()
        .find(|u| u.id == id)
        .ok_or(AppError::NotFound)?;
    let events = cx.logins.list_login_events(&target.username, 100).await?;
    let geo = cx.platform.require::<crate::geoip::GeoIp>();
    Ok(Json(
        events
            .into_iter()
            .map(|event| {
                let mut view = crate::dto::LoginEventView::of(event);
                view.location = view
                    .ip
                    .as_deref()
                    .and_then(|s| s.parse().ok())
                    .and_then(|ip| geo.lookup(ip));
                view
            })
            .collect(),
    ))
}

#[utoipa::path(
    post, path = "/api/v1/admin/users/{id}/totp-reset", tag = "setup",
    description = "Сбросить (отключить) двухфакторную аутентификацию пользователя (admin).",
    params(("id" = Uuid, Path,)),
    responses((status = 204), (status = 401), (status = 403), (status = 404))
)]
pub async fn reset_user_totp(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    let target = cx
        .users
        .list_local_users()
        .await?
        .into_iter()
        .find(|u| u.id == id)
        .ok_or(AppError::NotFound)?;
    cx.totp_repo.delete_user_totp(&target.username).await?;
    cx.platform
        .require::<crate::jwt::JwtSession>()
        .revoke_user(id);
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post, path = "/api/v1/admin/users/{id}/password", tag = "setup",
    description = "Сменить пароль локального пользователя (admin).",
    params(("id" = Uuid, Path,)),
    request_body = SetPasswordRequest,
    responses((status = 204), (status = 400), (status = 401), (status = 403), (status = 404))
)]
pub async fn set_password(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
    Json(req): Json<SetPasswordRequest>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    if let Some(policy) = cx.platform.get::<crate::PasswordPolicy>() {
        let storage = cx.platform.require::<svod_kernel::storage::Storage>();
        let pool = storage
            .pool()
            .ok_or_else(|| AppError::NotConfigured("Требуется PostgreSQL".into()))?;
        policy.change(pool, id, None, req.password).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    check_password(&req.password)?;
    let hash = password_auth::generate_hash(&req.password);
    if cx.users.set_local_user_password(id, hash).await? {
        cx.platform
            .require::<crate::jwt::JwtSession>()
            .revoke_user(id);
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

#[utoipa::path(
    delete, path = "/api/v1/admin/users/{id}", tag = "setup",
    description = "Удалить локального пользователя (admin).",
    params(("id" = Uuid, Path,)),
    responses((status = 204), (status = 400), (status = 401), (status = 403), (status = 404))
)]
pub async fn delete_user(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    let target = cx
        .users
        .list_local_users()
        .await?
        .into_iter()
        .find(|u| u.id == id);
    // Нельзя удалить самого себя (защита от самоблокировки).
    if let Some(u) = &target
        && u.username == user.sub
    {
        return Err(AppError::BadRequest(
            "Нельзя удалить собственную учётную запись".into(),
        ));
    }
    if cx.users.delete_local_user(id).await? {
        cx.platform
            .require::<crate::jwt::JwtSession>()
            .revoke_user(id);
        if let Some(u) = target {
            notify_user_changed(&cx, &u.username, &user);
        }
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

/// Случайный токен ссылки регистрации (256 бит энтропии из двух UUID v4).
pub fn gen_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Представление ссылки регистрации со статусом (active/used/expired).
pub fn token_view(t: RegistrationToken) -> RegistrationTokenView {
    let status = if t.used_at.is_some() {
        "used"
    } else if t.expires_at <= Timestamp::now() {
        "expired"
    } else {
        "active"
    };
    RegistrationTokenView {
        id: t.id,
        token: t.token,
        role: t.role,
        note: t.note,
        expires_at: utc_rfc3339(t.expires_at),
        created_at: utc_rfc3339(t.created_at),
        created_by: t.created_by,
        status: status.to_string(),
        used_by: t.used_by,
    }
}

#[utoipa::path(
    get, path = "/api/v1/admin/registration-tokens", tag = "setup",
    description = "Список ссылок регистрации (admin).",
    responses((status = 200, body = [RegistrationTokenView]), (status = 401), (status = 403))
)]
pub async fn list_tokens(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<RegistrationTokenView>>> {
    require_admin(&user)?;
    let tokens = cx.registration.list_registration_tokens().await?;
    Ok(Json(tokens.into_iter().map(token_view).collect()))
}

#[utoipa::path(
    post, path = "/api/v1/admin/registration-tokens", tag = "setup",
    description = "Создать одноразовую ссылку регистрации с ролью (admin).",
    request_body = CreateTokenRequest,
    responses((status = 201, body = RegistrationTokenView), (status = 400), (status = 401), (status = 403))
)]
pub async fn create_token(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<CreateTokenRequest>,
) -> ApiResult<(StatusCode, Json<RegistrationTokenView>)> {
    require_admin(&user)?;
    let role = valid_role(user.model.as_deref(), &req.role)?;
    let days = req.expires_days.unwrap_or(7).clamp(1, 90);
    let expires_at = Timestamp::now() + SignedDuration::from_hours(days * 24);
    let note = req
        .note
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    let created = cx
        .registration
        .create_registration_token(RegistrationTokenNew {
            token: gen_token(),
            role,
            note,
            expires_at,
            created_by: user.sub.clone(),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(token_view(created))))
}

#[utoipa::path(
    delete, path = "/api/v1/admin/registration-tokens/{id}", tag = "setup",
    description = "Отозвать ссылку регистрации (admin).",
    params(("id" = Uuid, Path,)),
    responses((status = 204), (status = 401), (status = 403), (status = 404))
)]
pub async fn delete_token(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    if cx.registration.delete_registration_token(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

pub fn grant_view(g: OidcRoleGrant) -> OidcRoleGrantView {
    let status = if g.applied_at.is_some() {
        "applied"
    } else {
        "pending"
    };
    OidcRoleGrantView {
        id: g.id,
        username: g.username,
        role: g.role,
        note: g.note,
        status: status.to_string(),
        applied_at: g.applied_at.map(utc_rfc3339),
        created_at: utc_rfc3339(g.created_at),
        created_by: g.created_by,
    }
}

#[utoipa::path(
    get, path = "/api/v1/admin/oidc-role-grants", tag = "setup",
    description = "Список предназначенных ролей ЕЛК «логин → роль» (admin).",
    responses((status = 200, body = [OidcRoleGrantView]), (status = 401), (status = 403))
)]
pub async fn list_oidc_grants(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<OidcRoleGrantView>>> {
    require_admin(&user)?;
    let grants = cx.grants.list_oidc_role_grants().await?;
    Ok(Json(grants.into_iter().map(grant_view).collect()))
}

#[utoipa::path(
    post, path = "/api/v1/admin/oidc-role-grants", tag = "setup",
    description = "Заранее назначить роль будущему пользователю ЕЛК по логину (admin).",
    request_body = CreateOidcRoleGrantRequest,
    responses((status = 201, body = OidcRoleGrantView), (status = 400), (status = 401), (status = 403), (status = 409))
)]
pub async fn create_oidc_grant(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<CreateOidcRoleGrantRequest>,
) -> ApiResult<(StatusCode, Json<OidcRoleGrantView>)> {
    require_admin(&user)?;
    let username = norm_username(&req.username)?;
    let role = valid_role(user.model.as_deref(), &req.role)?;
    // Правило применяется только к НОВЫМ пользователям ЕЛК. Если такой логин уже
    // есть — роль назначается в списке пользователей, а правило не сработает.
    if cx
        .users
        .list_local_users()
        .await?
        .iter()
        .any(|u| u.username == username)
    {
        return Err(AppError::Conflict(
            "Пользователь с таким логином уже есть — назначьте роль в списке пользователей".into(),
        ));
    }
    if cx
        .grants
        .list_oidc_role_grants()
        .await?
        .iter()
        .any(|g| g.username == username && g.applied_at.is_none())
    {
        return Err(AppError::Conflict(
            "Для этого логина уже задана предназначенная роль".into(),
        ));
    }
    let note = req
        .note
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    let created = cx
        .grants
        .create_oidc_role_grant(OidcRoleGrantNew {
            username,
            role,
            note,
            created_by: user.sub.clone(),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(grant_view(created))))
}

#[utoipa::path(
    delete, path = "/api/v1/admin/oidc-role-grants/{id}", tag = "setup",
    description = "Удалить предназначенную роль ЕЛК (admin).",
    params(("id" = Uuid, Path,)),
    responses((status = 204), (status = 401), (status = 403), (status = 404))
)]
pub async fn delete_oidc_grant(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_admin(&user)?;
    if cx.grants.delete_oidc_role_grant(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() -> ApiResult<()> {
        // Состав ролей объявляет проект — тест плагина заводит свой минимальный.
        use svod_kernel::authz::{RoleDef, RoleModel};
        let model = RoleModel {
            roles: vec![
                RoleDef {
                    id: "guest",
                    label_ru: "Гость",
                    label_en: "Guest",
                    caps: &[],
                    clearance: 0,
                },
                RoleDef {
                    id: "reader",
                    label_ru: "Читатель",
                    label_en: "Reader",
                    caps: &[],
                    clearance: 1,
                },
                RoleDef {
                    id: "author",
                    label_ru: "Автор",
                    label_en: "Author",
                    caps: &[],
                    clearance: 2,
                },
                RoleDef {
                    id: "admin",
                    label_ru: "Администратор",
                    label_en: "Admin",
                    caps: &[],
                    clearance: 3,
                },
            ],
            anonymous: "guest",
            default: "reader",
        };
        assert_eq!(norm_username(" E.Sokolova ")?, "e.sokolova");
        assert!(norm_username("bad user!").is_err());
        assert!(norm_username("").is_err());
        assert_eq!(valid_role(Some(&model), "author")?, "author");
        assert_eq!(valid_role(Some(&model), "Admin")?, "admin");
        assert!(valid_role(Some(&model), "guest").is_err()); // гость не назначается
        assert!(valid_role(Some(&model), "whatever").is_err());
        assert!(check_password("1234567").is_err());
        assert!(check_password("12345678").is_ok());
        let mut model = model;
        model.roles[2].id = "dept.Operator";
        model.roles[2].caps = &[svod_kernel::authz::caps::ADMIN];
        let id = valid_role(Some(&model), " dept.Operator ")?;
        assert_eq!(id, "dept.Operator");
        assert!(keeps_admin(Some(&model), &id, true));
        assert!(!keeps_admin(Some(&model), &id, false));
        assert!(!keeps_admin(Some(&model), "admin", true));
        assert!(!keeps_admin(None, "admin", true));
        Ok(())
    }
}
