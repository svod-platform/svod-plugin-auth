//! First Setup: гейт первичной настройки + статус для админ-экрана.
//!
//! Гейт включается только в прод-режиме (`PROD_MODE=true`); в dev/демо
//! (in-memory) его нет, чтобы не мешать разработке/показу. Пока админ не нажал
//! «Завершить настройку» (а это возможно лишь когда инстанс `production_ready`),
//! фронт блокирует все маршруты и ведёт на `/setup`.
//!
//! Флаг завершения персистится в настройках (`setup.completed`), поэтому переживает
//! рестарт и шарится между подами. Снимок флагов конфигурации делается на старте.
use crate::AuthCtx;
use std::sync::OnceLock;

use axum::{Json, extract::State};
use serde::Serialize;

use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::CurrentUser;

/// Ключ персистентного флага «настройка завершена» в хранилище настроек.
const COMPLETED_KEY: &str = "setup.completed";

/// Снимок флагов конфигурации (без секретных значений).
#[derive(Clone, Copy)]
pub struct SetupFlags {
    pub database: bool,
    pub strong_auth_secret: bool,
    pub oidc: bool,
    pub demo_data: bool,
    pub cors_locked: bool,
    pub prod_mode: bool,
    pub admin_access: bool,
    pub mdm: bool,
    pub esb: bool,
    pub local_login: bool,
}

static FLAGS: OnceLock<SetupFlags> = OnceLock::new();

pub fn init(flags: SetupFlags) {
    let _ = FLAGS.set(flags);
}

/// Наполнен ли инстанс демо-данными/демо-аккаунтами (для скрытия демо-входа в проде).
pub fn demo_data_enabled() -> bool {
    FLAGS.get().map(|f| f.demo_data).unwrap_or(false)
}

fn flags() -> ApiResult<SetupFlags> {
    FLAGS
        .get()
        .copied()
        .ok_or_else(|| AppError::Internal("setup not initialised".into()))
}

/// Ключевые галочки прода выполнены (можно «Завершить»).
fn production_ready(f: &SetupFlags) -> bool {
    f.database
        && f.strong_auth_secret
        && !f.demo_data
        && f.admin_access
        && (!f.prod_mode || f.cors_locked)
}

async fn admin_flags(
    cx: &AuthCtx,
    user: &svod_kernel::domain::access::AuthUser,
) -> ApiResult<SetupFlags> {
    if !user.can(svod_kernel::authz::caps::ADMIN) {
        return Err(AppError::Forbidden);
    }
    let mut f = flags()?;
    if !f.admin_access && f.local_login {
        f.admin_access = cx
            .users
            .find_local_user_by_uid(user.uid())
            .await?
            .is_some_and(|u| {
                u.active
                    && u.source == "local"
                    && user.model.as_ref().is_some_and(|model| {
                        model.has_cap(&u.role, svod_kernel::authz::caps::ADMIN)
                    })
            });
    }
    Ok(f)
}

async fn is_completed(cx: &AuthCtx) -> ApiResult<bool> {
    Ok(cx
        .settings
        .get_settings()
        .await?
        .get(COMPLETED_KEY)
        .map(|v| v == "true")
        .unwrap_or(false))
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct SetupState {
    /// Нужно ли блокировать сервис до завершения настройки (гейт активен и не завершён).
    needs_setup: bool,
}

/// Публичный минимальный статус для гейта на фронте (без секретов и без авторизации).
#[utoipa::path(get, path = "/api/v1/setup/state", tag = "setup",
    responses((status = 200, body = SetupState)))]
pub async fn state(State(cx): State<AuthCtx>) -> ApiResult<Json<SetupState>> {
    let f = flags()?;
    let needs_setup = f.prod_mode && !is_completed(&cx).await?;
    Ok(Json(SetupState { needs_setup }))
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct SetupStatus {
    database: bool,
    strong_auth_secret: bool,
    oidc: bool,
    demo_disabled: bool,
    cors_locked: bool,
    admin_access: bool,
    mdm: bool,
    esb: bool,
    /// Локальный вход по паролю отключён. Доступен только OIDC.
    local_login_disabled: bool,
    /// Проверка доступности ссылок включена.
    link_check: bool,
    /// Перенаправлять к провайдеру OIDC, если локальный вход отключён.
    oidc_auto_redirect: bool,
    registry_empty: bool,
    /// Ключевые галочки прода выполнены — можно завершать настройку.
    production_ready: bool,
    /// Гейт включён (прод-режим). В dev/демо false.
    gate_enabled: bool,
    /// Настройка отмечена завершённой (персистентный флаг).
    completed: bool,
    /// Сервис должен быть заблокирован до завершения.
    needs_setup: bool,
}

#[utoipa::path(
    get, path = "/api/v1/setup/status", tag = "setup",
    description = "Чек-лист готовности к проду + флаги конфигурации (admin).",
    responses((status = 200, body = SetupStatus), (status = 401), (status = 403))
)]
pub async fn status(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<SetupStatus>> {
    let f = admin_flags(&cx, &user).await?;
    let completed = is_completed(&cx).await?;
    // Есть ли в реестре объекты — знает владелец объектов, спрашиваем через шов.
    let registry_empty = svod_kernel::suggestions::values(&cx.platform, "object")
        .await
        .is_empty();
    Ok(Json(SetupStatus {
        database: f.database,
        strong_auth_secret: f.strong_auth_secret,
        oidc: f.oidc,
        demo_disabled: !f.demo_data,
        cors_locked: f.cors_locked,
        admin_access: f.admin_access,
        mdm: f.mdm,
        esb: f.esb,
        local_login_disabled: !f.local_login,
        link_check: svod_kernel::linkcheck::enabled(&cx.platform),
        oidc_auto_redirect: crate::oidc::auto_redirect_enabled(&cx.platform),
        registry_empty,
        production_ready: production_ready(&f),
        gate_enabled: f.prod_mode,
        completed,
        needs_setup: f.prod_mode && !completed,
    }))
}

/// Отметить настройку завершённой (снимает гейт). Только админ и только когда
/// инстанс `production_ready` — иначе 409.
#[utoipa::path(
    post, path = "/api/v1/setup/complete", tag = "setup",
    responses((status = 200, body = SetupState), (status = 401), (status = 403), (status = 409))
)]
pub async fn complete(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<SetupState>> {
    let f = admin_flags(&cx, &user).await?;
    if !production_ready(&f) {
        return Err(AppError::Conflict(
            "Не выполнены ключевые требования прода — завершение недоступно".into(),
        ));
    }
    cx.settings
        .put_settings(vec![(COMPLETED_KEY.to_string(), "true".to_string())])
        .await?;
    tracing::info!("First Setup completed by {}", user.sub);
    Ok(Json(SetupState { needs_setup: false }))
}
