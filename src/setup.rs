//! First Setup: initial setup gate and status for the admin screen.
//!
//! The gate is enabled only in production mode (`PROD_MODE=true`); it is disabled in dev/demo
//! (in-memory) to avoid disrupting development and demos. Until an admin clicks “Finish setup”
//! (which is possible only when the instance is `production_ready`), the frontend blocks all routes
//! and redirects to `/setup`.
//!
//! The completion flag is persisted in settings (`setup.completed`), so it survives restarts and is
//! shared across pods. Configuration flags are snapshotted at startup.
use crate::AuthCtx;
use std::sync::OnceLock;

use axum::{Json, extract::State};
use serde::Serialize;

use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::CurrentUser;

/// Persistent settings key for the “setup completed” flag.
const COMPLETED_KEY: &str = "setup.completed";

/// Snapshot of configuration flags (without secret values).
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

/// Whether the instance is populated with demo data/accounts (used to hide demo sign-in in
/// production).
pub fn demo_data_enabled() -> bool {
    FLAGS.get().map(|f| f.demo_data).unwrap_or(false)
}

fn flags() -> ApiResult<SetupFlags> {
    FLAGS
        .get()
        .copied()
        .ok_or_else(|| AppError::Internal("setup not initialised".into()))
}

/// Required production checks passed (setup can be finished).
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
    /// Whether to block the service until setup is complete (gate is active and setup is
    /// unfinished).
    needs_setup: bool,
}

/// Minimal public status for the frontend gate (no secrets or authentication required).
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
    /// Local password sign-in is disabled. Only OIDC is available.
    local_login_disabled: bool,
    /// Link availability checks are enabled.
    link_check: bool,
    /// Redirect to the OIDC provider if local sign-in is disabled.
    oidc_auto_redirect: bool,
    registry_empty: bool,
    /// Required production checks passed—setup can be finished.
    production_ready: bool,
    /// Gate enabled (production mode). False in dev/demo.
    gate_enabled: bool,
    /// Setup is marked complete (persistent flag).
    completed: bool,
    /// Whether the service must be blocked until setup is complete.
    needs_setup: bool,
}

#[utoipa::path(
    get, path = "/api/v1/setup/status", tag = "setup",
    description = "Production readiness checklist and configuration flags (admin).",
    responses((status = 200, body = SetupStatus), (status = 401), (status = 403))
)]
pub async fn status(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<SetupStatus>> {
    let f = admin_flags(&cx, &user).await?;
    let oidc = if cx.platform.get::<dyn crate::oidc::ConfigSource>().is_some() {
        crate::oidc::interactive_enabled(&cx.platform).await
    } else {
        f.oidc
    };
    let completed = is_completed(&cx).await?;
    // Whether the registry contains any objects—the object owner knows, so ask through the seam.
    let registry_empty = svod_kernel::suggestions::values(&cx.platform, "object")
        .await
        .is_empty();
    Ok(Json(SetupStatus {
        database: f.database,
        strong_auth_secret: f.strong_auth_secret,
        oidc,
        demo_disabled: !f.demo_data,
        cors_locked: f.cors_locked,
        admin_access: f.admin_access,
        mdm: f.mdm,
        esb: f.esb,
        local_login_disabled: !f.local_login,
        link_check: svod_kernel::linkcheck::enabled(&cx.platform),
        oidc_auto_redirect: oidc && crate::oidc::auto_redirect_enabled(&cx.platform),
        registry_empty,
        production_ready: production_ready(&f),
        gate_enabled: f.prod_mode,
        completed,
        needs_setup: f.prod_mode && !completed,
    }))
}

/// Mark the setup as complete (removes the gate). Admin only, and only when the instance is
/// `production_ready`; otherwise, 409.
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
            "Key production requirements are not met — completion is unavailable".into(),
        ));
    }
    cx.settings
        .put_settings(vec![(COMPLETED_KEY.to_string(), "true".to_string())])
        .await?;
    tracing::info!("First Setup completed by {}", user.sub);
    Ok(Json(SetupState { needs_setup: false }))
}
