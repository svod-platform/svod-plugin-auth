//! Плагин «Аутентификация» — способы получить сессию и управление учётками (фаза 5).
//!
//! Вносит: локальный вход и двухфакторность (TOTP), ЕЛК/OIDC, токены регистрации
//! и восстановление пароля, журнал входов, админку пользователей и выдачи ролей,
//! мастер первичной настройки.
//!
//! **Что НЕ здесь и почему.** Проверка сессии — экстрактор `CurrentUser` и разбор
//! JWT-cookie — живёт в ЯДРЕ (`airegistry_kernel::session`). Её дёргает каждый
//! хендлер каталога и любого другого плагина, поэтому она обязана работать
//! независимо от включённости этого плагина: выключение «способов войти» не должно
//! ронять уже выданные сессии и всё приложение.
pub mod dto;
pub mod handlers;
pub mod identity;
pub mod oidc;
pub mod setup;
pub mod totp;
pub mod user_admin;

use axum::routing::{delete, get, post};

use airegistry_kernel::AppState;
use airegistry_kernel::plugin::{Plugin, PluginManifest};

pub use handlers::{
    client_meta, cookie_secure, directory, directory_entries, email_of, init, local_login_enabled,
    session_cookie,
};
pub use oidc::OidcConfig;

/// Плагин аутентификации и учётных записей.
pub struct AuthPlugin;

impl Plugin for AuthPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "auth",
            name: "Аутентификация и учётные записи",
            deps: &[],
            default_enabled: true,
        }
    }

    fn routes(&self) -> axum::Router<AppState> {
        axum::Router::new()
            .route("/auth/login", post(handlers::login))
            .route("/auth/login/totp", post(handlers::login_totp))
            .route("/auth/totp/status", get(handlers::totp_status))
            .route("/auth/totp/setup", post(handlers::totp_setup))
            .route("/auth/totp/enable", post(handlers::totp_enable))
            .route("/auth/totp/disable", post(handlers::totp_disable))
            .route("/auth/forgot-password", post(handlers::forgot_password))
            .route("/auth/logout", post(handlers::logout))
            .route(
                "/auth/register/{token}",
                get(handlers::register_info).post(handlers::register),
            )
            .route("/auth/providers", get(oidc::providers))
            .route("/auth/oidc/login", get(oidc::login))
            .route("/auth/oidc/callback", get(oidc::callback))
            .route("/auth/oidc/logout", get(oidc::logout))
            .route("/me", get(handlers::me))
            .route("/users", get(handlers::users))
            .route("/admin/identities", get(identity::list_identities))
            .route(
                "/admin/identity/reassign",
                post(identity::reassign_identity),
            )
            .route(
                "/admin/users",
                get(user_admin::list_users).post(user_admin::create_user),
            )
            .route(
                "/admin/users/{id}",
                axum::routing::patch(user_admin::update_user).delete(user_admin::delete_user),
            )
            .route("/admin/users/{id}/password", post(user_admin::set_password))
            .route("/admin/users/{id}/logins", get(user_admin::user_logins))
            .route(
                "/admin/users/{id}/totp-reset",
                post(user_admin::reset_user_totp),
            )
            .route(
                "/admin/registration-tokens",
                get(user_admin::list_tokens).post(user_admin::create_token),
            )
            .route(
                "/admin/registration-tokens/{id}",
                delete(user_admin::delete_token),
            )
            .route(
                "/admin/oidc-role-grants",
                get(user_admin::list_oidc_grants).post(user_admin::create_oidc_grant),
            )
            .route(
                "/admin/oidc-role-grants/{id}",
                delete(user_admin::delete_oidc_grant),
            )
            .route("/setup/state", get(setup::state))
            .route("/setup/status", get(setup::status))
            .route("/setup/complete", post(setup::complete))
    }
}
