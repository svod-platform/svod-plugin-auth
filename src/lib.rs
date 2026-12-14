//! Плагин «Аутентификация» — способы получить сессию и управление учётками (фаза 5).
//!
//! Вносит: локальный вход и двухфакторность (TOTP), ЕЛК/OIDC, токены регистрации
//! и восстановление пароля, журнал входов, админку пользователей и выдачи ролей,
//! мастер первичной настройки.
//!
//! `CurrentUser` остаётся контрактом ядра. Выбор JWT или проверки сессии
//! в общей базе принадлежит продукту, а не вызывающим его обработчикам.
mod accounts;
pub mod api_token;
mod attempts;
pub mod dto;
pub mod geoip;
pub mod handlers;
mod jwt;
mod oauth;
pub mod oidc;
pub mod openapi;
mod password;
pub use password::PasswordPolicy;
pub mod pg;
mod providers;
pub use providers::{ApiTokenPlugin, OAuthPlugin, OidcPlugin, PasswordPlugin, TotpPlugin};
mod schema_sql;
pub mod sessions;
pub mod setup;
pub mod store;
pub mod totp;
pub mod user_admin;

use axum::routing::{get, post, put};
use svod_kernel::platform::Port;

use svod_kernel::AppState;
use svod_kernel::plugin::{Plugin, PluginManifest};

use std::sync::Arc;

use axum::extract::FromRef;

use crate::store::{
    ApiTokenRepo, LoginEventRepo, OidcGrantRepo, RegistrationRepo, TotpRepo, UserRepo,
};
use svod_kernel::domain::repository::SettingsRepo;
use svod_kernel::storage::Storage;

/// Контекст плагина: только СВОИ порты, а не «всё хранилище».
/// Собирается из реестра служб один раз; хендлеры получают его через `FromRef`.
#[derive(Clone)]
pub struct AuthCtx {
    pub users: Arc<dyn UserRepo>,
    pub logins: Arc<dyn LoginEventRepo>,
    pub totp_repo: Arc<dyn TotpRepo>,
    pub registration: Arc<dyn RegistrationRepo>,
    pub grants: Arc<dyn OidcGrantRepo>,
    pub api_tokens: Arc<dyn ApiTokenRepo>,
    /// Настройки платформы — универсальный порт ядра (нужен мастеру настройки).
    pub settings: Arc<dyn SettingsRepo>,
    /// Механизм сессии приложения: подпись cookie и промежуточного pre-2FA
    /// токена. Служба, а не глобал: два приложения с разными секретами делили
    /// первый, и сессия одного проходила в другом.
    pub session: Arc<dyn svod_kernel::session::Session>,
    /// Состояние приложения: вход обращается к швам платформы (перенос
    /// авторства при смене логина, наличие объектов для экрана настройки) —
    /// они службы реестра, а не глобальные провайдеры.
    pub platform: AppState,
}

impl FromRef<AppState> for AuthCtx {
    fn from_ref(p: &AppState) -> Self {
        AuthCtx {
            users: p.require::<dyn UserRepo>(),
            logins: p.require::<dyn LoginEventRepo>(),
            totp_repo: p.require::<dyn TotpRepo>(),
            registration: p.require::<dyn RegistrationRepo>(),
            grants: p.require::<dyn OidcGrantRepo>(),
            api_tokens: p.require::<dyn ApiTokenRepo>(),
            settings: p.require::<dyn SettingsRepo>(),
            session: p.require::<dyn svod_kernel::session::Session>(),
            platform: p.clone(),
        }
    }
}

pub use handlers::{
    client_meta, cookie_secure, directory, directory_entries, email_of, init, local_login_enabled,
    session_cookie,
};
pub use oidc::OidcConfig;

/// Плагин аутентификации и учётных записей.
pub struct AuthPlugin {
    profile: Profile,
}

const MANAGED_PORTS: &[&str] = &[
    <dyn svod_kernel::session::Session>::NAME,
    <dyn svod_kernel::directory::Directory>::NAME,
    <dyn store::UserRepo>::NAME,
    <dyn store::LoginEventRepo>::NAME,
    <dyn store::TotpRepo>::NAME,
    <dyn store::RegistrationRepo>::NAME,
    <dyn store::OidcGrantRepo>::NAME,
    <dyn store::ApiTokenRepo>::NAME,
    geoip::GeoIp::NAME,
    <dyn svod_kernel::session::SessionLayer>::NAME,
    sessions::Sessions::NAME,
    PasswordPolicy::NAME,
    attempts::Attempts::NAME,
    providers::PasswordLogin::NAME,
    TotpPlugin::NAME,
];
const SESSION_PORTS: &[&str] = MANAGED_PORTS.split_at(MANAGED_PORTS.len() - 4).0;
const BASE_PORTS: &[&str] = SESSION_PORTS.split_at(SESSION_PORTS.len() - 2).0;
const CORE_PORTS: &[&str] = &{
    let mut ports = [providers::Core::NAME; SESSION_PORTS.len() + 1];
    ports
        .split_at_mut(SESSION_PORTS.len())
        .0
        .copy_from_slice(SESSION_PORTS);
    ports
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Classic,
    Local,
    Managed,
    Core,
}

#[allow(non_upper_case_globals)]
pub const AuthPlugin: AuthPlugin = AuthPlugin {
    profile: Profile::Classic,
};

impl AuthPlugin {
    pub const fn local() -> Self {
        Self {
            profile: Profile::Local,
        }
    }

    pub const fn managed() -> Self {
        Self {
            profile: Profile::Managed,
        }
    }

    /// Только сеансы, профили и управление учётными записями. Способы входа выбирает продукт.
    pub const fn core() -> Self {
        Self {
            profile: Profile::Core,
        }
    }

    fn managed_sessions(&self) -> bool {
        matches!(self.profile, Profile::Managed | Profile::Core)
    }
}

#[async_trait::async_trait]
impl Plugin for AuthPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "auth",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            name: "Аутентификация и учётные записи",
            // Зависимостей от других плагинов нет: оповещение администраторов
            // о запросе сброса пароля идёт СОБЫТИЕМ через шину, а кто и как его
            // покажет — дело плагина уведомлений.
            deps: &[],
            default_enabled: true,
            requires: &[
                Storage::NAME,
                <dyn svod_kernel::domain::repository::SettingsRepo as Port>::NAME,
            ],
            provides: match self.profile {
                Profile::Core => CORE_PORTS,
                Profile::Managed => MANAGED_PORTS,
                _ => BASE_PORTS,
            },
            features: &[],
        }
    }

    fn configure(&self, platform: &AppState, settings: &svod_kernel::domain::settings::Settings) {
        if self.profile == Profile::Classic {
            oidc::configure(settings);
        }
        // Состояние первичной настройки (экран First Setup) собирает сам вход:
        // это его экран. Раньше десять флагов для него заполняла оболочка —
        // то есть знала и про силу секрета, и про наличие ЕЛК, и про MDM.
        let i = platform.install();
        let oidc = (self.profile == Profile::Classic || platform.get::<OidcPlugin>().is_some())
            && settings.oidc_configured();
        let local_login = (self.profile != Profile::Core
            || platform.get::<providers::PasswordLogin>().is_some())
            && handlers::local_login_enabled();
        let admin_access = oidc || crate::handlers::has_bootstrap_admin() || i.demo_data;
        crate::setup::init(crate::setup::SetupFlags {
            database: i.database,
            strong_auth_secret: crate::handlers::strong_secret(
                platform
                    .get::<dyn svod_kernel::session::Session>()
                    .as_deref(),
            ),
            oidc,
            demo_data: i.demo_data,
            cors_locked: i.cors_locked,
            prod_mode: i.prod_mode,
            admin_access,
            mdm: settings.mdm_configured(),
            esb: settings.esb_configured(),
            local_login,
        });
        if !local_login && !oidc {
            tracing::warn!("No interactive login method is configured");
        }
    }

    /// Свои таблицы учёток — свои реализации портов.
    /// Свои переменные окружения плагин читает сам (секрет сессий, стартовый
    /// админ, режимы входа) — вместе со своими таблицами.
    async fn provide_ports(
        &self,
        platform: &mut svod_kernel::platform::Platform,
    ) -> anyhow::Result<()> {
        let storage = platform.require::<Storage>();
        // Механизм сессии — служба приложения: секрет читает плагин входа (он
        // владеет входом), а разбирает cookie ядро. Раньше секрет лежал в
        // глобальном `OnceLock`, общем на процесс.
        let geo = tokio::task::spawn_blocking(geoip::GeoIp::from_env).await??;
        platform.provide(Arc::new(geo));
        let session = Arc::new(handlers::init_profile(
            platform.install(),
            platform.get::<svod_kernel::authz::RoleModel>().as_deref(),
            self.profile != Profile::Classic,
        )?);
        platform.provide::<dyn svod_kernel::session::Session>(session.clone());
        platform.provide(session);
        accounts::provide(&storage, platform);
        if self.managed_sessions() {
            sessions::install(platform, &storage)?;
        }
        match self.profile {
            Profile::Classic => {
                providers::install_tokens(platform, false)?;
                oidc::provide(platform);
            }
            Profile::Managed => {
                providers::install_password(platform).await?;
                platform.provide(Arc::new(TotpPlugin));
            }
            Profile::Core => {
                platform.provide(Arc::new(providers::Core));
            }
            Profile::Local => {}
        }

        Ok(())
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        use utoipa::OpenApi;
        if self.profile == Profile::Classic {
            return Some(openapi::PluginApi::openapi());
        }
        let mut doc = openapi::CoreApi::openapi();
        if self.managed_sessions() {
            doc.merge(sessions::ManagedApi::openapi());
        }
        if self.profile != Profile::Core {
            doc.merge(openapi::password(self.managed_sessions()));
            doc.merge(openapi::TotpApi::openapi());
        }
        Some(doc)
    }

    /// Свои таблицы плагин привозит с собой.
    fn migrations(&self) -> &'static [svod_kernel::migrations::Migration] {
        if self.managed_sessions() {
            &schema_sql::MANAGED
        } else {
            schema_sql::MIGRATIONS
        }
    }

    fn routes(&self) -> axum::Router<AppState> {
        let mut router = axum::Router::new()
            .route("/me", get(handlers::me_with_session))
            .route("/me/avatar", put(handlers::set_my_avatar))
            .route("/me/timezone", put(handlers::set_my_timezone))
            .route("/roles", get(handlers::roles))
            .route("/users", get(handlers::users))
            .route("/users/{username}", get(handlers::user_profile))
            .route("/admin/users", get(user_admin::list_users))
            .route(
                "/admin/users/{id}",
                axum::routing::patch(user_admin::update_user).delete(user_admin::delete_user),
            )
            .route("/admin/users/{id}/logins", get(user_admin::user_logins))
            .route("/setup/state", get(setup::state))
            .route("/setup/status", get(setup::status))
            .route("/setup/complete", post(setup::complete));
        if self.managed_sessions() {
            router = router.merge(sessions::routes());
        } else {
            router = router.route("/auth/logout", post(handlers::logout));
        }
        if self.profile == Profile::Core {
            return router.route("/auth/providers", get(providers::available));
        }
        router = router
            .route("/auth/providers", get(oidc::providers))
            .merge(providers::password_routes(self.managed_sessions()))
            .merge(providers::totp_routes(self.managed_sessions()));
        if self.profile == Profile::Classic {
            router = router
                .merge(oidc::routes(false))
                .merge(ApiTokenPlugin.routes())
                .merge(OAuthPlugin.routes());
        }
        router
    }
}

/// Конфиг OIDC-клиента из эффективных настроек. None — issuer не задан.
/// Строится ЗДЕСЬ: форму настроек ЕЛК знает плагин входа, а не оболочка.
pub fn oidc_config(s: &svod_kernel::domain::settings::Settings) -> Option<OidcConfig> {
    if !s.oidc_configured() {
        return None;
    }
    Some(OidcConfig {
        issuer: s.oidc_issuer.trim().to_string(),
        client_id: or_default(&s.oidc_client_id, "airegistry-api"),
        client_secret: if s.oidc_client_secret.is_empty() {
            "airegistry-oidc-secret".into()
        } else {
            s.oidc_client_secret.clone()
        },
        redirect_uri: or_default(
            &s.oidc_redirect_uri,
            "http://localhost:8080/api/v1/auth/oidc/callback",
        ),
        post_login_url: or_default(&s.oidc_post_login_url, "http://localhost:5173/catalog"),
    })
}

/// Значение или подстановка, если пусто.
fn or_default(v: &str, default: &str) -> String {
    let t = v.trim();
    if t.is_empty() {
        default.to_string()
    } else {
        t.to_string()
    }
}
