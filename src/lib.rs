//! Плагин «Аутентификация» — способы получить сессию и управление учётками (фаза 5).
//!
//! Вносит: локальный вход и двухфакторность (TOTP), ЕЛК/OIDC, токены регистрации
//! и восстановление пароля, журнал входов, админку пользователей и выдачи ролей,
//! мастер первичной настройки.
//!
//! **Что НЕ здесь и почему.** Проверка сессии — экстрактор `CurrentUser` и разбор
//! JWT-cookie — живёт в ЯДРЕ (`svod_kernel::session`). Её дёргает каждый
//! хендлер каталога и любого другого плагина, поэтому она обязана работать
//! независимо от включённости этого плагина: выключение «способов войти» не должно
//! ронять уже выданные сессии и всё приложение.
pub mod api_token;
pub mod dto;
pub mod handlers;
mod jwt;
mod oauth;
pub mod oidc;
pub mod openapi;
pub mod pg;
mod schema_sql;
pub mod setup;
pub mod store;
pub mod totp;
pub mod user_admin;

use axum::routing::{delete, get, post, put};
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
pub struct AuthPlugin;

#[async_trait::async_trait]
impl Plugin for AuthPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "auth",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.3",
            name: "Аутентификация и учётные записи",
            // Зависимостей от других плагинов нет: оповещение администраторов
            // о запросе сброса пароля идёт СОБЫТИЕМ через шину, а кто и как его
            // покажет — дело плагина уведомлений.
            deps: &[],
            default_enabled: true,
            requires: &[
                Storage::NAME,
                <dyn store::UserRepo as Port>::NAME,
                <dyn store::LoginEventRepo as Port>::NAME,
                <dyn store::TotpRepo as Port>::NAME,
                <dyn store::RegistrationRepo as Port>::NAME,
                <dyn store::OidcGrantRepo as Port>::NAME,
                <dyn svod_kernel::domain::repository::SettingsRepo as Port>::NAME,
            ],
            provides: &[],
            features: &[],
        }
    }

    fn configure(&self, platform: &AppState, settings: &svod_kernel::domain::settings::Settings) {
        self.apply(settings);
        // Состояние первичной настройки (экран First Setup) собирает сам вход:
        // это его экран. Раньше десять флагов для него заполняла оболочка —
        // то есть знала и про силу секрета, и про наличие ЕЛК, и про MDM.
        let i = platform.install();
        let admin_access =
            settings.oidc_configured() || crate::handlers::has_bootstrap_admin() || i.demo_data;
        crate::setup::init(crate::setup::SetupFlags {
            database: i.database,
            strong_auth_secret: crate::handlers::strong_secret(
                platform
                    .get::<dyn svod_kernel::session::Session>()
                    .as_deref(),
            ),
            oidc: settings.oidc_configured(),
            demo_data: i.demo_data,
            cors_locked: i.cors_locked,
            prod_mode: i.prod_mode,
            admin_access,
            mdm: settings.mdm_configured(),
            esb: settings.esb_configured(),
            local_login: crate::handlers::local_login_enabled(),
        });
        if !crate::handlers::local_login_enabled() && !settings.oidc_configured() {
            tracing::warn!("DISABLE_LOCAL_LOGIN set but OIDC is off — no login method available!");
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
        let session = crate::handlers::init_from_env(
            platform.install(),
            platform.get::<svod_kernel::authz::RoleModel>().as_deref(),
        )?;
        platform.provide::<dyn svod_kernel::session::Session>(std::sync::Arc::new(session));
        pg::provide(&storage, platform);
        // Резолвер API-токенов для ядра: экстрактор `CurrentUser` принимает
        // `Authorization: Bearer mytask_…`, когда есть эта служба.
        platform.provide::<dyn svod_kernel::session::ApiTokenResolver>(std::sync::Arc::new(
            api_token::TokenResolver {
                repo: platform.require::<dyn store::ApiTokenRepo>(),
                users: platform.require::<dyn store::UserRepo>(),
            },
        ));
        // Справочник людей платформы закрывает плагин учёток: встроенные
        // аккаунты ∪ активные локальные пользователи из БД. Источник кладём в
        // реестр рядом со своими портами — раньше он лежал в глобальном
        // провайдере, и второе приложение перетирало справочник первого.
        // Резолвер Bearer-токенов провайдера входа: под ним в API ходят внешние
        // клиенты OAuth (ChatGPT и подобные) — каждый под своей учёткой, а не
        // под общим API-токеном администратора.
        platform.provide::<dyn svod_kernel::session::OidcTokenResolver>(std::sync::Arc::new(
            oidc::BearerResolver {
                users: platform.require::<dyn store::UserRepo>(),
            },
        ));
        platform.provide::<dyn svod_kernel::directory::Directory>(std::sync::Arc::new(
            AccountsDirectory {
                users: platform.require::<dyn store::UserRepo>(),
            },
        ));

        Ok(())
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        Some(<openapi::PluginApi as utoipa::OpenApi>::openapi())
    }

    /// Свои таблицы плагин привозит с собой.
    fn migrations(&self) -> &'static [svod_kernel::migrations::Migration] {
        schema_sql::MIGRATIONS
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
            .route("/me/avatar", put(handlers::set_my_avatar))
            .route("/me/timezone", put(handlers::set_my_timezone))
            .route("/roles", get(handlers::roles))
            .route("/users", get(handlers::users))
            .route("/users/{username}", get(handlers::user_profile))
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
            // API-токены (mytask_*) для агентов/интеграций.
            .route("/tokens", get(api_token::list).post(api_token::create))
            .route("/tokens/{id}", delete(api_token::revoke))
            .route("/tokens/{id}/rotate", post(api_token::rotate))
            // Вход внешнего приложения ИИ-помощника (OAuth code + PKCE).
            .merge(oauth::routes())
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

impl AuthPlugin {
    /// Применить настройки: пересобрать клиента ЕЛК. Секрет подписи и признак
    /// авто-перехода приходят из окружения — они относятся к запуску, а не к
    /// редактируемым настройкам.
    fn apply(&self, s: &svod_kernel::domain::settings::Settings) {
        let cfg = oidc_config(s);
        let secret = std::env::var("AUTH_SECRET").unwrap_or_default();
        let auto = std::env::var("DISABLE_OIDC_AUTO_REDIRECT")
            .map(|v| !matches!(v.trim(), "1" | "true" | "yes" | "on"))
            .unwrap_or(true);
        tokio::spawn(async move {
            oidc::init(cfg, secret, auto).await;
        });
    }
}

/// Справочник людей поверх учётных записей: встроенные аккаунты ∪ активные
/// локальные пользователи.
struct AccountsDirectory {
    users: std::sync::Arc<dyn store::UserRepo>,
}

#[async_trait::async_trait]
impl svod_kernel::directory::Directory for AccountsDirectory {
    async fn entries(&self) -> Vec<svod_kernel::directory::DirectoryEntry> {
        use svod_kernel::directory::DirectoryEntry;
        let mut out = directory_entries();
        if let Ok(local) = self.users.list_local_users().await {
            out.extend(
                local
                    .into_iter()
                    .filter(|u| u.active)
                    .map(|u| DirectoryEntry {
                        // Стабильный uid локальной учётки = её id (совпадает с uid,
                        // выданным в сессию при локальном входе).
                        uid: u.id.to_string(),
                        username: u.username,
                        name: u.name,
                        email: u.email,
                        role: u.role,
                        avatar_url: u.avatar_url,
                        timezone: u.timezone,
                    }),
            );
        }
        out
    }
}
