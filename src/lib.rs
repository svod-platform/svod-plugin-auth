//! PostgreSQL accounts and sessions. The product chooses the sign-in methods.
mod accounts;
pub mod api_token;
mod attempts;
pub mod dto;
pub mod geoip;
pub use geoip::GeoIpPlugin;
pub mod handlers;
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

/// Plugin context: only its OWN ports, not “the entire storage.” Built once from the service
/// registry; handlers receive it through `FromRef`.
#[derive(Clone)]
pub struct AuthCtx {
    pub users: Arc<dyn UserRepo>,
    pub logins: Arc<dyn LoginEventRepo>,
    pub totp_repo: Arc<dyn TotpRepo>,
    pub registration: Arc<dyn RegistrationRepo>,
    pub grants: Arc<dyn OidcGrantRepo>,
    pub api_tokens: Arc<dyn ApiTokenRepo>,
    /// Platform settings—the core’s universal port (needed by the setup wizard).
    pub settings: Arc<dyn SettingsRepo>,
    pub session: Arc<dyn svod_kernel::session::Session>,
    /// Application state: sign-in uses platform seams (transferring authorship when a login
    /// changes, checking whether objects exist for the setup screen). These are service registry
    /// services, not global providers.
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

pub use handlers::local_login_enabled;
pub use oidc::OidcConfig;

/// Authentication and accounts plugin.
pub struct AuthPlugin {
    _private: (),
}

const CORE_PORTS: &[&str] = &[
    <dyn svod_kernel::session::Session>::NAME,
    <dyn svod_kernel::session::SessionLayer>::NAME,
    <dyn svod_kernel::directory::Directory>::NAME,
    <dyn store::UserRepo>::NAME,
    <dyn store::LoginEventRepo>::NAME,
    <dyn store::TotpRepo>::NAME,
    <dyn store::RegistrationRepo>::NAME,
    <dyn store::OidcGrantRepo>::NAME,
    <dyn store::ApiTokenRepo>::NAME,
    geoip::TrustedProxies::NAME,
    sessions::Sessions::NAME,
];

impl AuthPlugin {
    pub const fn core() -> Self {
        Self { _private: () }
    }
}

#[async_trait::async_trait]
impl Plugin for AuthPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "auth",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            name: "Authentication and accounts",
            // No dependencies on other plugins: admin notifications about a password reset request
            // are sent as an EVENT through the bus; the notifications plugin decides who sees it
            // and how.
            deps: &[],
            default_enabled: true,
            requires: &[
                Storage::NAME,
                <dyn svod_kernel::domain::repository::SettingsRepo as Port>::NAME,
            ],
            provides: CORE_PORTS,
            features: &[],
        }
    }

    fn wire(&self, state: &AppState) {
        user_admin::USER_CREATED.declare(state, || {
            serde_json::json!({
                "type": "object", "required": ["uid"], "additionalProperties": false,
                "properties": {"uid": {"type": "string", "format": "uuid"}}
            })
        });
    }

    fn configure(&self, platform: &AppState, settings: &svod_kernel::domain::settings::Settings) {
        let i = platform.install();
        let oidc = platform.get::<OidcPlugin>().is_some()
            && platform.get::<dyn oidc::ConfigSource>().is_none()
            && settings.oidc_configured();
        let local_login =
            platform.get::<providers::PasswordLogin>().is_some() && handlers::local_login_enabled();
        crate::setup::init(crate::setup::SetupFlags {
            database: i.database,
            strong_auth_secret: !platform
                .require::<dyn svod_kernel::session::Session>()
                .is_dev_secret("dev-insecure-secret-change-me"),
            oidc,
            demo_data: i.demo_data,
            cors_locked: i.cors_locked,
            prod_mode: i.prod_mode,
            admin_access: oidc,
            mdm: settings.mdm_configured(),
            esb: settings.esb_configured(),
            local_login,
        });
        if !local_login && !oidc && platform.get::<dyn oidc::ConfigSource>().is_none() {
            tracing::warn!("No interactive login method is configured");
        }
    }

    async fn provide_ports(
        &self,
        platform: &mut svod_kernel::platform::Platform,
    ) -> anyhow::Result<()> {
        let storage = platform.require::<Storage>();
        platform.provide(Arc::new(geoip::TrustedProxies::from_env()?));
        platform.provide::<dyn svod_kernel::session::Session>(Arc::new(
            sessions::SessionSecret::from_env()?,
        ));
        accounts::provide(&storage, platform);
        sessions::install(platform, &storage)?;

        Ok(())
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        use utoipa::OpenApi;
        let mut doc = openapi::CoreApi::openapi();
        doc.merge(sessions::ManagedApi::openapi());
        Some(doc)
    }

    /// The plugin brings its own tables.
    fn migrations(&self) -> &'static [svod_kernel::migrations::Migration] {
        &schema_sql::MANAGED
    }

    fn routes(&self) -> axum::Router<AppState> {
        axum::Router::new()
            .route("/me", get(handlers::me))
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
            .route("/setup/complete", post(setup::complete))
            .route("/auth/providers", get(providers::available))
            .merge(sessions::routes())
    }
}

/// Build the OIDC client from the effective settings. Incomplete credentials disable the static
/// provider.
pub fn oidc_config(s: &svod_kernel::domain::settings::Settings) -> Option<OidcConfig> {
    if !s.oidc_configured() {
        return None;
    }
    Some(OidcConfig {
        issuer: s.oidc_issuer.trim().to_string(),
        client_id: s.oidc_client_id.trim().to_string(),
        client_secret: s.oidc_client_secret.clone(),
        redirect_uri: or_default(
            &s.oidc_redirect_uri,
            "http://localhost:8080/api/v1/auth/oidc/callback",
        ),
        post_login_url: or_default(&s.oidc_post_login_url, "http://localhost:5173/catalog"),
    })
}

/// Value or fallback if empty.
fn or_default(v: &str, default: &str) -> String {
    let t = v.trim();
    if t.is_empty() {
        default.to_string()
    } else {
        t.to_string()
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn static_oidc_never_invents_client_credentials() -> anyhow::Result<()> {
        let mut settings = svod_kernel::domain::settings::Settings {
            oidc_issuer: "https://id.example/realms/corp".into(),
            ..Default::default()
        };
        assert!(oidc_config(&settings).is_none());
        settings.oidc_client_id = " client ".into();
        settings.oidc_client_secret = " ".into();
        assert!(oidc_config(&settings).is_none());
        settings.oidc_client_secret = "configured secret".into();
        let cfg = oidc_config(&settings).ok_or_else(|| anyhow::anyhow!("missing OIDC config"))?;
        assert_eq!(cfg.client_id, "client");
        assert_eq!(cfg.client_secret, settings.oidc_client_secret);
        Ok(())
    }
}
