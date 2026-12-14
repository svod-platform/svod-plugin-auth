//! Статические способы входа для `AuthPlugin::core()`.
use crate::{
    PasswordPolicy, api_token, attempts::Attempts, handlers, oauth, oidc, openapi, sessions, store,
    user_admin,
};
use anyhow::{Context, ensure};
use axum::{
    Json, Router,
    extract::State,
    routing::{delete, get, post},
};
use std::sync::Arc;
use svod_kernel::{
    AppState,
    domain::settings::Settings,
    platform::{Platform, Port},
    plugin::{Plugin, PluginDep, PluginManifest},
    session::{ApiTokenResolver, OidcTokenResolver},
};
use utoipa::{OpenApi, openapi::OpenApi as Document};

pub(crate) struct Core;
svod_kernel::port!(Core, "ModularAuth");
pub(crate) struct PasswordLogin {
    pub dummy_hash: String,
}
svod_kernel::port!(PasswordLogin, "PasswordLogin");

pub struct PasswordPlugin;
pub struct TotpPlugin;
pub struct OidcPlugin;
pub struct ApiTokenPlugin;
pub struct OAuthPlugin;
svod_kernel::port!(TotpPlugin, "TotpLogin");
svod_kernel::port!(OidcPlugin, "OidcLogin");

const AUTH: PluginDep = PluginDep {
    id: "auth",
    version: "0.5",
};
const PASSWORD: PluginDep = PluginDep {
    id: "auth-password",
    version: "0.5",
};
const TOKENS: PluginDep = PluginDep {
    id: "auth-api-token",
    version: "0.5",
};

fn method(
    id: &'static str,
    name: &'static str,
    deps: &'static [PluginDep],
    provides: &'static [&'static str],
) -> PluginManifest {
    PluginManifest {
        id,
        name,
        deps,
        provides,
        version: env!("CARGO_PKG_VERSION"),
        kernel: "0.4",
        default_enabled: true,
        requires: &[Core::NAME, sessions::Sessions::NAME],
        features: &[],
    }
}

fn require_core(platform: &Platform) -> anyhow::Result<()> {
    ensure!(
        platform.get::<Core>().is_some(),
        "Register AuthPlugin::core() before individual authentication methods; bundled profiles already include their methods"
    );
    Ok(())
}

pub(crate) async fn available(State(state): State<AppState>) -> Json<oidc::AuthProviders> {
    let oidc = state.get::<OidcPlugin>().is_some() && oidc::enabled();
    Json(oidc::AuthProviders {
        oidc,
        local_login: state.get::<PasswordLogin>().is_some() && handlers::local_login_enabled(),
        oidc_auto_redirect: oidc && oidc::auto_redirect_enabled(),
    })
}

pub(crate) async fn install_password(platform: &mut Platform) -> anyhow::Result<()> {
    let sessions = platform
        .get::<sessions::Sessions>()
        .context("Password login requires managed sessions")?;
    let policy = PasswordPolicy::from_env()?;
    let attempts = Attempts::from_env(sessions.pool.clone())?;
    let dummy_hash = tokio::task::spawn_blocking(|| {
        password_auth::generate_hash(uuid::Uuid::new_v4().as_bytes())
    })
    .await?;
    platform.provide(Arc::new(policy));
    platform.provide(Arc::new(attempts));
    platform.provide(Arc::new(PasswordLogin { dummy_hash }));
    Ok(())
}

pub(crate) fn password_routes(managed: bool) -> Router<AppState> {
    let login = if managed {
        sessions::password_routes()
    } else {
        Router::new().route("/auth/login", post(handlers::login))
    };
    login
        .route("/auth/forgot-password", post(handlers::forgot_password))
        .route(
            "/auth/register/{token}",
            get(handlers::register_info).post(handlers::register_with_meta),
        )
        .route("/admin/users", post(user_admin::create_user))
        .route("/admin/users/{id}/password", post(user_admin::set_password))
        .route(
            "/admin/registration-tokens",
            get(user_admin::list_tokens).post(user_admin::create_token),
        )
        .route(
            "/admin/registration-tokens/{id}",
            delete(user_admin::delete_token),
        )
}

#[async_trait::async_trait]
impl Plugin for PasswordPlugin {
    fn manifest(&self) -> PluginManifest {
        method(
            PASSWORD.id,
            "Локальный вход по паролю",
            &[AUTH],
            &[PasswordLogin::NAME, PasswordPolicy::NAME, Attempts::NAME],
        )
    }
    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        require_core(platform)?;
        install_password(platform).await
    }
    fn routes(&self) -> Router<AppState> {
        password_routes(true)
    }
    fn openapi(&self) -> Option<Document> {
        Some(openapi::password(true))
    }
}

pub(crate) fn totp_routes(managed: bool) -> Router<AppState> {
    let login = if managed {
        sessions::totp_routes()
    } else {
        Router::new()
            .route("/auth/login/totp", post(handlers::login_totp))
            .route("/auth/totp/enable", post(handlers::totp_enable))
            .route("/auth/totp/disable", post(handlers::totp_disable))
    };
    login
        .route("/auth/totp/status", get(handlers::totp_status))
        .route("/auth/totp/setup", post(handlers::totp_setup))
        .route(
            "/admin/users/{id}/totp-reset",
            post(user_admin::reset_user_totp),
        )
}

#[async_trait::async_trait]
impl Plugin for TotpPlugin {
    fn manifest(&self) -> PluginManifest {
        method(
            "auth-totp",
            "TOTP и резервные коды",
            &[PASSWORD],
            &[Self::NAME],
        )
    }
    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        require_core(platform)?;
        platform.provide(Arc::new(Self));
        Ok(())
    }
    fn routes(&self) -> Router<AppState> {
        totp_routes(true)
    }
    fn openapi(&self) -> Option<Document> {
        Some(openapi::TotpApi::openapi())
    }
}

#[async_trait::async_trait]
impl Plugin for OidcPlugin {
    fn manifest(&self) -> PluginManifest {
        method(
            "auth-oidc",
            "OpenID Connect",
            &[AUTH],
            &[Self::NAME, <dyn OidcTokenResolver>::NAME],
        )
    }
    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        require_core(platform)?;
        let sessions = platform
            .get::<sessions::Sessions>()
            .context("OIDC requires managed sessions")?;
        platform.provide::<dyn OidcTokenResolver>(Arc::new(oidc::managed::Resolver(sessions)));
        platform.provide(Arc::new(Self));
        Ok(())
    }
    fn configure(&self, state: &AppState, settings: &Settings) {
        oidc::managed::configure(state, settings);
    }
    fn routes(&self) -> Router<AppState> {
        oidc::routes(true)
    }
    fn migrations(&self) -> &'static [svod_kernel::migrations::Migration] {
        oidc::managed::MIGRATIONS
    }
    fn openapi(&self) -> Option<Document> {
        Some(openapi::oidc(true))
    }
}

pub(crate) fn install_tokens(platform: &mut Platform, managed: bool) -> anyhow::Result<()> {
    let resolver = api_token::TokenResolver {
        repo: platform
            .get::<dyn store::ApiTokenRepo>()
            .context("Missing API token repository")?,
        users: platform
            .get::<dyn store::UserRepo>()
            .context("Missing user repository")?,
    };
    let resolver: Arc<dyn ApiTokenResolver> = if managed {
        Arc::new(api_token::ManagedResolver(resolver))
    } else {
        Arc::new(resolver)
    };
    platform.provide::<dyn ApiTokenResolver>(resolver);
    Ok(())
}

#[async_trait::async_trait]
impl Plugin for ApiTokenPlugin {
    fn manifest(&self) -> PluginManifest {
        method(
            TOKENS.id,
            "Персональные API-токены",
            &[AUTH],
            &[<dyn ApiTokenResolver>::NAME],
        )
    }
    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        require_core(platform)?;
        install_tokens(platform, true)
    }
    fn routes(&self) -> Router<AppState> {
        Router::new()
            .route("/tokens", get(api_token::list).post(api_token::create))
            .route("/tokens/{id}", delete(api_token::revoke))
            .route("/tokens/{id}/rotate", post(api_token::rotate))
    }
    fn openapi(&self) -> Option<Document> {
        Some(openapi::TokenApi::openapi())
    }
}

impl Plugin for OAuthPlugin {
    fn manifest(&self) -> PluginManifest {
        method("auth-oauth", "OAuth 2.0 с PKCE", &[TOKENS], &[])
    }
    fn routes(&self) -> Router<AppState> {
        oauth::routes()
    }
    fn openapi(&self) -> Option<Document> {
        Some(oauth::OAuthApi::openapi())
    }
}
