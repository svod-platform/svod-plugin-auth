//! Static sign-in methods for `AuthPlugin::core()`.
use crate::{
    PasswordPolicy, api_token, attempts::Attempts, handlers, oauth, oidc, openapi, sessions, store,
    user_admin,
};
use anyhow::Context;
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
        requires: &[sessions::Sessions::NAME],
        features: &[],
    }
}

#[utoipa::path(get, path = "/api/v1/auth/providers", tag = "auth",
    responses((status = 200, body = oidc::AuthProviders)))]
pub(crate) async fn available(State(state): State<AppState>) -> Json<oidc::AuthProviders> {
    let oidc = oidc::interactive_enabled(&state).await;
    let csrf = state
        .get::<dyn svod_kernel::session::SessionLayer>()
        .and_then(|layer| {
            let (cookie, header) = layer.csrf_transport()?;
            Some(oidc::CsrfTransport {
                cookie: cookie.to_owned(),
                header: header.to_owned(),
            })
        });
    Json(oidc::AuthProviders {
        oidc,
        local_login: state.get::<PasswordLogin>().is_some() && handlers::local_login_enabled(),
        oidc_auto_redirect: oidc && oidc::auto_redirect_enabled(&state),
        oidc_logout_post: true,
        credentials_change_ends_session: true,
        csrf,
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

fn password_routes() -> Router<AppState> {
    sessions::password_routes()
        .route("/auth/forgot-password", post(handlers::forgot_password))
        .route(
            "/auth/register/{token}",
            get(handlers::register_info).post(handlers::register),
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
            "Local password sign-in",
            &[AUTH],
            &[PasswordLogin::NAME, PasswordPolicy::NAME, Attempts::NAME],
        )
    }
    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        install_password(platform).await
    }
    fn routes(&self) -> Router<AppState> {
        password_routes()
    }
    fn openapi(&self) -> Option<Document> {
        Some(openapi::PasswordApi::openapi())
    }
}

fn totp_routes() -> Router<AppState> {
    sessions::totp_routes()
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
            "TOTP and backup codes",
            &[PASSWORD],
            &[Self::NAME],
        )
    }
    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        platform.provide(Arc::new(Self));
        Ok(())
    }
    fn routes(&self) -> Router<AppState> {
        totp_routes()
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
            &[
                Self::NAME,
                oidc::Client::NAME,
                <dyn OidcTokenResolver>::NAME,
            ],
        )
    }
    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        let sessions = platform
            .get::<sessions::Sessions>()
            .context("OIDC requires managed sessions")?;
        let secret = platform.require::<dyn svod_kernel::session::Session>();
        let client = Arc::new(oidc::Client::new(secret.signing_secret().to_owned()));
        platform.provide::<dyn OidcTokenResolver>(Arc::new(oidc::managed::Resolver(
            sessions,
            client.clone(),
        )));
        platform.provide(client);
        platform.provide(Arc::new(Self));
        Ok(())
    }
    fn wire(&self, state: &AppState) {
        state.require::<oidc::Client>().bind(state);
    }
    fn configure(&self, state: &AppState, settings: &Settings) {
        if state.get::<dyn oidc::ConfigSource>().is_none() {
            oidc::managed::configure(state, settings);
        }
    }
    fn routes(&self) -> Router<AppState> {
        oidc::routes()
    }
    fn migrations(&self) -> &'static [svod_kernel::migrations::Migration] {
        oidc::managed::MIGRATIONS
    }
    fn openapi(&self) -> Option<Document> {
        Some(openapi::OidcApi::openapi())
    }
}

#[async_trait::async_trait]
impl Plugin for ApiTokenPlugin {
    fn manifest(&self) -> PluginManifest {
        method(
            TOKENS.id,
            "Personal API tokens",
            &[AUTH],
            &[<dyn ApiTokenResolver>::NAME],
        )
    }
    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        platform.provide::<dyn ApiTokenResolver>(Arc::new(api_token::TokenResolver {
            repo: platform.require::<dyn store::ApiTokenRepo>(),
            users: platform.require::<dyn store::UserRepo>(),
        }));
        Ok(())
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
        method("auth-oauth", "OAuth 2.0 with PKCE", &[TOKENS], &[])
    }
    fn routes(&self) -> Router<AppState> {
        oauth::routes()
    }
    fn openapi(&self) -> Option<Document> {
        Some(oauth::OAuthApi::openapi())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use svod_kernel::session::SessionLayer;

    struct CustomCsrf;

    impl SessionLayer for CustomCsrf {
        fn wrap(&self, app: Router, _: &AppState) -> Router {
            app
        }

        fn csrf_transport(&self) -> Option<(&str, &str)> {
            Some(("product_csrf", "x-product-csrf"))
        }
    }

    #[tokio::test]
    async fn providers_advertise_the_installed_csrf_transport() -> anyhow::Result<()> {
        let mut platform = Platform::new();
        platform.provide::<dyn SessionLayer>(Arc::new(CustomCsrf));
        let Json(providers) = available(State(Arc::new(platform))).await;
        let json = serde_json::to_value(providers)?;
        assert_eq!(
            json["csrf"],
            serde_json::json!({"cookie": "product_csrf", "header": "x-product-csrf"})
        );
        assert_eq!(json["oidcLogoutPost"], true);
        assert_eq!(json["credentialsChangeEndsSession"], true);
        Ok(())
    }
}
