//! Профиль без HTTP-входа и внешних провайдеров. Продукт сам предоставляет Session.
mod accounts;
pub mod pg;
mod schema_sql;
pub mod store;

use svod_kernel::{
    AppState,
    directory::Directory,
    migrations::Migration,
    platform::{Platform, Port},
    plugin::{Plugin, PluginManifest},
    storage::Storage,
};

pub struct AccountStore;

#[async_trait::async_trait]
impl Plugin for AccountStore {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "auth",
            name: "Учётные записи",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            default_enabled: true,
            deps: &[],
            requires: &[Storage::NAME],
            provides: &[
                <dyn store::UserRepo>::NAME,
                <dyn store::TotpRepo>::NAME,
                <dyn Directory>::NAME,
            ],
            features: &[],
        }
    }

    fn migrations(&self) -> &'static [Migration] {
        schema_sql::MIGRATIONS
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        let storage = platform
            .get::<Storage>()
            .ok_or_else(|| anyhow::anyhow!("auth requires storage"))?;
        accounts::provide(&storage, platform, Vec::new);
        Ok(())
    }

    fn routes(&self) -> axum::Router<AppState> {
        axum::Router::new()
    }
}
