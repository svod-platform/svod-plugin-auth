use crate::store::UserRepo;
use std::sync::Arc;
use svod_kernel::{
    directory::{Directory, DirectoryEntry},
    platform::Platform,
    storage::Storage,
};

pub(crate) fn provide(
    storage: &Storage,
    platform: &mut Platform,
    builtins: fn() -> Vec<DirectoryEntry>,
) {
    crate::pg::provide(storage, platform);
    platform.provide::<dyn Directory>(Arc::new(AccountsDirectory {
        users: platform.require::<dyn UserRepo>(),
        builtins,
    }));
}

struct AccountsDirectory {
    users: Arc<dyn UserRepo>,
    builtins: fn() -> Vec<DirectoryEntry>,
}

#[async_trait::async_trait]
impl Directory for AccountsDirectory {
    async fn entries(&self) -> Vec<DirectoryEntry> {
        let mut out = (self.builtins)();
        if let Ok(local) = self.users.list_local_users().await {
            out.extend(
                local
                    .into_iter()
                    .filter(|u| u.active)
                    .map(|u| DirectoryEntry {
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
