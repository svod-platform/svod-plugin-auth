use crate::store::{LocalUser, UserRepo};
use std::sync::Arc;
use svod_kernel::{
    directory::{Directory, DirectoryEntry},
    platform::Platform,
    storage::Storage,
};

pub(crate) fn provide(storage: &Storage, platform: &mut Platform) {
    crate::pg::provide(storage, platform);
    platform.provide::<dyn Directory>(Arc::new(AccountsDirectory {
        users: platform.require::<dyn UserRepo>(),
    }));
}

struct AccountsDirectory {
    users: Arc<dyn UserRepo>,
}

fn entry(user: LocalUser) -> DirectoryEntry {
    DirectoryEntry {
        uid: user.id.to_string(),
        username: user.username,
        name: user.name,
        email: user.email,
        role: user.role,
        avatar_url: user.avatar_url,
        timezone: user.timezone,
    }
}

#[async_trait::async_trait]
impl Directory for AccountsDirectory {
    async fn entries(&self) -> Vec<DirectoryEntry> {
        self.users
            .list_local_users()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|u| u.active)
            .map(entry)
            .collect()
    }

    async fn entry_by_uid(&self, uid: &str) -> Option<DirectoryEntry> {
        self.users
            .find_local_user_by_uid(uid)
            .await
            .ok()?
            .filter(|user| user.active)
            .map(entry)
    }
}
