//! Сессия на JWT: реализация порта `Session` ядра.
//!
//! Формат токена — знание плагина входа: он его выдаёт при входе и он же
//! разбирает. Ядро описывает лишь, кто такой пользователь и как достать его из
//! запроса.
use crate::geoip::SessionLocation;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Mutex};
use uuid::Uuid;

use svod_kernel::domain::access::{AuthUser, Role};

#[derive(Serialize, Deserialize)]
struct Claims {
    /// Стабильный идентификатор актора. `serde(default)` — старые токены без
    /// клейма остаются валидными (фолбэк на `sub` при декоде).
    #[serde(default)]
    uid: String,
    sub: String,
    name: String,
    role: String,
    exp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jti: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    location: Option<SessionLocation>,
}

pub struct JwtSession {
    secret: String,
    active: Option<Mutex<HashMap<Uuid, (u64, String)>>>,
}

svod_kernel::port!(JwtSession, "JwtSession");

impl JwtSession {
    pub fn new(secret: impl Into<String>) -> Self {
        JwtSession {
            secret: secret.into(),
            active: None,
        }
    }

    pub(crate) fn process_local(mut self) -> Self {
        self.active = Some(Mutex::default());
        self
    }

    /// Секрет подписи — для продуктовых токенов на том же ключе (например,
    /// промежуточный pre-2FA токен). Основная сессия кодируется `encode`.
    pub fn signing_secret(&self) -> &str {
        &self.secret
    }

    /// Совпадает ли секрет с переданным (проверка «секрет не дефолтный» для
    /// экрана первичной настройки — само значение наружу не отдаём).
    pub fn is_dev_secret(&self, dev: &str) -> bool {
        self.secret == dev
    }

    /// Подписать сессионный токен для личности. `uid` — стабильный идентификатор
    /// актора, `sub` — логин.
    pub fn encode(&self, uid: &str, sub: &str, name: &str, role: Role) -> String {
        self.issue(uid, sub, name, role, None)
            .unwrap_or_else(|error| {
                tracing::error!(%error, "Cannot issue session");
                String::new()
            })
    }

    pub(crate) fn issue(
        &self,
        uid: &str,
        sub: &str,
        name: &str,
        role: Role,
        location: Option<SessionLocation>,
    ) -> anyhow::Result<String> {
        let now = jsonwebtoken::get_current_timestamp();
        let claims = Claims {
            uid: uid.to_string(),
            sub: sub.to_string(),
            name: name.to_string(),
            role: role.key().to_string(),
            exp: now + 12 * 3600,
            jti: self.active.as_ref().map(|_| Uuid::new_v4()),
            location,
        };
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.secret.as_bytes()),
        )?;
        if let (Some(active), Some(id)) = (&self.active, claims.jti) {
            let mut active = active
                .lock()
                .map_err(|_| anyhow::anyhow!("Session store unavailable"))?;
            active.retain(|_, (exp, _)| *exp > now);
            active.insert(id, (claims.exp, claims.uid));
        }
        Ok(token)
    }

    fn claims(&self, token: &str) -> Option<Claims> {
        let claims = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &Validation::default(),
        )
        .ok()?
        .claims;
        if claims.role == crate::handlers::PRE2FA_ROLE {
            return None;
        }
        if let Some(active) = &self.active {
            let expires = active.lock().ok()?.get(&claims.jti?)?.0;
            if expires <= jsonwebtoken::get_current_timestamp() {
                return None;
            }
        }
        Some(claims)
    }

    pub(crate) fn location(&self, token: &str, uid: &str) -> Option<SessionLocation> {
        let claims = self.claims(token)?;
        if claims.uid != uid {
            return None;
        }
        claims.location
    }

    pub(crate) fn revoke_user(&self, id: Uuid) {
        if let Some(active) = &self.active
            && let Ok(mut active) = active.lock()
        {
            let uid = id.to_string();
            active.retain(|_, (_, owner)| *owner != uid);
        }
    }

    pub(crate) fn revoke(&self, token: &str) {
        if let Some(active) = &self.active
            && let Some(id) = self.claims(token).and_then(|claims| claims.jti)
            && let Ok(mut active) = active.lock()
        {
            active.remove(&id);
        }
    }

    /// Разобрать cookie-токен в личность. `model` — модель ролей приложения:
    /// она попадает в личность, чтобы проверки прав не спрашивали её у процесса.
    pub fn decode(
        &self,
        token: &str,
        model: Option<std::sync::Arc<svod_kernel::authz::RoleModel>>,
    ) -> Option<AuthUser> {
        let claims = self.claims(token)?;
        // Фолбэк для старых токенов без клейма `uid`: считаем актором логин.
        let uid = if claims.uid.is_empty() {
            claims.sub.clone()
        } else {
            claims.uid
        };
        Some(AuthUser {
            uid,
            sub: claims.sub,
            name: claims.name,
            role: Role::new(claims.role),
            model,
        })
    }
}

#[async_trait::async_trait]
impl svod_kernel::session::Session for JwtSession {
    fn encode(&self, uid: &str, sub: &str, name: &str, role: Role) -> String {
        JwtSession::encode(self, uid, sub, name, role)
    }

    fn decode(
        &self,
        token: &str,
        model: Option<std::sync::Arc<svod_kernel::authz::RoleModel>>,
    ) -> Option<AuthUser> {
        JwtSession::decode(self, token, model)
    }

    fn signing_secret(&self) -> &str {
        JwtSession::signing_secret(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_logout_is_scoped_and_account_changes_revoke_all_sessions() -> anyhow::Result<()> {
        let session = JwtSession::new("test secret").process_local();
        let uid = Uuid::new_v4();
        let login =
            |id: Uuid| session.issue(&id.to_string(), "user", "User", Role::new("member"), None);
        let first = login(uid)?;
        let second = login(uid)?;
        let other = login(Uuid::new_v4())?;
        session.revoke(&first);
        assert!(session.decode(&first, None).is_none());
        assert!(session.decode(&second, None).is_some());
        session.revoke_user(uid);
        assert!(session.decode(&second, None).is_none());
        assert!(session.decode(&other, None).is_some());
        Ok(())
    }

    #[test]
    fn default_profile_keeps_signed_sessions_across_restarts() -> anyhow::Result<()> {
        let session = JwtSession::new("test secret");
        let token = session.issue("uid", "user", "User", Role::new("employee"), None)?;
        let next = JwtSession::new("test secret");
        assert_eq!(
            next.decode(&token, None).map(|user| user.uid).as_deref(),
            Some("uid")
        );
        assert!(next.process_local().decode(&token, None).is_none());
        Ok(())
    }
}
