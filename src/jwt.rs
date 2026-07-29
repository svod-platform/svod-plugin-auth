//! Сессия на JWT: реализация порта `Session` ядра.
//!
//! Формат токена — знание плагина входа: он его выдаёт при входе и он же
//! разбирает. Ядро описывает лишь, кто такой пользователь и как достать его из
//! запроса.
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};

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
}

pub struct JwtSession {
    secret: String,
}

impl JwtSession {
    pub fn new(secret: impl Into<String>) -> Self {
        JwtSession {
            secret: secret.into(),
        }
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
        let claims = Claims {
            uid: uid.to_string(),
            sub: sub.to_string(),
            name: name.to_string(),
            role: role.key().to_string(),
            exp: jsonwebtoken::get_current_timestamp() + 12 * 3600,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.secret.as_bytes()),
        )
        .expect("jwt encode")
    }

    /// Разобрать cookie-токен в личность. `model` — модель ролей приложения:
    /// она попадает в личность, чтобы проверки прав не спрашивали её у процесса.
    pub fn decode(
        &self,
        token: &str,
        model: Option<std::sync::Arc<svod_kernel::authz::RoleModel>>,
    ) -> Option<AuthUser> {
        let data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &Validation::default(),
        )
        .ok()?;
        // Фолбэк для старых токенов без клейма `uid`: считаем актором логин.
        let uid = if data.claims.uid.is_empty() {
            data.claims.sub.clone()
        } else {
            data.claims.uid
        };
        Some(AuthUser {
            uid,
            sub: data.claims.sub,
            name: data.claims.name,
            role: Role::new(data.claims.role),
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
