//! DTO плагина аутентификации (utoipa-схемы): учётки, токены регистрации,
//! выдача ролей ЕЛК, журнал входов, восстановление пароля.
use serde::{Deserialize, Serialize};
use svod_kernel::datetime::utc_rfc3339;
use utoipa::ToSchema;
use uuid::Uuid;

/// Ссылка регистрации для админки.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationTokenView {
    pub id: Uuid,
    pub token: String,
    pub role: String,
    pub note: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub created_by: String,
    /// active / used / expired
    pub status: String,
    pub used_by: Option<String>,
}

/// Создание ссылки регистрации (роль + необязательная заметка + срок в днях).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateTokenRequest {
    pub role: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Срок действия в днях (по умолчанию 7).
    #[serde(default)]
    pub expires_days: Option<i64>,
}

/// Предназначенная роль ЕЛК для админки («логин → роль»).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcRoleGrantView {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub note: Option<String>,
    /// pending / applied
    pub status: String,
    pub applied_at: Option<String>,
    pub created_at: String,
    pub created_by: String,
}

/// Создание предназначенной роли ЕЛК (логин + роль + необязательная заметка).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateOidcRoleGrantRequest {
    pub username: String,
    pub role: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// Проверка ссылки регистрации (публично) — что показать на странице.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterInfo {
    pub role: String,
    pub expires_at: String,
}

/// Регистрация по ссылке (публично): пользователь задаёт логин/имя/пароль.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterRequest {
    pub username: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub password: String,
}

/// Заявка на сброс пароля (пользователь вводит свою почту).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForgotPasswordRequest {
    pub email: String,
}

/// Локальный пользователь для админки (без хэша пароля).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LocalUserView {
    pub id: Uuid,
    pub username: String,
    pub name: String,
    pub email: Option<String>,
    pub role: String,
    pub active: bool,
    pub created_at: String,
    pub created_by: String,
    /// `local` (вход по паролю) | `oidc` (вход через ЕЛК).
    pub source: String,
    /// Последний УСПЕШНЫЙ вход, RFC 3339. `None` — не входил ни разу.
    ///
    /// Отличается от `source`: тот говорит, откуда учётная запись, а это —
    /// как человек вошёл в последний раз. Локальная учётка, заведённая до
    /// перехода на ЕЛК, может входить уже через ЕЛК.
    #[serde(default)]
    pub last_login_at: Option<String>,
    /// Способ последнего успешного входа: `local` | `oidc`.
    #[serde(default)]
    pub last_login_method: Option<String>,
    /// Аватар пользователя. Список в админке рисует людей теми же лицами, что и
    /// остальной интерфейс; без этого поля там оставались одни инициалы.
    #[serde(default)]
    pub avatar_url: Option<String>,
}

/// Создание локального пользователя админом (с начальным паролем).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateUserRequest {
    pub username: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub role: String,
    pub password: String,
}

/// Обновление локального пользователя (имя/роль/активность + опц. логин/почта).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserRequest {
    pub name: String,
    pub role: String,
    pub active: bool,
    /// Новый логin (если отличается — переносим ссылки владения). Отсутствует — не меняем.
    #[serde(default)]
    pub username: Option<String>,
    /// Почта: отсутствует — не трогаем; пустая строка — очистить; иначе — установить.
    #[serde(default)]
    pub email: Option<String>,
}

/// Событие входа (для журнала безопасности в админке).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginEventView {
    pub occurred_at: String,
    pub method: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<crate::geoip::SessionLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

/// Смена пароля локального пользователя.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SetPasswordRequest {
    pub password: String,
}

impl LoginEventView {
    pub fn of(e: crate::store::LoginEvent) -> Self {
        LoginEventView {
            occurred_at: utc_rfc3339(e.occurred_at),
            method: e.method,
            success: e.success,
            ip: e.ip,
            location: None,
            browser: e.browser,
            os: e.os,
            user_agent: e.user_agent,
        }
    }
}
