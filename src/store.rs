//! Доменные типы и порт хранилища аутентификации (учётки, входы, 2ФА, токены регистрации, выдачи ролей).
//!
//! Переехали из ядра (фаза 6, шаг 3): ядро — это словарь и загрузчик, доменные
//! типы и порты принадлежат тому, кто их определяет. Реализацию порта
//! регистрирует хост в реестре служб (`Platform`), плагин достаёт её по типу.

use async_trait::async_trait;
use std::collections::HashMap;
use uuid::Uuid;

use svod_kernel::error::ApiResult;

/// Одноразовая ссылка регистрации локального пользователя.
#[derive(Debug, Clone)]
pub struct RegistrationToken {
    pub id: Uuid,
    pub token: String,
    pub role: String,
    pub note: Option<String>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub used_at: Option<chrono::DateTime<chrono::Utc>>,
    pub used_by: Option<String>,
    pub created_by: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Данные для создания ссылки регистрации.
#[derive(Debug, Clone)]
pub struct RegistrationTokenNew {
    pub token: String,
    pub role: String,
    pub note: Option<String>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub created_by: String,
}

/// Предназначенная роль для входа через ЕЛК: заданное заранее «логин → роль».
/// Применяется один раз при первом заведении пользователя из ЕЛК.
#[derive(Debug, Clone)]
pub struct OidcRoleGrant {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub note: Option<String>,
    pub applied_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_by: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Данные для создания предназначенной роли ЕЛК.
#[derive(Debug, Clone)]
pub struct OidcRoleGrantNew {
    pub username: String,
    pub role: String,
    pub note: Option<String>,
    pub created_by: String,
}

/// Локальный пользователь (вход по логину/паролю), управляется админом.
#[derive(Debug, Clone)]
pub struct LocalUser {
    pub id: Uuid,
    pub username: String,
    pub name: String,
    pub email: Option<String>,
    pub role: String,
    pub active: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub created_by: String,
    /// Источник учётной записи: `local` (вход по паролю) | `oidc` (вход через ЕЛК).
    pub source: String,
    /// Аватар: ключ/URL картинки в общем хранилище (`/api/v1/uploads/…`). None — нет.
    pub avatar_url: Option<String>,
    /// Часовой пояс (IANA). None — не задан, считаем по умолчанию сервера.
    pub timezone: Option<String>,
}

/// Данные для проверки входа локального пользователя (с хэшем пароля).
#[derive(Debug, Clone)]
pub struct LocalUserAuth {
    /// Стабильный id учётки — источник `uid` актора для локального входа.
    pub id: Uuid,
    pub username: String,
    pub name: String,
    pub role: String,
    pub password_hash: String,
    pub active: bool,
}

/// Данные для создания локального пользователя.
#[derive(Debug, Clone)]
pub struct LocalUserNew {
    pub username: String,
    pub name: String,
    pub email: Option<String>,
    pub role: String,
    pub password_hash: String,
    pub created_by: String,
}

/// Событие входа (журнал безопасности): метаданные попытки входа.
#[derive(Debug, Clone)]
pub struct LoginEvent {
    pub id: Uuid,
    pub username: String,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    pub method: String,
    pub success: bool,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
}

/// Состояние двухфакторной аутентификации (TOTP) пользователя.
#[derive(Debug, Clone)]
pub struct UserTotp {
    pub username: String,
    pub secret: String,
    pub enabled: bool,
}

/// Данные для записи события входа.
#[derive(Debug, Clone)]
pub struct LoginEventNew {
    pub username: String,
    pub method: String,
    pub success: bool,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
}

/// Суб-порт: локальные пользователи (управление учётками).
#[async_trait]
pub trait UserRepo: Send + Sync {
    /// Все локальные пользователи (без хэшей), свежие сначала.
    async fn list_local_users(&self) -> ApiResult<Vec<LocalUser>>;
    /// Актуальная запись по СТАБИЛЬНОМУ uid. Нужна там, где личность взята из
    /// долгоживущего снимка (API-токен): логин человек может сменить, uid — нет.
    async fn find_local_user_by_uid(&self, uid: &str) -> ApiResult<Option<LocalUser>>;
    /// Данные для входа локального пользователя по логину (с хэшем), если есть.
    async fn find_local_user_auth(&self, username: &str) -> ApiResult<Option<LocalUserAuth>>;
    /// Email локального пользователя по логину (для уведомлений).
    async fn local_user_email(&self, username: &str) -> ApiResult<Option<String>>;
    /// Создать локального пользователя. Конфликт по username → ошибка.
    async fn create_local_user(&self, u: LocalUserNew) -> ApiResult<LocalUser>;
    /// Завести/обновить пользователя ЕЛК (OIDC) при входе. Новый — роль `reader`,
    /// без пароля, source=`oidc`; существующему обновляем имя/почту, РОЛЬ НЕ трогаем
    /// (её задаёт админ). Возвращает актуальную запись (с ролью).
    /// Второй элемент — ПРЕЖНИЙ логин, если запись подхвачена по почте и логин
    /// сменился: вызывающий обязан прогнать перенос владения (`Authorship`),
    /// иначе накопленные уведомления останутся на старом имени.
    async fn upsert_oidc_user(
        &self,
        username: &str,
        name: &str,
        email: Option<&str>,
    ) -> ApiResult<(LocalUser, Option<String>)>;
    /// Обновить имя/роль/активность. Возвращает обновлённого (или None).
    async fn update_local_user(
        &self,
        id: Uuid,
        username: String,
        name: String,
        email: Option<String>,
        role: String,
        active: bool,
    ) -> ApiResult<Option<LocalUser>>;
    /// Сменить пароль (по хэшу). true — если пользователь найден.
    async fn set_local_user_password(&self, id: Uuid, password_hash: String) -> ApiResult<bool>;
    /// Установить/снять аватар (ключ/URL картинки). true — если пользователь найден.
    async fn set_local_user_avatar(&self, id: Uuid, avatar_url: Option<String>) -> ApiResult<bool>;

    /// Задать часовой пояс (IANA) или снять (None).
    async fn set_local_user_timezone(&self, id: Uuid, timezone: Option<String>) -> ApiResult<bool>;
    /// Удалить локального пользователя. true — если был.
    async fn delete_local_user(&self, id: Uuid) -> ApiResult<bool>;
}

/// Суб-порт: журнал входов (антиперебор).
#[async_trait]
pub trait LoginEventRepo: Send + Sync {
    /// Записать событие входа в журнал (best-effort на стороне вызова).
    async fn log_login_event(&self, ev: LoginEventNew) -> ApiResult<()>;
    /// Журнал входов по идентификатору (свежие сначала).
    async fn list_login_events(&self, username: &str, limit: i64) -> ApiResult<Vec<LoginEvent>>;
    /// Последний УСПЕШНЫЙ вход каждого пользователя: логин → событие.
    ///
    /// Одним запросом на весь список: в админке колонка нужна для каждой
    /// строки, а запрос на строку превратил бы открытие раздела в N+1.
    /// Неудачные попытки сюда не входят — это «когда человек вошёл», а не
    /// «когда пытался»; попытки видно в журнале входов.
    async fn last_successful_logins(&self) -> ApiResult<HashMap<String, LoginEvent>>;
    /// Число неудачных попыток входа за последние `minutes` минут (для антиперебора).
    async fn recent_failed_logins(&self, username: &str, minutes: i64) -> ApiResult<i64>;
}

/// Суб-порт: двухфакторная аутентификация (TOTP + резервные коды).
#[async_trait]
pub trait TotpRepo: Send + Sync {
    /// TOTP-состояние пользователя (secret + включена ли 2FA).
    async fn get_user_totp(&self, username: &str) -> ApiResult<Option<UserTotp>>;
    /// Создать/обновить секрет TOTP и флаг включённости (upsert по username).
    async fn set_user_totp(&self, username: &str, secret: &str, enabled: bool) -> ApiResult<()>;
    /// Полностью убрать 2FA пользователя (секрет + резервные коды).
    async fn delete_user_totp(&self, username: &str) -> ApiResult<()>;
    /// Заменить резервные коды (sha256-хэши) пользователя.
    async fn set_recovery_codes(&self, username: &str, hashes: Vec<String>) -> ApiResult<()>;
    /// Погасить один резервный код по хэшу; true — если непогашенный код найден.
    async fn consume_recovery_code(&self, username: &str, code_hash: &str) -> ApiResult<bool>;
    /// Число оставшихся (непогашенных) резервных кодов.
    async fn count_recovery_codes(&self, username: &str) -> ApiResult<i64>;
}

/// Суб-порт: одноразовые ссылки регистрации.
#[async_trait]
pub trait RegistrationRepo: Send + Sync {
    /// Создать одноразовую ссылку регистрации.
    async fn create_registration_token(
        &self,
        t: RegistrationTokenNew,
    ) -> ApiResult<RegistrationToken>;
    /// Все ссылки регистрации (свежие сначала) — для админки.
    async fn list_registration_tokens(&self) -> ApiResult<Vec<RegistrationToken>>;
    /// Ссылка по токену (для проверки перед показом формы).
    async fn find_registration_token(&self, token: &str) -> ApiResult<Option<RegistrationToken>>;
    /// Атомарно «занять» токен (пометить использованным), если он валиден и не
    /// использован и не истёк. Возвращает роль из токена, иначе None.
    async fn reserve_registration_token(
        &self,
        token: &str,
        used_by: &str,
    ) -> ApiResult<Option<String>>;
    /// Освободить токен (откат брони), если создание пользователя не удалось.
    async fn release_registration_token(&self, token: &str) -> ApiResult<()>;
    /// Отозвать (удалить) ссылку регистрации. true — если была.
    async fn delete_registration_token(&self, id: Uuid) -> ApiResult<bool>;
}

/// Суб-порт: предназначенные роли ЕЛК (логин → роль до первого входа).
#[async_trait]
pub trait OidcGrantRepo: Send + Sync {
    /// Создать предназначенную роль ЕЛК («логин → роль»).
    async fn create_oidc_role_grant(&self, g: OidcRoleGrantNew) -> ApiResult<OidcRoleGrant>;
    /// Все предназначенные роли ЕЛК (свежие сначала) — для админки.
    async fn list_oidc_role_grants(&self) -> ApiResult<Vec<OidcRoleGrant>>;
    /// Удалить предназначенную роль ЕЛК. true — если была.
    async fn delete_oidc_role_grant(&self, id: Uuid) -> ApiResult<bool>;
}

/// Долгоживущий API-токен (`mytask_*`). Личность владельца хранится СНИМКОМ
/// (uid/username/owner_name/role на момент создания): auth-путь не ходит в
/// справочник. Роль зафиксирована — при смене роли владельца токен нужно
/// пересоздать (или отозвать).
#[derive(Debug, Clone)]
pub struct ApiToken {
    pub id: Uuid,
    pub user_id: String,
    pub username: String,
    pub owner_name: String,
    /// Человекочитаемое имя токена (метка).
    pub name: String,
    pub role: String,
    /// SHA-256 hex от plaintext (`mytask_…`). Сам токен не хранится.
    pub token_hash: String,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Унаследованный токен: перенесён из прежней системы. Работает, но фронт
    /// показывает бейдж «ротируйте»; после ротации заменяется нативным.
    pub legacy: bool,
    /// Когда токеном пользовались в последний раз. `None` — ни разу с момента,
    /// как отметка появилась. Обновляется с загрубением (см. `touch_api_token`).
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Область действия: `full` — всё, что может владелец; `drafts` — только
    /// создание и правка черновиков (для ИИ-помощника). Чем именно ограничен
    /// `drafts`, решает продукт: он знает свои маршруты.
    pub scope: String,
}

/// Данные для создания API-токена (хэш уже посчитан вызывающим).
#[derive(Debug, Clone)]
pub struct ApiTokenNew {
    pub user_id: String,
    pub username: String,
    pub owner_name: String,
    pub name: String,
    pub role: String,
    pub token_hash: String,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub scope: String,
}

/// Суб-порт: долгоживущие API-токены агентов/интеграций.
#[async_trait]
pub trait ApiTokenRepo: Send + Sync {
    /// Создать токен (хэш и снимок личности уже готовы).
    async fn create_api_token(&self, t: ApiTokenNew) -> ApiResult<ApiToken>;
    /// Токены владельца (свежие сначала) — для управления в настройках.
    async fn list_api_tokens(&self, user_id: &str) -> ApiResult<Vec<ApiToken>>;
    /// Найти токен по SHA-256 hex (для аутентификации). Отозванные — не отдавать.
    async fn find_api_token_by_hash(&self, hash: &str) -> ApiResult<Option<ApiToken>>;
    /// Отозвать (мягко удалить) токен владельца. true — если была строка.
    async fn delete_api_token(&self, id: Uuid, user_id: &str) -> ApiResult<bool>;
    /// Обновить снимок личности во ВСЕХ живых токенах владельца (по стабильному
    /// uid). Личность в токене — снимок на момент создания: после смены логина
    /// он врал, и `/me` по токену показывал прежнее имя, тогда как авторство
    /// записей уже переехало. Возвращает число обновлённых строк.
    async fn refresh_api_token_owner(
        &self,
        user_id: &str,
        username: &str,
        owner_name: &str,
        role: &str,
    ) -> ApiResult<u64>;
    /// Отметить факт использования токена.
    async fn touch_api_token(&self, id: Uuid, at: chrono::DateTime<chrono::Utc>) -> ApiResult<()>;
    /// Запомнить объект, созданный этим токеном (повтор — без ошибки). Токен
    /// с узкой областью потом может править только такие объекты.
    async fn remember_token_object(&self, token_id: Uuid, object_id: Uuid) -> ApiResult<()>;
    /// Создан ли объект этим токеном.
    async fn token_owns_object(&self, token_id: Uuid, object_id: Uuid) -> ApiResult<bool>;
    /// Сколько объектов создал токен — для лимита на токен помощника.
    async fn count_token_objects(&self, token_id: Uuid) -> ApiResult<u64>;
}

svod_kernel::port!(dyn UserRepo, "UserRepo");

svod_kernel::port!(dyn ApiTokenRepo, "ApiTokenRepo");

svod_kernel::port!(dyn LoginEventRepo, "LoginEventRepo");

svod_kernel::port!(dyn TotpRepo, "TotpRepo");

svod_kernel::port!(dyn RegistrationRepo, "RegistrationRepo");

svod_kernel::port!(dyn OidcGrantRepo, "OidcGrantRepo");
