//! Хранение учётных данных: локальные пользователи, журнал входов, TOTP,
//! приглашения на регистрацию, роли из ЕЛК. Свои таблицы, свои запросы.
//!
//! Кто такие пользователи и как они входят — знание плагина входа. Другой
//! проект может опираться только на внешнего провайдера и не иметь локальных
//! учёток вовсе. Раньше строки и запросы жили в общем репозитории продукта
//! вместе с двенадцатью чужими портами.
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use diesel::OptionalExtension;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::storage::{PgPool, Storage, internal};

use crate::store::{
    ApiToken, ApiTokenNew, ApiTokenRepo, LocalUser, LocalUserAuth, LocalUserNew, LoginEvent,
    LoginEventNew, LoginEventRepo, OidcGrantRepo, OidcRoleGrant, OidcRoleGrantNew,
    RegistrationRepo, RegistrationToken, RegistrationTokenNew, TotpRepo, UserRepo, UserTotp,
};

diesel::table! {
local_users (id) {
    id -> Uuid,
    username -> Text,
    name -> Text,
    email -> Nullable<Text>,
    role -> Text,
    password_hash -> Nullable<Text>,
    active -> Bool,
    created_at -> Timestamptz,
    created_by -> Text,
    source -> Text,
    avatar_url -> Nullable<Text>,
    timezone -> Nullable<Text>,
}
}

diesel::table! {
registration_tokens (id) {
    id -> Uuid,
    token -> Text,
    role -> Text,
    note -> Nullable<Text>,
    expires_at -> Timestamptz,
    used_at -> Nullable<Timestamptz>,
    used_by -> Nullable<Text>,
    created_by -> Text,
    created_at -> Timestamptz,
}
}

diesel::table! {
api_tokens (id) {
    id -> Uuid,
    user_id -> Text,
    username -> Text,
    owner_name -> Text,
    name -> Text,
    role -> Text,
    token_hash -> Text,
    expires_at -> Nullable<Timestamptz>,
    created_at -> Timestamptz,
    deleted -> Bool,
    legacy -> Bool,
    last_used_at -> Nullable<Timestamptz>,
    scope -> Text,
}
}

diesel::table! {
api_token_objects (token_id, object_id) {
    token_id -> Uuid,
    object_id -> Uuid,
}
}

diesel::table! {
oidc_role_grants (id) {
    id -> Uuid,
    username -> Text,
    role -> Text,
    note -> Nullable<Text>,
    applied_at -> Nullable<Timestamptz>,
    created_by -> Text,
    created_at -> Timestamptz,
}
}

diesel::table! {
user_login_events (id) {
    id -> Uuid,
    username -> Text,
    occurred_at -> Timestamptz,
    method -> Text,
    success -> Bool,
    ip -> Nullable<Text>,
    user_agent -> Nullable<Text>,
    browser -> Nullable<Text>,
    os -> Nullable<Text>,
}
}

diesel::table! {
user_totp (username) {
    username -> Text,
    secret -> Text,
    enabled -> Bool,
    created_at -> Timestamptz,
    confirmed_at -> Nullable<Timestamptz>,
}
}

diesel::table! {
totp_recovery_codes (id) {
    id -> Uuid,
    username -> Text,
    code_hash -> Text,
    used_at -> Nullable<Timestamptz>,
}
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = local_users, check_for_backend(diesel::pg::Pg))]
struct LocalUserRow {
    id: Uuid,
    username: String,
    name: String,
    email: Option<String>,
    role: String,
    password_hash: Option<String>,
    active: bool,
    created_at: Timestamp,
    created_by: String,
    source: String,
    avatar_url: Option<String>,
    timezone: Option<String>,
}

#[derive(Insertable)]
#[diesel(table_name = local_users)]
struct LocalUserInsert {
    id: Uuid,
    username: String,
    name: String,
    email: Option<String>,
    role: String,
    password_hash: Option<String>,
    created_by: String,
    source: String,
}

impl From<LocalUserRow> for LocalUser {
    fn from(r: LocalUserRow) -> Self {
        LocalUser {
            id: r.id,
            username: r.username,
            name: r.name,
            email: r.email,
            role: r.role,
            active: r.active,
            created_at: r.created_at,
            created_by: r.created_by,
            source: r.source,
            avatar_url: r.avatar_url,
            timezone: r.timezone,
        }
    }
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = registration_tokens, check_for_backend(diesel::pg::Pg))]
struct RegTokenRow {
    id: Uuid,
    token: String,
    role: String,
    note: Option<String>,
    expires_at: Timestamp,
    used_at: Option<Timestamp>,
    used_by: Option<String>,
    created_by: String,
    created_at: Timestamp,
}

#[derive(Insertable)]
#[diesel(table_name = registration_tokens)]
struct RegTokenInsert {
    id: Uuid,
    token: String,
    role: String,
    note: Option<String>,
    expires_at: Timestamp,
    created_by: String,
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = api_tokens, check_for_backend(diesel::pg::Pg))]
struct ApiTokenRow {
    id: Uuid,
    user_id: String,
    username: String,
    owner_name: String,
    name: String,
    role: String,
    token_hash: String,
    expires_at: Option<Timestamp>,
    created_at: Timestamp,
    legacy: bool,
    last_used_at: Option<Timestamp>,
    scope: String,
}

#[derive(Insertable)]
#[diesel(table_name = api_tokens)]
struct ApiTokenInsert {
    id: Uuid,
    user_id: String,
    username: String,
    owner_name: String,
    name: String,
    role: String,
    token_hash: String,
    expires_at: Option<Timestamp>,
    scope: String,
}

impl From<ApiTokenRow> for ApiToken {
    fn from(r: ApiTokenRow) -> Self {
        ApiToken {
            id: r.id,
            user_id: r.user_id,
            username: r.username,
            owner_name: r.owner_name,
            name: r.name,
            role: r.role,
            token_hash: r.token_hash,
            expires_at: r.expires_at,
            created_at: r.created_at,
            legacy: r.legacy,
            last_used_at: r.last_used_at,
            scope: r.scope,
        }
    }
}

impl From<RegTokenRow> for RegistrationToken {
    fn from(r: RegTokenRow) -> Self {
        RegistrationToken {
            id: r.id,
            token: r.token,
            role: r.role,
            note: r.note,
            expires_at: r.expires_at,
            used_at: r.used_at,
            used_by: r.used_by,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = oidc_role_grants, check_for_backend(diesel::pg::Pg))]
struct OidcGrantRow {
    id: Uuid,
    username: String,
    role: String,
    note: Option<String>,
    applied_at: Option<Timestamp>,
    created_by: String,
    created_at: Timestamp,
}

#[derive(Insertable)]
#[diesel(table_name = oidc_role_grants)]
struct OidcGrantInsert {
    id: Uuid,
    username: String,
    role: String,
    note: Option<String>,
    created_by: String,
}

impl From<OidcGrantRow> for OidcRoleGrant {
    fn from(r: OidcGrantRow) -> Self {
        OidcRoleGrant {
            id: r.id,
            username: r.username,
            role: r.role,
            note: r.note,
            applied_at: r.applied_at,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

/// Строка журнала входов. `created_at` опущен — заполняется БД (DEFAULT now())
/// и используется только для сортировки; наружу отдаётся `occurred_at`.
#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = user_login_events, check_for_backend(diesel::pg::Pg))]
struct LoginEventRow {
    id: Uuid,
    username: String,
    occurred_at: Timestamp,
    method: String,
    success: bool,
    ip: Option<String>,
    user_agent: Option<String>,
    browser: Option<String>,
    os: Option<String>,
}

impl LoginEventRow {
    fn new(ev: LoginEventNew) -> Self {
        LoginEventRow {
            id: Uuid::new_v4(),
            username: ev.username,
            occurred_at: Timestamp::now(),
            method: ev.method,
            success: ev.success,
            ip: ev.ip,
            user_agent: ev.user_agent,
            browser: ev.browser,
            os: ev.os,
        }
    }
}

impl From<LoginEventRow> for LoginEvent {
    fn from(r: LoginEventRow) -> Self {
        LoginEvent {
            id: r.id,
            username: r.username,
            occurred_at: r.occurred_at,
            method: r.method,
            success: r.success,
            ip: r.ip,
            user_agent: r.user_agent,
            browser: r.browser,
            os: r.os,
        }
    }
}

/// Учётные данные в Postgres.
pub struct PgAuth {
    pool: PgPool,
    /// Роль нового пользователя из ЕЛК — из модели ролей приложения.
    default_role: String,
}

/// Перенести строки СВОИХ таблиц, завязанных на логин, при его смене.
///
/// Логин — не стабильный ключ: он меняется при переименовании в админке и при
/// примирении по почте на первом входе через ЕЛК. Без переноса человек теряет
/// привязанный второй фактор, коды восстановления и историю входов.
async fn move_auth_rows_by_username(
    conn: &mut diesel_async::AsyncPgConnection,
    from: &str,
    to: &str,
) -> ApiResult<()> {
    diesel::update(user_totp::table.filter(user_totp::username.eq(from)))
        .set(user_totp::username.eq(to.to_string()))
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    diesel::update(totp_recovery_codes::table.filter(totp_recovery_codes::username.eq(from)))
        .set(totp_recovery_codes::username.eq(to.to_string()))
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    diesel::update(user_login_events::table.filter(user_login_events::username.eq(from)))
        .set(user_login_events::username.eq(to.to_string()))
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    Ok(())
}

#[async_trait]
impl UserRepo for PgAuth {
    async fn list_local_users(&self) -> ApiResult<Vec<LocalUser>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let rows: Vec<LocalUserRow> = local_users::table
            .select(LocalUserRow::as_select())
            .order(local_users::created_at.desc())
            .load(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(rows.into_iter().map(LocalUser::from).collect())
    }

    async fn find_local_user_by_uid(&self, uid: &str) -> ApiResult<Option<LocalUser>> {
        let Ok(id) = uuid::Uuid::parse_str(uid) else {
            // Встроенные аккаунты живут не в таблице, их uid — это логин.
            return Ok(None);
        };
        let mut conn = self.pool.get().await.map_err(internal)?;
        let row: Option<LocalUserRow> = local_users::table
            .filter(local_users::id.eq(id))
            .select(LocalUserRow::as_select())
            .first(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        Ok(row.map(LocalUser::from))
    }

    async fn find_local_user_auth(&self, login: &str) -> ApiResult<Option<LocalUserAuth>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let to_auth = |row: Option<LocalUserRow>| {
            row.and_then(|r| {
                r.password_hash.map(|h| LocalUserAuth {
                    id: r.id,
                    username: r.username,
                    name: r.name,
                    role: r.role,
                    password_hash: h,
                    active: r.active,
                })
            })
        };
        // Только локальные (с паролем) — ЕЛК-пользователи по паролю не входят.
        // 1) Точное совпадение по логину.
        let by_name: Option<LocalUserRow> = local_users::table
            .filter(local_users::username.eq(login))
            .filter(local_users::source.eq("local"))
            .select(LocalUserRow::as_select())
            .first(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        if by_name.is_some() {
            return Ok(to_auth(by_name));
        }
        // 2) Вход по почте (без учёта регистра; почта хранится в нижнем регистре).
        let login_lc = login.trim().to_lowercase();
        if login_lc.is_empty() {
            return Ok(None);
        }
        let by_email: Option<LocalUserRow> = local_users::table
            .filter(local_users::email.eq(login_lc))
            .filter(local_users::source.eq("local"))
            .select(LocalUserRow::as_select())
            .first(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        Ok(to_auth(by_email))
    }

    async fn local_user_email(&self, username: &str) -> ApiResult<Option<String>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let email: Option<Option<String>> = local_users::table
            .filter(local_users::username.eq(username))
            .select(local_users::email)
            .first(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        Ok(email.flatten())
    }

    async fn create_local_user(&self, u: LocalUserNew) -> ApiResult<LocalUser> {
        let row = LocalUserInsert {
            id: Uuid::new_v4(),
            username: u.username,
            name: u.name,
            email: u.email,
            role: u.role,
            password_hash: Some(u.password_hash),
            created_by: u.created_by,
            source: "local".into(),
        };
        let mut conn = self.pool.get().await.map_err(internal)?;
        let created: LocalUserRow = diesel::insert_into(local_users::table)
            .values(&row)
            .returning(LocalUserRow::as_select())
            .get_result(&mut *conn)
            .await
            .map_err(|e| match e {
                diesel::result::Error::DatabaseError(
                    diesel::result::DatabaseErrorKind::UniqueViolation,
                    _,
                ) => AppError::Conflict("Пользователь с таким логином уже существует".into()),
                other => internal(other),
            })?;
        Ok(LocalUser::from(created))
    }

    async fn upsert_oidc_user(
        &self,
        username: &str,
        name: &str,
        email: Option<&str>,
    ) -> ApiResult<(LocalUser, Option<String>)> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        // Прежний логин, если запись подхватим по почте: по нему завязаны свои
        // таблицы (2FA, коды восстановления, журнал входов) и уведомления.
        let mut renamed_from: Option<String> = None;
        // Есть ли уже запись (любого источника) с таким логином?
        let existing: Option<LocalUserRow> = local_users::table
            .filter(local_users::username.eq(username))
            .select(LocalUserRow::as_select())
            .first(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        // Примирение по email: логин не совпал, но есть перенесённая запись с той же
        // почтой (после legacy-апгрейда username — временный). Подхватываем её:
        // присваиваем настоящий `preferred_username`, id/роль/source сохраняем —
        // поэтому uid остаётся прежним и задачи пользователя резолвятся.
        let by_email: Option<LocalUserRow> = if existing.is_none() {
            match email.map(str::trim).filter(|e| !e.is_empty()) {
                Some(e) => local_users::table
                    .filter(local_users::email.eq(e))
                    .select(LocalUserRow::as_select())
                    .first(&mut *conn)
                    .await
                    .optional()
                    .map_err(internal)?,
                None => None,
            }
        } else {
            None
        };
        let row: LocalUserRow = if existing.is_some() {
            // Обновляем имя/почту, роль и source не трогаем (роль задаёт админ).
            diesel::update(local_users::table.filter(local_users::username.eq(username)))
                .set((
                    local_users::name.eq(name.to_string()),
                    local_users::email.eq(email.map(str::to_string)),
                ))
                .returning(LocalUserRow::as_select())
                .get_result(&mut *conn)
                .await
                .map_err(internal)?
        } else if let Some(migrated) = by_email {
            if migrated.username != username {
                renamed_from = Some(migrated.username.clone());
            }
            diesel::update(local_users::table.find(migrated.id))
                .set((
                    local_users::username.eq(username.to_string()),
                    local_users::name.eq(name.to_string()),
                    local_users::email.eq(email.map(str::to_string)),
                ))
                .returning(LocalUserRow::as_select())
                .get_result(&mut *conn)
                .await
                .map_err(internal)?
        } else {
            // Новый пользователь из ЕЛК: если админ заранее задал предназначенную
            // роль для этого логина (ещё не применённую) — берём её и одноразово
            // гасим правило; иначе роль по умолчанию «Читатель».
            let granted: Option<String> = diesel::update(
                oidc_role_grants::table
                    .filter(oidc_role_grants::username.eq(username))
                    .filter(oidc_role_grants::applied_at.is_null()),
            )
            .set(oidc_role_grants::applied_at.eq(diesel::dsl::now))
            .returning(oidc_role_grants::role)
            .get_result(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
            let role = granted.unwrap_or_else(|| self.default_role.clone());
            let ins = LocalUserInsert {
                id: Uuid::new_v4(),
                username: username.to_string(),
                name: name.to_string(),
                email: email.map(str::to_string),
                role,
                password_hash: None,
                created_by: "oidc".into(),
                source: "oidc".into(),
            };
            diesel::insert_into(local_users::table)
                .values(&ins)
                .returning(LocalUserRow::as_select())
                .get_result(&mut *conn)
                .await
                .map_err(internal)?
        };
        // Свои таблицы, завязанные на логин, переносим здесь же: снаружи про них
        // никто не знает, а без переноса человек теряет 2FA и историю входов.
        if let Some(prev) = renamed_from.as_deref() {
            move_auth_rows_by_username(&mut conn, prev, username).await?;
        }
        Ok((LocalUser::from(row), renamed_from))
    }

    async fn update_local_user(
        &self,
        id: Uuid,
        username: String,
        name: String,
        email: Option<String>,
        role: String,
        active: bool,
    ) -> ApiResult<Option<LocalUser>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let row: Option<LocalUserRow> = diesel::update(local_users::table.find(id))
            .set((
                local_users::username.eq(username),
                local_users::name.eq(name),
                local_users::email.eq(email),
                local_users::role.eq(role),
                local_users::active.eq(active),
            ))
            .returning(LocalUserRow::as_select())
            .get_result(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        Ok(row.map(LocalUser::from))
    }

    async fn set_local_user_password(&self, id: Uuid, password_hash: String) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::update(local_users::table.find(id))
            .set(local_users::password_hash.eq(password_hash))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n > 0)
    }

    async fn set_local_user_avatar(&self, id: Uuid, avatar_url: Option<String>) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::update(local_users::table.find(id))
            .set(local_users::avatar_url.eq(avatar_url))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n > 0)
    }

    async fn set_local_user_timezone(&self, id: Uuid, timezone: Option<String>) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::update(local_users::table.find(id))
            .set(local_users::timezone.eq(timezone))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n > 0)
    }

    async fn delete_local_user(&self, id: Uuid) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::delete(local_users::table.find(id))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n > 0)
    }
}

#[async_trait]
impl LoginEventRepo for PgAuth {
    async fn log_login_event(&self, ev: LoginEventNew) -> ApiResult<()> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        diesel::insert_into(user_login_events::table)
            .values(LoginEventRow::new(ev))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn list_login_events(&self, username: &str, limit: i64) -> ApiResult<Vec<LoginEvent>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let rows: Vec<LoginEventRow> = user_login_events::table
            .filter(user_login_events::username.eq(username))
            .order(user_login_events::occurred_at.desc())
            .limit(limit)
            .select(LoginEventRow::as_select())
            .load(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(rows.into_iter().map(LoginEvent::from).collect())
    }

    async fn last_successful_logins(&self) -> ApiResult<HashMap<String, LoginEvent>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        // DISTINCT ON отдаёт первую строку в каждой группе — при такой
        // сортировке это и есть самый свежий успешный вход. Порядок в
        // ORDER BY обязан начинаться с поля группировки, иначе Postgres
        // отвергнет запрос.
        let rows: Vec<LoginEventRow> = user_login_events::table
            .filter(user_login_events::success.eq(true))
            .distinct_on(user_login_events::username)
            .order((
                user_login_events::username.asc(),
                user_login_events::occurred_at.desc(),
            ))
            .select(LoginEventRow::as_select())
            .load(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(LoginEvent::from)
            .map(|e| (e.username.clone(), e))
            .collect())
    }

    async fn recent_failed_logins(&self, username: &str, minutes: i64) -> ApiResult<i64> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let since = Timestamp::now() - SignedDuration::from_mins(minutes);
        let n: i64 = user_login_events::table
            .filter(user_login_events::username.eq(username))
            .filter(user_login_events::success.eq(false))
            .filter(user_login_events::occurred_at.gt(since))
            .count()
            .get_result(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n)
    }
}

#[async_trait]
impl TotpRepo for PgAuth {
    async fn get_user_totp(&self, username: &str) -> ApiResult<Option<UserTotp>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let row: Option<(String, String, bool)> = user_totp::table
            .find(username)
            .select((user_totp::username, user_totp::secret, user_totp::enabled))
            .first(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        Ok(row.map(|(username, secret, enabled)| UserTotp {
            username,
            secret,
            enabled,
        }))
    }

    async fn set_user_totp(&self, username: &str, secret: &str, enabled: bool) -> ApiResult<()> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let confirmed = enabled.then(Timestamp::now);
        diesel::insert_into(user_totp::table)
            .values((
                user_totp::username.eq(username),
                user_totp::secret.eq(secret),
                user_totp::enabled.eq(enabled),
                user_totp::confirmed_at.eq(confirmed),
            ))
            .on_conflict(user_totp::username)
            .do_update()
            .set((
                user_totp::secret.eq(secret),
                user_totp::enabled.eq(enabled),
                user_totp::confirmed_at.eq(confirmed),
            ))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn delete_user_totp(&self, username: &str) -> ApiResult<()> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        diesel::delete(
            totp_recovery_codes::table.filter(totp_recovery_codes::username.eq(username)),
        )
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
        diesel::delete(user_totp::table.find(username))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn set_recovery_codes(&self, username: &str, hashes: Vec<String>) -> ApiResult<()> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        diesel::delete(
            totp_recovery_codes::table.filter(totp_recovery_codes::username.eq(username)),
        )
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
        let rows: Vec<_> = hashes
            .into_iter()
            .map(|h| {
                (
                    totp_recovery_codes::id.eq(Uuid::new_v4()),
                    totp_recovery_codes::username.eq(username.to_string()),
                    totp_recovery_codes::code_hash.eq(h),
                )
            })
            .collect();
        if !rows.is_empty() {
            diesel::insert_into(totp_recovery_codes::table)
                .values(&rows)
                .execute(&mut *conn)
                .await
                .map_err(internal)?;
        }
        Ok(())
    }

    async fn consume_recovery_code(&self, username: &str, code_hash: &str) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::update(
            totp_recovery_codes::table
                .filter(totp_recovery_codes::username.eq(username))
                .filter(totp_recovery_codes::code_hash.eq(code_hash))
                .filter(totp_recovery_codes::used_at.is_null()),
        )
        .set(totp_recovery_codes::used_at.eq(Timestamp::now()))
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
        Ok(n > 0)
    }

    async fn count_recovery_codes(&self, username: &str) -> ApiResult<i64> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n: i64 = totp_recovery_codes::table
            .filter(totp_recovery_codes::username.eq(username))
            .filter(totp_recovery_codes::used_at.is_null())
            .count()
            .get_result(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n)
    }
}

#[async_trait]
impl RegistrationRepo for PgAuth {
    async fn create_registration_token(
        &self,
        t: RegistrationTokenNew,
    ) -> ApiResult<RegistrationToken> {
        let row = RegTokenInsert {
            id: Uuid::new_v4(),
            token: t.token,
            role: t.role,
            note: t.note,
            expires_at: t.expires_at,
            created_by: t.created_by,
        };
        let mut conn = self.pool.get().await.map_err(internal)?;
        let created: RegTokenRow = diesel::insert_into(registration_tokens::table)
            .values(&row)
            .returning(RegTokenRow::as_select())
            .get_result(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(RegistrationToken::from(created))
    }

    async fn list_registration_tokens(&self) -> ApiResult<Vec<RegistrationToken>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let rows: Vec<RegTokenRow> = registration_tokens::table
            .select(RegTokenRow::as_select())
            .order(registration_tokens::created_at.desc())
            .load(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(rows.into_iter().map(RegistrationToken::from).collect())
    }

    async fn find_registration_token(&self, token: &str) -> ApiResult<Option<RegistrationToken>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let row: Option<RegTokenRow> = registration_tokens::table
            .filter(registration_tokens::token.eq(token))
            .select(RegTokenRow::as_select())
            .first(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        Ok(row.map(RegistrationToken::from))
    }

    async fn reserve_registration_token(
        &self,
        token: &str,
        used_by: &str,
    ) -> ApiResult<Option<String>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        // Атомарно: помечаем использованным только если ещё не использован и не истёк.
        let role: Option<String> = diesel::update(
            registration_tokens::table
                .filter(registration_tokens::token.eq(token))
                .filter(registration_tokens::used_at.is_null())
                .filter(registration_tokens::expires_at.gt(diesel::dsl::now)),
        )
        .set((
            registration_tokens::used_at.eq(diesel::dsl::now),
            registration_tokens::used_by.eq(used_by),
        ))
        .returning(registration_tokens::role)
        .get_result(&mut *conn)
        .await
        .optional()
        .map_err(internal)?;
        Ok(role)
    }

    async fn release_registration_token(&self, token: &str) -> ApiResult<()> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        diesel::update(registration_tokens::table.filter(registration_tokens::token.eq(token)))
            .set((
                registration_tokens::used_at.eq::<Option<Timestamp>>(None),
                registration_tokens::used_by.eq::<Option<String>>(None),
            ))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn delete_registration_token(&self, id: Uuid) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::delete(registration_tokens::table.find(id))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n > 0)
    }
}

#[async_trait]
impl OidcGrantRepo for PgAuth {
    async fn create_oidc_role_grant(&self, g: OidcRoleGrantNew) -> ApiResult<OidcRoleGrant> {
        let row = OidcGrantInsert {
            id: Uuid::new_v4(),
            username: g.username,
            role: g.role,
            note: g.note,
            created_by: g.created_by,
        };
        let mut conn = self.pool.get().await.map_err(internal)?;
        let created: OidcGrantRow = diesel::insert_into(oidc_role_grants::table)
            .values(&row)
            .returning(OidcGrantRow::as_select())
            .get_result(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(OidcRoleGrant::from(created))
    }

    async fn list_oidc_role_grants(&self) -> ApiResult<Vec<OidcRoleGrant>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let rows: Vec<OidcGrantRow> = oidc_role_grants::table
            .select(OidcGrantRow::as_select())
            .order(oidc_role_grants::created_at.desc())
            .load(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(rows.into_iter().map(OidcRoleGrant::from).collect())
    }

    async fn delete_oidc_role_grant(&self, id: Uuid) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::delete(oidc_role_grants::table.find(id))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n > 0)
    }
}

#[async_trait]
impl ApiTokenRepo for PgAuth {
    async fn create_api_token(&self, t: ApiTokenNew) -> ApiResult<ApiToken> {
        let row = ApiTokenInsert {
            id: Uuid::new_v4(),
            user_id: t.user_id,
            username: t.username,
            owner_name: t.owner_name,
            name: t.name,
            role: t.role,
            token_hash: t.token_hash,
            expires_at: t.expires_at,
            scope: t.scope,
        };
        let mut conn = self.pool.get().await.map_err(internal)?;
        let created: ApiTokenRow = diesel::insert_into(api_tokens::table)
            .values(&row)
            .returning(ApiTokenRow::as_select())
            .get_result(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(ApiToken::from(created))
    }
    async fn list_api_tokens(&self, user_id: &str) -> ApiResult<Vec<ApiToken>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let rows: Vec<ApiTokenRow> = api_tokens::table
            .filter(api_tokens::user_id.eq(user_id))
            .filter(api_tokens::deleted.eq(false))
            .order(api_tokens::created_at.desc())
            .select(ApiTokenRow::as_select())
            .load(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(rows.into_iter().map(ApiToken::from).collect())
    }
    async fn find_api_token_by_hash(&self, hash: &str) -> ApiResult<Option<ApiToken>> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let row: Option<ApiTokenRow> = api_tokens::table
            .filter(api_tokens::token_hash.eq(hash))
            .filter(api_tokens::deleted.eq(false))
            .select(ApiTokenRow::as_select())
            .first(&mut *conn)
            .await
            .optional()
            .map_err(internal)?;
        Ok(row.map(ApiToken::from))
    }
    async fn delete_api_token(&self, id: Uuid, user_id: &str) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::update(api_tokens::table)
            .filter(api_tokens::id.eq(id))
            .filter(api_tokens::user_id.eq(user_id))
            .filter(api_tokens::deleted.eq(false))
            .set(api_tokens::deleted.eq(true))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n > 0)
    }

    async fn refresh_api_token_owner(
        &self,
        user_id: &str,
        username: &str,
        owner_name: &str,
        role: &str,
    ) -> ApiResult<u64> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n = diesel::update(api_tokens::table)
            .filter(api_tokens::user_id.eq(user_id))
            .filter(api_tokens::deleted.eq(false))
            .set((
                api_tokens::username.eq(username.to_string()),
                api_tokens::owner_name.eq(owner_name.to_string()),
                api_tokens::role.eq(role.to_string()),
            ))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n as u64)
    }

    async fn touch_api_token(&self, id: Uuid, at: Timestamp) -> ApiResult<()> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        diesel::update(api_tokens::table)
            .filter(api_tokens::id.eq(id))
            .set(api_tokens::last_used_at.eq(Some(at)))
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn remember_token_object(&self, token_id: Uuid, object_id: Uuid) -> ApiResult<()> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        diesel::insert_into(api_token_objects::table)
            .values((
                api_token_objects::token_id.eq(token_id),
                api_token_objects::object_id.eq(object_id),
            ))
            .on_conflict_do_nothing()
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn token_owns_object(&self, token_id: Uuid, object_id: Uuid) -> ApiResult<bool> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        diesel::select(diesel::dsl::exists(
            api_token_objects::table
                .filter(api_token_objects::token_id.eq(token_id))
                .filter(api_token_objects::object_id.eq(object_id)),
        ))
        .get_result(&mut *conn)
        .await
        .map_err(internal)
    }

    async fn count_token_objects(&self, token_id: Uuid) -> ApiResult<u64> {
        let mut conn = self.pool.get().await.map_err(internal)?;
        let n: i64 = api_token_objects::table
            .filter(api_token_objects::token_id.eq(token_id))
            .count()
            .get_result(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(n as u64)
    }
}

/// Учётные данные в памяти (демо и тесты).
#[derive(Default)]
pub struct MemAuth {
    /// Роль нового пользователя из ЕЛК — из модели ролей приложения.
    default_role: String,
    /// Локальные пользователи: (запись, хэш пароля).
    local_users: RwLock<Vec<(LocalUser, String)>>,
    reg_tokens: RwLock<Vec<RegistrationToken>>,
    oidc_grants: RwLock<Vec<OidcRoleGrant>>,
    api_tokens: RwLock<Vec<ApiToken>>,
    token_objects: RwLock<std::collections::HashSet<(Uuid, Uuid)>>,
    login_events: RwLock<Vec<LoginEvent>>,
    totp: RwLock<Vec<UserTotp>>,
    /// Резервные коды: (логин, sha256-хэш, погашен?).
    recovery: RwLock<Vec<(String, String, bool)>>,
}

#[async_trait]
impl UserRepo for MemAuth {
    async fn find_local_user_by_uid(&self, uid: &str) -> ApiResult<Option<LocalUser>> {
        let Ok(id) = uuid::Uuid::parse_str(uid) else {
            return Ok(None);
        };
        Ok(self
            .local_users
            .read()
            .map_err(internal)?
            .iter()
            .map(|(u, _)| u.clone())
            .find(|u| u.id == id))
    }

    async fn list_local_users(&self) -> ApiResult<Vec<LocalUser>> {
        let mut v: Vec<LocalUser> = self
            .local_users
            .read()
            .map_err(internal)?
            .iter()
            .map(|(u, _)| u.clone())
            .collect();
        v.sort_by_key(|u| std::cmp::Reverse(u.created_at));
        Ok(v)
    }

    async fn find_local_user_auth(&self, login: &str) -> ApiResult<Option<LocalUserAuth>> {
        let g = self.local_users.read().map_err(internal)?;
        let login_lc = login.trim().to_lowercase();
        // ЕЛК-пользователи (source=oidc, без пароля) по паролю не входят.
        // Сначала точный логин, затем почта (без учёта регистра).
        let found = g
            .iter()
            .find(|(u, hash)| u.username == login && u.source == "local" && !hash.is_empty())
            .or_else(|| {
                (!login_lc.is_empty())
                    .then(|| {
                        g.iter().find(|(u, hash)| {
                            u.source == "local"
                                && !hash.is_empty()
                                && u.email.as_deref().map(str::to_lowercase).as_deref()
                                    == Some(login_lc.as_str())
                        })
                    })
                    .flatten()
            });
        Ok(found.map(|(u, hash)| LocalUserAuth {
            id: u.id,
            username: u.username.clone(),
            name: u.name.clone(),
            role: u.role.clone(),
            password_hash: hash.clone(),
            active: u.active,
        }))
    }

    async fn local_user_email(&self, username: &str) -> ApiResult<Option<String>> {
        Ok(self
            .local_users
            .read()
            .map_err(internal)?
            .iter()
            .find(|(u, _)| u.username == username)
            .and_then(|(u, _)| u.email.clone()))
    }

    async fn create_local_user(&self, u: LocalUserNew) -> ApiResult<LocalUser> {
        let mut g = self.local_users.write().map_err(internal)?;
        if g.iter().any(|(e, _)| e.username == u.username) {
            return Err(AppError::Conflict(
                "Пользователь с таким логином уже существует".into(),
            ));
        }
        let rec = LocalUser {
            id: Uuid::new_v4(),
            username: u.username,
            name: u.name,
            email: u.email,
            role: u.role,
            active: true,
            created_at: Timestamp::now(),
            created_by: u.created_by,
            source: "local".into(),
            avatar_url: None,
            timezone: None,
        };
        g.push((rec.clone(), u.password_hash));
        Ok(rec)
    }

    async fn upsert_oidc_user(
        &self,
        username: &str,
        name: &str,
        email: Option<&str>,
    ) -> ApiResult<(LocalUser, Option<String>)> {
        let mut g = self.local_users.write().map_err(internal)?;
        if let Some((u, _)) = g.iter_mut().find(|(u, _)| u.username == username) {
            u.name = name.to_string();
            u.email = email.map(str::to_string);
            return Ok((u.clone(), None));
        }
        // Примирение по email: логин не совпал — подхватываем перенесённую запись с
        // той же почтой, присваивая настоящий `preferred_username` (id/роль сохраняем).
        if let Some(e) = email.map(str::trim).filter(|e| !e.is_empty())
            && let Some((u, _)) = g.iter_mut().find(|(u, _)| u.email.as_deref() == Some(e))
        {
            let prev = u.username.clone();
            u.username = username.to_string();
            u.name = name.to_string();
            let renamed = (prev != username).then_some(prev);
            return Ok((u.clone(), renamed));
        }
        // Новый пользователь из ЕЛК: применяем предназначенную роль (если задана
        // и ещё не применена) и одноразово её гасим; иначе роль по умолчанию.
        let role = {
            let now = Timestamp::now();
            let mut grants = self.oidc_grants.write().map_err(internal)?;
            match grants
                .iter_mut()
                .find(|gr| gr.username == username && gr.applied_at.is_none())
            {
                Some(gr) => {
                    gr.applied_at = Some(now);
                    gr.role.clone()
                }
                None => self.default_role.clone(),
            }
        };
        let rec = LocalUser {
            id: Uuid::new_v4(),
            username: username.to_string(),
            name: name.to_string(),
            email: email.map(str::to_string),
            role,
            active: true,
            created_at: Timestamp::now(),
            created_by: "oidc".into(),
            source: "oidc".into(),
            avatar_url: None,
            timezone: None,
        };
        g.push((rec.clone(), String::new()));
        Ok((rec, None))
    }

    async fn update_local_user(
        &self,
        id: Uuid,
        username: String,
        name: String,
        email: Option<String>,
        role: String,
        active: bool,
    ) -> ApiResult<Option<LocalUser>> {
        let mut g = self.local_users.write().map_err(internal)?;
        if let Some((u, _)) = g.iter_mut().find(|(u, _)| u.id == id) {
            u.username = username;
            u.name = name;
            u.email = email;
            u.role = role;
            u.active = active;
            return Ok(Some(u.clone()));
        }
        Ok(None)
    }

    async fn set_local_user_password(&self, id: Uuid, password_hash: String) -> ApiResult<bool> {
        let mut g = self.local_users.write().map_err(internal)?;
        if let Some((_, hash)) = g.iter_mut().find(|(u, _)| u.id == id) {
            *hash = password_hash;
            return Ok(true);
        }
        Ok(false)
    }

    async fn set_local_user_avatar(&self, id: Uuid, avatar_url: Option<String>) -> ApiResult<bool> {
        let mut g = self.local_users.write().map_err(internal)?;
        if let Some((u, _)) = g.iter_mut().find(|(u, _)| u.id == id) {
            u.avatar_url = avatar_url;
            return Ok(true);
        }
        Ok(false)
    }

    async fn set_local_user_timezone(&self, id: Uuid, timezone: Option<String>) -> ApiResult<bool> {
        let mut g = self.local_users.write().map_err(internal)?;
        if let Some((u, _)) = g.iter_mut().find(|(u, _)| u.id == id) {
            u.timezone = timezone;
            return Ok(true);
        }
        Ok(false)
    }

    async fn delete_local_user(&self, id: Uuid) -> ApiResult<bool> {
        let mut g = self.local_users.write().map_err(internal)?;
        let before = g.len();
        g.retain(|(u, _)| u.id != id);
        Ok(g.len() != before)
    }
}

#[async_trait]
impl LoginEventRepo for MemAuth {
    async fn log_login_event(&self, ev: LoginEventNew) -> ApiResult<()> {
        self.login_events
            .write()
            .map_err(internal)?
            .push(LoginEvent {
                id: Uuid::new_v4(),
                username: ev.username,
                occurred_at: Timestamp::now(),
                method: ev.method,
                success: ev.success,
                ip: ev.ip,
                user_agent: ev.user_agent,
                browser: ev.browser,
                os: ev.os,
            });
        Ok(())
    }

    async fn list_login_events(&self, username: &str, limit: i64) -> ApiResult<Vec<LoginEvent>> {
        let mut v: Vec<LoginEvent> = self
            .login_events
            .read()
            .map_err(internal)?
            .iter()
            .filter(|e| e.username == username)
            .cloned()
            .collect();
        v.sort_by_key(|e| std::cmp::Reverse(e.occurred_at));
        v.truncate(limit.max(0) as usize);
        Ok(v)
    }

    async fn last_successful_logins(&self) -> ApiResult<HashMap<String, LoginEvent>> {
        let mut out: HashMap<String, LoginEvent> = HashMap::new();
        for e in self
            .login_events
            .read()
            .map_err(internal)?
            .iter()
            .filter(|e| e.success)
        {
            out.entry(e.username.clone())
                .and_modify(|cur| {
                    if e.occurred_at > cur.occurred_at {
                        *cur = e.clone();
                    }
                })
                .or_insert_with(|| e.clone());
        }
        Ok(out)
    }

    async fn recent_failed_logins(&self, username: &str, minutes: i64) -> ApiResult<i64> {
        let since = Timestamp::now() - SignedDuration::from_mins(minutes);
        let n = self
            .login_events
            .read()
            .map_err(internal)?
            .iter()
            .filter(|e| e.username == username && !e.success && e.occurred_at > since)
            .count();
        Ok(n as i64)
    }
}

#[async_trait]
impl TotpRepo for MemAuth {
    async fn get_user_totp(&self, username: &str) -> ApiResult<Option<UserTotp>> {
        Ok(self
            .totp
            .read()
            .map_err(internal)?
            .iter()
            .find(|t| t.username == username)
            .cloned())
    }

    async fn set_user_totp(&self, username: &str, secret: &str, enabled: bool) -> ApiResult<()> {
        let mut g = self.totp.write().map_err(internal)?;
        match g.iter_mut().find(|t| t.username == username) {
            Some(t) => {
                t.secret = secret.to_string();
                t.enabled = enabled;
            }
            None => g.push(UserTotp {
                username: username.to_string(),
                secret: secret.to_string(),
                enabled,
            }),
        }
        Ok(())
    }

    async fn delete_user_totp(&self, username: &str) -> ApiResult<()> {
        self.totp
            .write()
            .map_err(internal)?
            .retain(|t| t.username != username);
        self.recovery
            .write()
            .map_err(internal)?
            .retain(|(u, _, _)| u != username);
        Ok(())
    }

    async fn set_recovery_codes(&self, username: &str, hashes: Vec<String>) -> ApiResult<()> {
        let mut g = self.recovery.write().map_err(internal)?;
        g.retain(|(u, _, _)| u != username);
        g.extend(hashes.into_iter().map(|h| (username.to_string(), h, false)));
        Ok(())
    }

    async fn consume_recovery_code(&self, username: &str, code_hash: &str) -> ApiResult<bool> {
        let mut g = self.recovery.write().map_err(internal)?;
        if let Some(entry) = g
            .iter_mut()
            .find(|(u, h, used)| u == username && h == code_hash && !used)
        {
            entry.2 = true;
            return Ok(true);
        }
        Ok(false)
    }

    async fn count_recovery_codes(&self, username: &str) -> ApiResult<i64> {
        Ok(self
            .recovery
            .read()
            .map_err(internal)?
            .iter()
            .filter(|(u, _, used)| u == username && !used)
            .count() as i64)
    }
}

#[async_trait]
impl RegistrationRepo for MemAuth {
    async fn create_registration_token(
        &self,
        t: RegistrationTokenNew,
    ) -> ApiResult<RegistrationToken> {
        let rec = RegistrationToken {
            id: Uuid::new_v4(),
            token: t.token,
            role: t.role,
            note: t.note,
            expires_at: t.expires_at,
            used_at: None,
            used_by: None,
            created_by: t.created_by,
            created_at: Timestamp::now(),
        };
        self.reg_tokens.write().map_err(internal)?.push(rec.clone());
        Ok(rec)
    }

    async fn list_registration_tokens(&self) -> ApiResult<Vec<RegistrationToken>> {
        let mut v: Vec<RegistrationToken> = self.reg_tokens.read().map_err(internal)?.clone();
        v.sort_by_key(|t| std::cmp::Reverse(t.created_at));
        Ok(v)
    }

    async fn find_registration_token(&self, token: &str) -> ApiResult<Option<RegistrationToken>> {
        Ok(self
            .reg_tokens
            .read()
            .map_err(internal)?
            .iter()
            .find(|t| t.token == token)
            .cloned())
    }

    async fn reserve_registration_token(
        &self,
        token: &str,
        used_by: &str,
    ) -> ApiResult<Option<String>> {
        let now = Timestamp::now();
        let mut g = self.reg_tokens.write().map_err(internal)?;
        if let Some(t) = g
            .iter_mut()
            .find(|t| t.token == token && t.used_at.is_none() && t.expires_at > now)
        {
            t.used_at = Some(now);
            t.used_by = Some(used_by.to_string());
            return Ok(Some(t.role.clone()));
        }
        Ok(None)
    }

    async fn release_registration_token(&self, token: &str) -> ApiResult<()> {
        let mut g = self.reg_tokens.write().map_err(internal)?;
        if let Some(t) = g.iter_mut().find(|t| t.token == token) {
            t.used_at = None;
            t.used_by = None;
        }
        Ok(())
    }

    async fn delete_registration_token(&self, id: Uuid) -> ApiResult<bool> {
        let mut g = self.reg_tokens.write().map_err(internal)?;
        let before = g.len();
        g.retain(|t| t.id != id);
        Ok(g.len() != before)
    }
}

#[async_trait]
impl OidcGrantRepo for MemAuth {
    async fn create_oidc_role_grant(&self, g: OidcRoleGrantNew) -> ApiResult<OidcRoleGrant> {
        let rec = OidcRoleGrant {
            id: Uuid::new_v4(),
            username: g.username,
            role: g.role,
            note: g.note,
            applied_at: None,
            created_by: g.created_by,
            created_at: Timestamp::now(),
        };
        self.oidc_grants
            .write()
            .map_err(internal)?
            .push(rec.clone());
        Ok(rec)
    }

    async fn list_oidc_role_grants(&self) -> ApiResult<Vec<OidcRoleGrant>> {
        let mut v: Vec<OidcRoleGrant> = self.oidc_grants.read().map_err(internal)?.clone();
        v.sort_by_key(|g| std::cmp::Reverse(g.created_at));
        Ok(v)
    }

    async fn delete_oidc_role_grant(&self, id: Uuid) -> ApiResult<bool> {
        let mut g = self.oidc_grants.write().map_err(internal)?;
        let before = g.len();
        g.retain(|x| x.id != id);
        Ok(g.len() != before)
    }
}

#[async_trait]
impl ApiTokenRepo for MemAuth {
    async fn create_api_token(&self, t: ApiTokenNew) -> ApiResult<ApiToken> {
        let rec = ApiToken {
            id: Uuid::new_v4(),
            user_id: t.user_id,
            username: t.username,
            owner_name: t.owner_name,
            name: t.name,
            role: t.role,
            token_hash: t.token_hash,
            expires_at: t.expires_at,
            created_at: Timestamp::now(),
            legacy: false,
            last_used_at: None,
            scope: t.scope,
        };
        self.api_tokens.write().map_err(internal)?.push(rec.clone());
        Ok(rec)
    }
    async fn list_api_tokens(&self, user_id: &str) -> ApiResult<Vec<ApiToken>> {
        let mut v: Vec<ApiToken> = self
            .api_tokens
            .read()
            .map_err(internal)?
            .iter()
            .filter(|t| t.user_id == user_id)
            .cloned()
            .collect();
        // Свежие первыми. sort_by_key с Reverse, а не sort_by: clippy прав,
        // ключ здесь один и сравнение лишнее.
        v.sort_by_key(|x| std::cmp::Reverse(x.created_at));
        Ok(v)
    }
    async fn find_api_token_by_hash(&self, hash: &str) -> ApiResult<Option<ApiToken>> {
        Ok(self
            .api_tokens
            .read()
            .map_err(internal)?
            .iter()
            .find(|t| t.token_hash == hash)
            .cloned())
    }
    async fn delete_api_token(&self, id: Uuid, user_id: &str) -> ApiResult<bool> {
        let mut g = self.api_tokens.write().map_err(internal)?;
        let before = g.len();
        g.retain(|x| !(x.id == id && x.user_id == user_id));
        Ok(g.len() != before)
    }

    async fn refresh_api_token_owner(
        &self,
        user_id: &str,
        username: &str,
        owner_name: &str,
        role: &str,
    ) -> ApiResult<u64> {
        let mut g = self.api_tokens.write().map_err(internal)?;
        let mut n = 0;
        for t in g.iter_mut().filter(|t| t.user_id == user_id) {
            t.username = username.to_string();
            t.owner_name = owner_name.to_string();
            t.role = role.to_string();
            n += 1;
        }
        Ok(n)
    }

    async fn touch_api_token(&self, id: Uuid, at: Timestamp) -> ApiResult<()> {
        if let Some(t) = self
            .api_tokens
            .write()
            .map_err(internal)?
            .iter_mut()
            .find(|t| t.id == id)
        {
            t.last_used_at = Some(at);
        }
        Ok(())
    }

    async fn remember_token_object(&self, token_id: Uuid, object_id: Uuid) -> ApiResult<()> {
        self.token_objects
            .write()
            .map_err(internal)?
            .insert((token_id, object_id));
        Ok(())
    }

    async fn token_owns_object(&self, token_id: Uuid, object_id: Uuid) -> ApiResult<bool> {
        Ok(self
            .token_objects
            .read()
            .map_err(internal)?
            .contains(&(token_id, object_id)))
    }

    async fn count_token_objects(&self, token_id: Uuid) -> ApiResult<u64> {
        Ok(self
            .token_objects
            .read()
            .map_err(internal)?
            .iter()
            .filter(|(t, _)| *t == token_id)
            .count() as u64)
    }
}

/// Демо-набор локальных пользователей для наполнения админ-панели «Пользователи»
/// в демо-режиме (без него список пуст). Разные роли и оба источника (local/ЕЛК),
/// один заблокированный — чтобы фильтры списка были осмысленны. Пароль пустой:
/// вход этих учёток не предусмотрен (демо-вход идёт через встроенные аккаунты в
/// `api::auth`), а `find_local_user_auth` пропускает записи с пустым хэшем.
///
/// `rustfmt::skip`: строки с кириллицей разные версии rustfmt считают по-разному
/// (ширина юникода) и переносят в противоположные стороны — фиксируем вручную.
#[rustfmt::skip]
fn demo_local_users() -> Vec<(LocalUser, String)> {
    let now = Timestamp::now();
    // Почта выводится из логина ({username}@hse.ru) — так строки ниже короткие и
    // rustfmt держит их в одну строку независимо от версии.
    let mk = |username: &str, name: &str, role: &str, source: &str, active: bool, days_ago: i64| {
        (
            LocalUser {
                id: Uuid::new_v4(),
                username: username.into(),
                name: name.into(),
                email: Some(format!("{username}@hse.ru")),
                role: role.into(),
                active,
                created_at: now - SignedDuration::from_hours(days_ago * 24),
                created_by: "seed".into(),
                source: source.into(),
                avatar_url: None,
                timezone: None,
            },
            String::new(),
        )
    };
    vec![
        mk("admin", "Администратор", "admin", "local", true, 120),
        mk("m.koroleva", "М. В. Королёва", "moderator", "local", true, 90),
        mk("d.orlov", "Д. П. Орлов", "author", "local", true, 80),
        mk("i.lebedev", "И. С. Лебедев", "author", "oidc", true, 60),
        mk("p.vasilev", "П. Р. Васильев", "author", "oidc", true, 45),
        mk("e.sokolova", "Е. А. Соколова", "reader", "oidc", true, 30),
        mk("n.zaitsev", "Н. К. Зайцев", "reader", "local", false, 15),
    ]
}

/// Зарегистрировать порты входа под выбранное хранилище.
///
/// Пять портов закрывает один объект: у них общая область согласованности —
/// учётка, её второй фактор, её журнал входов и её роль из ЕЛК.
/// Роль по умолчанию для новых пользователей — из модели ролей приложения.
pub(crate) fn default_role(platform: &svod_kernel::platform::Platform) -> String {
    platform
        .get::<svod_kernel::authz::RoleModel>()
        .map(|m| m.default.to_string())
        .unwrap_or_else(|| "reader".into())
}

pub fn provide(storage: &Storage, platform: &mut svod_kernel::platform::Platform) {
    match storage {
        Storage::Postgres(pool) => {
            let s = Arc::new(PgAuth {
                pool: pool.clone(),
                default_role: default_role(platform),
            });
            platform.provide::<dyn UserRepo>(s.clone());
            platform.provide::<dyn LoginEventRepo>(s.clone());
            platform.provide::<dyn TotpRepo>(s.clone());
            platform.provide::<dyn RegistrationRepo>(s.clone());
            platform.provide::<dyn OidcGrantRepo>(s.clone());
            platform.provide::<dyn ApiTokenRepo>(s);
        }
        Storage::Memory { seed_demo } => {
            let s = Arc::new(MemAuth {
                default_role: default_role(platform),
                local_users: RwLock::new(if *seed_demo {
                    demo_local_users()
                } else {
                    Vec::new()
                }),
                ..MemAuth::default()
            });
            platform.provide::<dyn UserRepo>(s.clone());
            platform.provide::<dyn LoginEventRepo>(s.clone());
            platform.provide::<dyn TotpRepo>(s.clone());
            platform.provide::<dyn RegistrationRepo>(s.clone());
            platform.provide::<dyn OidcGrantRepo>(s.clone());
            platform.provide::<dyn ApiTokenRepo>(s);
        }
    }
}
