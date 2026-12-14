//! Таблицы плагина: он привозит их с собой.
//!
//! Раньше DDL лежал в общем каталоге миграций продукта — плагин был
//! несамодостаточен, и новый проект на платформе вынужден был копировать чужие
//! миграции целиком, вместе с таблицами, которые ему не нужны.
//!
//! **Существующие таблицы не пересоздаются.** Первая миграция помечена
//! отметкой-признаком: если таблица уже есть (её создали общие миграции), она
//! отмечается как применённая и НЕ выполняется. В новом проекте, где таблиц
//! нет, плагин создаёт их сам — ради этого перенос и делается.
use svod_kernel::migrations::Migration;

/// Учётные записи, журнал входов, второй фактор, приглашения и роли ЕЛК.
pub const MIGRATIONS: &[Migration] = &[Migration::baseline(
    "2026-07-26-000000_auth_tables",
    "local_users",
    "CREATE TABLE local_users (
    id uuid NOT NULL,
    username text NOT NULL,
    name text NOT NULL,
    email text,
    role text NOT NULL,
    password_hash text,
    active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by text NOT NULL,
    source text DEFAULT 'local'::text NOT NULL
);
ALTER TABLE ONLY local_users
    ADD CONSTRAINT local_users_pkey PRIMARY KEY (id);
ALTER TABLE ONLY local_users
    ADD CONSTRAINT local_users_username_key UNIQUE (username);
CREATE TABLE registration_tokens (
    id uuid NOT NULL,
    token text NOT NULL,
    role text NOT NULL,
    note text,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    used_by text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE ONLY registration_tokens
    ADD CONSTRAINT registration_tokens_pkey PRIMARY KEY (id);
ALTER TABLE ONLY registration_tokens
    ADD CONSTRAINT registration_tokens_token_key UNIQUE (token);
CREATE TABLE user_login_events (
    id uuid NOT NULL,
    username text NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    method text NOT NULL,
    success boolean NOT NULL,
    ip text,
    user_agent text,
    browser text,
    os text
);
ALTER TABLE ONLY user_login_events
    ADD CONSTRAINT user_login_events_pkey PRIMARY KEY (id);
CREATE INDEX idx_login_events_fail ON user_login_events USING btree (username, occurred_at) WHERE (NOT success);
CREATE INDEX idx_login_events_user_time ON user_login_events USING btree (username, occurred_at DESC);
CREATE TABLE user_totp (
    username text NOT NULL,
    secret text NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    confirmed_at timestamp with time zone
);
ALTER TABLE ONLY user_totp
    ADD CONSTRAINT user_totp_pkey PRIMARY KEY (username);
CREATE TABLE totp_recovery_codes (
    id uuid NOT NULL,
    username text NOT NULL,
    code_hash text NOT NULL,
    used_at timestamp with time zone
);
ALTER TABLE ONLY totp_recovery_codes
    ADD CONSTRAINT totp_recovery_codes_pkey PRIMARY KEY (id);
CREATE INDEX idx_recovery_user ON totp_recovery_codes USING btree (username);
CREATE TABLE oidc_role_grants (
    id uuid NOT NULL,
    username text NOT NULL,
    role text NOT NULL,
    note text,
    applied_at timestamp with time zone,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE ONLY oidc_role_grants
    ADD CONSTRAINT oidc_role_grants_pkey PRIMARY KEY (id);
ALTER TABLE ONLY oidc_role_grants
    ADD CONSTRAINT oidc_role_grants_username_key UNIQUE (username);",
    ),
    // Долгоживущие API-токены (`mytask_*`) для агентов/интеграций. Личность
    // владельца хранится снимком (uid/username/name/role) на момент создания —
    // auth-путь не ходит в справочник пользователей.
    Migration::new(
        "2026-08-03-000000_api_tokens",
        "CREATE TABLE api_tokens (
    id uuid NOT NULL,
    user_id text NOT NULL,
    username text NOT NULL,
    owner_name text NOT NULL,
    name text NOT NULL,
    role text NOT NULL,
    token_hash text NOT NULL,
    expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted boolean DEFAULT false NOT NULL,
    CONSTRAINT api_tokens_pkey PRIMARY KEY (id)
);
CREATE UNIQUE INDEX idx_api_tokens_hash ON api_tokens USING btree (token_hash);
CREATE INDEX idx_api_tokens_user ON api_tokens USING btree (user_id);",
    ),
    // Аватар пользователя (ключ/URL картинки в общем хранилище). Nullable —
    // у большинства учёток аватара нет, фронт показывает инициалы.
    Migration::new(
        "2026-08-08-000000_local_users_avatar",
        "ALTER TABLE local_users ADD COLUMN IF NOT EXISTS avatar_url text;",
    ),
    // Часовой пояс человека (IANA, напр. Europe/Moscow). Nullable — у старых
    // учёток его нет, тогда считаем по умолчанию сервера.
    //
    // Зачем поясу жить НА СЕРВЕРЕ, а не только на экране: напоминания о сроках
    // считают КАЛЕНДАРНЫЕ сутки («срок сегодня», «срок завтра»), а календарь у
    // каждого свой. Пока пояс лежал в localStorage браузера, обход мерил всех
    // одним сдвигом — и у тех, кто не в нём, слова расходились с их же датой.
    Migration::new(
        "2026-08-22-000000_local_users_timezone",
        "ALTER TABLE local_users ADD COLUMN IF NOT EXISTS timezone text;",
    ),
    // Пометка «унаследованный» токен: перенесён из прежней системы. Работает,
    // но в интерфейсе просит ротацию; после ротации заменяется нативным.
    Migration::new(
        "2026-08-08-000001_api_tokens_legacy",
        "ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS legacy boolean DEFAULT false NOT NULL;",
    ),
    // Отметка последнего использования. Без неё владелец нескольких токенов не
    // может ответить на простой вопрос «а какой из них сейчас работает» —
    // секрет в базе не хранится, сравнить не с чем.
    Migration::new(
        "2026-08-11-000000_api_tokens_last_used",
        "ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS last_used_at timestamp with time zone;",
    ),
    // Область токена и объекты, созданные им: токен ИИ-помощника создаёт
    // черновики от имени человека и правит только то, что создал сам.
    Migration::new(
        "2026-11-13-000000_api_tokens_scope",
        "ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS scope text DEFAULT 'full' NOT NULL;
CREATE TABLE IF NOT EXISTS api_token_objects (
    token_id uuid NOT NULL,
    object_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT api_token_objects_pkey PRIMARY KEY (token_id, object_id)
);",
    ),
    // Старые сроки за пределами Jiff не читаются. Берём Timestamp::MAX,
    // усечённый до микросекунд PostgreSQL.
    Migration::new(
        "2026-12-14-000000_api_tokens_expiry_jiff",
        "UPDATE api_tokens
SET expires_at = TIMESTAMPTZ '9999-12-30 22:00:00.999999+00'
WHERE expires_at > TIMESTAMPTZ '9999-12-30 22:00:00.999999+00';",
    ),
];

pub(crate) static MANAGED: std::sync::LazyLock<Vec<Migration>> = std::sync::LazyLock::new(|| {
    let mut migrations = MIGRATIONS.to_vec();
    migrations.extend([
        Migration::new("2026-12-14-010000_auth_sessions", crate::sessions::SQL),
        Migration::new("2026-12-14-010001_auth_passwords", crate::password::SQL),
        Migration::new("2026-12-14-010002_auth_attempts", crate::attempts::SQL),
        Migration::new(
            "2026-12-15-010000_auth_rename",
            "CREATE FUNCTION svod_auth_rename() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE user_totp SET username=NEW.username WHERE username=OLD.username;
    UPDATE totp_recovery_codes SET username=NEW.username WHERE username=OLD.username;
    UPDATE user_login_events SET username=NEW.username WHERE username=OLD.username;
    RETURN NULL;
END $$;
CREATE TRIGGER svod_auth_username_changed AFTER UPDATE OF username ON local_users
FOR EACH ROW WHEN (OLD.username IS DISTINCT FROM NEW.username)
EXECUTE FUNCTION svod_auth_rename();",
        ),
    ]);
    migrations
});

#[cfg(test)]
mod tests {
    use super::*;
    use diesel::sql_types::{Nullable, Timestamptz};
    use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
    use jiff::{SignedDuration, Timestamp};

    #[derive(diesel::QueryableByName)]
    struct Expiry {
        #[diesel(sql_type = Nullable<Timestamptz>)]
        expires_at: Option<Timestamp>,
    }

    #[test]
    #[ignore = "требуется изолированный PostgreSQL (SVOD_TEST_DATABASE_URL)"]
    fn clamps_legacy_api_token_expiry_in_postgres() -> anyhow::Result<()> {
        let url = std::env::var("SVOD_TEST_DATABASE_URL")?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let mut conn = AsyncPgConnection::establish(&url).await?;
                conn.batch_execute(
                    "SET search_path TO pg_temp;
CREATE TEMP TABLE api_tokens (id integer PRIMARY KEY, expires_at timestamptz);
INSERT INTO api_tokens (id, expires_at) VALUES
    (1, TIMESTAMPTZ '9999-12-31 23:59:59+00'),
    (2, TIMESTAMPTZ '9999-12-30 22:00:01+00'),
    (3, 'infinity'),
    (4, TIMESTAMPTZ '9999-12-30 22:00:00.999999+00'),
    (5, TIMESTAMPTZ '2099-12-31 13:15:00.123456+03'),
    (6, TIMESTAMPTZ '2001-01-01 00:00:00+00'),
    (7, NULL);",
                )
                .await?;

                let migration = MIGRATIONS
                    .iter()
                    .find(|m| m.version == "2026-12-14-000000_api_tokens_expiry_jiff")
                    .ok_or_else(|| anyhow::anyhow!("missing expiry migration"))?;
                conn.batch_execute(migration.sql).await?;

                let rows = diesel::sql_query("SELECT expires_at FROM api_tokens ORDER BY id")
                    .load::<Expiry>(&mut conn)
                    .await?;
                let max = Timestamp::MAX - SignedDuration::from_nanos(999);
                assert_eq!(
                    rows.into_iter()
                        .map(|row| row.expires_at)
                        .collect::<Vec<_>>(),
                    vec![
                        Some(max),
                        Some(max),
                        Some(max),
                        Some(max),
                        Some("2099-12-31T10:15:00.123456Z".parse()?),
                        Some("2001-01-01T00:00:00Z".parse()?),
                        None,
                    ],
                );
                Ok(())
            })
    }
}
