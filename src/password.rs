use std::{env, str::FromStr};

use anyhow::{Context, ensure};
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::{Error as HashError, SaltString},
};
use axum::{Json, extract::State, http::StatusCode};
use axum_extra::extract::cookie::CookieJar;
use diesel::{
    OptionalExtension, sql_query,
    sql_types::{BigInt, Bool, Nullable, Text, Uuid as SqlUuid},
};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use serde::Deserialize;
use svod_kernel::{
    error::{ApiResult, AppError},
    session::CurrentUser,
    storage::{PgPool, Storage, internal},
};
use utoipa::ToSchema;
use uuid::Uuid;

pub(crate) const SQL: &str = "
ALTER TABLE local_users ADD COLUMN password_changed_at timestamptz;
CREATE TABLE auth_password_history (
    user_id uuid NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
    id bigint GENERATED ALWAYS AS IDENTITY,
    password_hash text NOT NULL,
    PRIMARY KEY (user_id, id)
);
";

pub struct PasswordPolicy {
    min_length: usize,
    max_length: usize,
    require_uppercase: bool,
    require_lowercase: bool,
    require_digit: bool,
    require_special: bool,
    history: u32,
    max_age_days: u32,
    argon2: Params,
}

svod_kernel::port!(PasswordPolicy, "PasswordPolicy");

impl PasswordPolicy {
    pub(crate) async fn for_new_user(cx: &crate::AuthCtx, password: String) -> ApiResult<String> {
        if let Some(policy) = cx.platform.get::<Self>() {
            policy.hash(password).await
        } else {
            crate::user_admin::check_password(&password)?;
            Ok(password_auth::generate_hash(password))
        }
    }

    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_config(|key| match env::var(key) {
            Ok(value) => Ok(Some(value)),
            Err(env::VarError::NotPresent) => Ok(None),
            Err(error) => Err(error).with_context(|| format!("invalid {key}")),
        })
    }

    fn from_config(
        mut read: impl FnMut(&str) -> anyhow::Result<Option<String>>,
    ) -> anyhow::Result<Self> {
        fn setting<T: FromStr>(
            read: &mut impl FnMut(&str) -> anyhow::Result<Option<String>>,
            key: &str,
            default: T,
        ) -> anyhow::Result<T> {
            match read(key)? {
                Some(value) => value.parse().map_err(|_| anyhow::anyhow!("invalid {key}")),
                None => Ok(default),
            }
        }

        let min_length = setting(&mut read, "SVOD_PASSWORD_MIN_LENGTH", 12)?;
        let max_length = setting(&mut read, "SVOD_PASSWORD_MAX_LENGTH", 128)?;
        ensure!(
            min_length > 0 && min_length <= max_length,
            "SVOD_PASSWORD_MIN_LENGTH must be positive and no greater than SVOD_PASSWORD_MAX_LENGTH"
        );
        let require_uppercase = setting(&mut read, "SVOD_PASSWORD_REQUIRE_UPPERCASE", true)?;
        let require_lowercase = setting(&mut read, "SVOD_PASSWORD_REQUIRE_LOWERCASE", true)?;
        let require_digit = setting(&mut read, "SVOD_PASSWORD_REQUIRE_DIGIT", true)?;
        let require_special = setting(&mut read, "SVOD_PASSWORD_REQUIRE_SPECIAL", true)?;
        let classes = [
            require_uppercase,
            require_lowercase,
            require_digit,
            require_special,
        ];
        ensure!(
            max_length >= classes.into_iter().filter(|enabled| *enabled).count(),
            "SVOD_PASSWORD_MAX_LENGTH is too small for the required character classes"
        );
        let history = setting(&mut read, "SVOD_PASSWORD_HISTORY", 5)?;
        let max_age_days = setting(&mut read, "SVOD_PASSWORD_MAX_AGE_DAYS", 0)?;
        let m_cost = setting(
            &mut read,
            "SVOD_PASSWORD_ARGON2_M_COST",
            Params::DEFAULT_M_COST,
        )?;
        let t_cost = setting(
            &mut read,
            "SVOD_PASSWORD_ARGON2_T_COST",
            Params::DEFAULT_T_COST,
        )?;
        let p_cost = setting(
            &mut read,
            "SVOD_PASSWORD_ARGON2_P_COST",
            Params::DEFAULT_P_COST,
        )?;
        ensure!(
            p_cost <= Params::MAX_P_COST,
            "SVOD_PASSWORD_ARGON2_P_COST exceeds the Argon2 parallelism limit"
        );
        let argon2 = Params::new(m_cost, t_cost, p_cost, None).map_err(|error| {
            anyhow::anyhow!("invalid SVOD_PASSWORD_ARGON2_* parameters: {error}")
        })?;
        Ok(Self {
            min_length,
            max_length,
            require_uppercase,
            require_lowercase,
            require_digit,
            require_special,
            history,
            max_age_days,
            argon2,
        })
    }

    fn validate(&self, password: &str) -> ApiResult<()> {
        let mut length = 0;
        let mut upper = false;
        let mut lower = false;
        let mut digit = false;
        let mut special = false;
        for c in password.chars() {
            length += 1;
            if length > self.max_length {
                break;
            }
            upper |= c.is_uppercase();
            lower |= c.is_lowercase();
            digit |= c.is_ascii_digit();
            special |= c.is_ascii_punctuation();
        }
        let error = if length < self.min_length || length > self.max_length {
            format!(
                "Длина пароля: от {} до {} символов",
                self.min_length, self.max_length
            )
        } else if self.require_uppercase && !upper {
            "Пароль должен содержать заглавную букву".into()
        } else if self.require_lowercase && !lower {
            "Пароль должен содержать строчную букву".into()
        } else if self.require_digit && !digit {
            "Пароль должен содержать цифру от 0 до 9".into()
        } else if self.require_special && !special {
            "Пароль должен содержать знак пунктуации ASCII".into()
        } else {
            return Ok(());
        };
        Err(AppError::BadRequest(error))
    }

    pub async fn hash(&self, password: String) -> ApiResult<String> {
        self.validate(&password)?;
        let params = self.argon2.clone();
        tokio::task::spawn_blocking(move || hash_password(&password, params))
            .await
            .map_err(internal)?
    }

    pub async fn verify(&self, password: String, hash: String) -> ApiResult<bool> {
        tokio::task::spawn_blocking(move || matches_password(&password, &hash))
            .await
            .map_err(internal)?
    }

    pub async fn check_age(&self, pool: &PgPool, uid: Uuid) -> ApiResult<()> {
        if self.max_age_days == 0 {
            return Ok(());
        }
        let mut conn = pool.get().await.map_err(internal)?;
        self.check_age_on(&mut conn, uid).await
    }

    async fn check_age_on(&self, conn: &mut AsyncPgConnection, uid: Uuid) -> ApiResult<()> {
        let row: PasswordAge = sql_query(
            "SELECT EXTRACT(EPOCH FROM (statement_timestamp() - COALESCE(password_changed_at, created_at)))
                    >= $2::bigint * 86400 AS expired
             FROM local_users WHERE id = $1 AND active AND source = 'local'",
        )
        .bind::<SqlUuid, _>(uid)
        .bind::<BigInt, _>(i64::from(self.max_age_days))
        .get_result(conn)
        .await
        .optional()
        .map_err(internal)?
        .ok_or(AppError::NotFound)?;
        if row.expired {
            return Err(AppError::Conflict("Срок действия пароля истёк".into()));
        }
        Ok(())
    }

    /// `current = None` is reserved for an already-authorized administrative reset.
    pub async fn change(
        &self,
        pool: &PgPool,
        uid: Uuid,
        current: Option<String>,
        password: String,
    ) -> ApiResult<()> {
        let mut conn = pool.get().await.map_err(internal)?;
        self.change_on(&mut conn, uid, current, password).await
    }

    async fn change_on(
        &self,
        conn: &mut AsyncPgConnection,
        uid: Uuid,
        current: Option<String>,
        password: String,
    ) -> ApiResult<()> {
        self.validate(&password)?;
        conn.transaction::<_, anyhow::Error, _>(async move |conn| {
            let row: StoredPassword = sql_query(
                "SELECT password_hash FROM local_users
                 WHERE id = $1 AND source = 'local' AND (active OR $2) FOR UPDATE",
            )
            .bind::<SqlUuid, _>(uid)
            .bind::<Bool, _>(current.is_none())
            .get_result(conn)
            .await
            .optional()?
            .ok_or(AppError::NotFound)?;
            let previous = row.password_hash.filter(|hash| !hash.is_empty());
            let history = if self.history == 0 {
                Vec::new()
            } else {
                sql_query(
                    "SELECT password_hash FROM auth_password_history WHERE user_id = $1
                     ORDER BY id DESC LIMIT $2",
                )
                .bind::<SqlUuid, _>(uid)
                .bind::<BigInt, _>(i64::from(self.history))
                .load::<HistoricalPassword>(conn)
                .await?
            };
            let params = self.argon2.clone();
            let (new_hash, previous) = tokio::task::spawn_blocking(move || {
                if let Some(current) = current {
                    match previous.as_deref() {
                        Some(hash) if matches_password(&current, hash)? => (),
                        _ => return Err(AppError::BadRequest("Неверный текущий пароль".into())),
                    }
                }
                for hash in previous.iter().chain(history.iter().map(|row| &row.password_hash)) {
                    if matches_password(&password, hash)? {
                        return Err(AppError::Conflict("Этот пароль уже использовался".into()));
                    }
                }
                Ok::<_, AppError>((hash_password(&password, params)?, previous))
            })
            .await??;

            if let Some(previous) = previous.filter(|_| self.history > 0) {
                sql_query("INSERT INTO auth_password_history (user_id, password_hash) VALUES ($1, $2)")
                    .bind::<SqlUuid, _>(uid)
                    .bind::<Text, _>(previous)
                    .execute(conn)
                    .await?;
            }
            sql_query(
                "DELETE FROM auth_password_history WHERE user_id = $1 AND id IN (
                    SELECT id FROM auth_password_history WHERE user_id = $1 ORDER BY id DESC OFFSET $2
                 )",
            )
            .bind::<SqlUuid, _>(uid)
            .bind::<BigInt, _>(i64::from(self.history))
            .execute(conn)
            .await?;
            sql_query(
                "UPDATE local_users SET password_hash = $2, password_changed_at = statement_timestamp()
                 WHERE id = $1",
            )
            .bind::<SqlUuid, _>(uid)
            .bind::<Text, _>(new_hash)
            .execute(conn)
            .await?;
            sql_query(
                "UPDATE auth_sessions SET revoked_at = statement_timestamp(), revoke_reason = 'password_changed'
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind::<SqlUuid, _>(uid)
            .execute(conn)
            .await?;
            Ok(())
        })
        .await
        .map_err(|error| match error.downcast::<AppError>() {
            Ok(app_error) => app_error,
            Err(error) => internal(error),
        })
    }
}

fn matches_password(password: &str, hash: &str) -> ApiResult<bool> {
    let hash = PasswordHash::new(hash).map_err(internal)?;
    if hash.hash.is_none() || hash.salt.is_none() {
        return Err(internal("incomplete password hash"));
    }
    match Argon2::default().verify_password(password.as_bytes(), &hash) {
        Ok(()) => Ok(true),
        Err(HashError::Password) => Ok(false),
        Err(error) => Err(internal(error)),
    }
}

fn hash_password(password: &str, params: Params) -> ApiResult<String> {
    let salt = SaltString::encode_b64(Uuid::new_v4().as_bytes()).map_err(internal)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(internal)
}

#[derive(diesel::QueryableByName)]
struct PasswordAge {
    #[diesel(sql_type = Bool)]
    expired: bool,
}

#[derive(diesel::QueryableByName)]
struct StoredPassword {
    #[diesel(sql_type = Nullable<Text>)]
    password_hash: Option<String>,
}

#[derive(diesel::QueryableByName)]
struct HistoricalPassword {
    #[diesel(sql_type = Text)]
    password_hash: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub password: String,
}

#[utoipa::path(
    post, path = "/api/v1/auth/password/change", tag = "auth",
    request_body = ChangePasswordRequest,
    responses(
        (status = 204), (status = 400), (status = 401), (status = 404), (status = 409),
        (status = 503)
    )
)]
pub(crate) async fn change_password(
    State(cx): State<crate::AuthCtx>,
    CurrentUser(user): CurrentUser,
    jar: CookieJar,
    Json(req): Json<ChangePasswordRequest>,
) -> ApiResult<(StatusCode, CookieJar)> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let uid = Uuid::parse_str(user.uid()).map_err(|_| AppError::NotFound)?;
    let storage = cx.platform.require::<Storage>();
    let pool = storage
        .pool()
        .ok_or_else(|| AppError::NotConfigured("Смена пароля без PostgreSQL недоступна".into()))?;
    cx.platform
        .require::<PasswordPolicy>()
        .change(pool, uid, Some(req.current_password), req.password)
        .await?;
    Ok((
        StatusCode::NO_CONTENT,
        cx.platform
            .require::<crate::sessions::Sessions>()
            .clear(jar),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel_async::SimpleAsyncConnection;

    #[test]
    fn validates_config_and_counts_unicode_characters() -> anyhow::Result<()> {
        let policy = PasswordPolicy::from_config(|_| Ok(None))?;
        assert!(policy.validate("Яя1!яяяяяяяя").is_ok());
        assert!(policy.validate("Яя1!яяяяяяя").is_err());
        assert!(policy.validate(&format!("Яя1!{}", "я".repeat(124))).is_ok());
        assert!(
            policy
                .validate(&format!("Яя1!{}", "я".repeat(125)))
                .is_err()
        );
        for invalid in [
            "яя1!яяяяяяяя",
            "ЯЯ1!ЯЯЯЯЯЯЯЯ",
            "Яяa!яяяяяяяя",
            "Яя1 яяяяяяяя",
        ] {
            assert!(policy.validate(invalid).is_err());
        }
        for (invalid, value) in [
            ("SVOD_PASSWORD_MIN_LENGTH", "129"),
            ("SVOD_PASSWORD_REQUIRE_SPECIAL", "maybe"),
            ("SVOD_PASSWORD_HISTORY", "-1"),
            ("SVOD_PASSWORD_MAX_AGE_DAYS", "yesterday"),
            ("SVOD_PASSWORD_ARGON2_T_COST", "0"),
            ("SVOD_PASSWORD_ARGON2_M_COST", "7"),
            ("SVOD_PASSWORD_ARGON2_P_COST", "4294967295"),
        ] {
            assert!(
                PasswordPolicy::from_config(|key| Ok((key == invalid).then(|| value.into())))
                    .is_err()
            );
        }
        let lenient = PasswordPolicy::from_config(|key| {
            Ok(match key {
                "SVOD_PASSWORD_MIN_LENGTH" | "SVOD_PASSWORD_MAX_LENGTH" => Some("1".into()),
                key if key.starts_with("SVOD_PASSWORD_REQUIRE_") => Some("false".into()),
                _ => None,
            })
        })?;
        assert!(lenient.validate("я").is_ok());
        Ok(())
    }

    #[test]
    fn verifies_legacy_passwords_and_honors_argon2_costs() -> anyhow::Result<()> {
        let policy = test_policy()?;
        runtime()?.block_on(async {
            let old = password_auth::generate_hash("short");
            assert!(policy.verify("short".into(), old.clone()).await?);
            assert!(!policy.verify("wrong".into(), old).await?);
            assert!(policy.hash("short".into()).await.is_err());
            let first = policy.hash("NewPassword1!".into()).await?;
            let second = policy.hash("NewPassword1!".into()).await?;
            assert!(first.starts_with("$argon2id$v=19$m=8,t=1,p=1$"));
            assert_ne!(first, second);
            assert!(password_auth::verify_password("NewPassword1!", &first).is_ok());
            Ok(())
        })
    }

    #[test]
    #[ignore = "requires SVOD_TEST_DATABASE_URL (isolated temporary tables)"]
    fn changes_password_history_age_and_sessions_atomically() -> anyhow::Result<()> {
        let url = env::var("SVOD_TEST_DATABASE_URL")?;
        let policy = test_policy()?;
        runtime()?.block_on(async {
            let mut conn = AsyncPgConnection::establish(&url).await?;
            conn.batch_execute("SET search_path TO pg_temp;
                CREATE TEMP TABLE local_users (
                    id uuid PRIMARY KEY, password_hash text, active bool NOT NULL,
                    source text NOT NULL, created_at timestamptz NOT NULL
                );
                CREATE TEMP TABLE auth_sessions (
                    user_id uuid NOT NULL, id uuid PRIMARY KEY,
                    revoked_at timestamptz, revoke_reason text
                );").await?;
            conn.batch_execute(SQL).await?;

            let uid = Uuid::new_v4();
            let other = Uuid::new_v4();
            let legacy_password = "LegacyPassword0!";
            let first_password = "FirstPassword1!";
            let second_password = "SecondPassword2!";
            let legacy_hash = password_auth::generate_hash(legacy_password);
            sql_query("INSERT INTO local_users VALUES ($1, $2, true, 'local', now() - INTERVAL '2 days')")
                .bind::<SqlUuid, _>(uid).bind::<Text, _>(&legacy_hash).execute(&mut conn).await?;
            for owner in [uid, uid, other] {
                sql_query("INSERT INTO auth_sessions (user_id, id) VALUES ($1, $2)")
                    .bind::<SqlUuid, _>(owner).bind::<SqlUuid, _>(Uuid::new_v4()).execute(&mut conn).await?;
            }
            assert!(matches!(policy.check_age_on(&mut conn, uid).await, Err(AppError::Conflict(_))));

            conn.batch_execute("ALTER TABLE auth_sessions ADD CONSTRAINT test_revoke_failure CHECK (revoked_at IS NULL)").await?;
            assert!(matches!(policy.change_on(&mut conn, uid, Some(legacy_password.into()), first_password.into()).await, Err(AppError::Internal(_))));
            conn.batch_execute("ALTER TABLE auth_sessions DROP CONSTRAINT test_revoke_failure").await?;
            let attempted_history: Vec<HistoricalPassword> = sql_query("SELECT password_hash FROM auth_password_history").load(&mut conn).await?;
            assert!(attempted_history.is_empty());
            assert!(matches!(policy.check_age_on(&mut conn, uid).await, Err(AppError::Conflict(_))));
            policy.change_on(&mut conn, uid, Some(legacy_password.into()), first_password.into()).await?;
            policy.check_age_on(&mut conn, uid).await?;
            assert!(matches!(policy.change_on(&mut conn, uid, Some(legacy_password.into()), second_password.into()).await, Err(AppError::BadRequest(_))));
            assert!(matches!(policy.change_on(&mut conn, uid, None, legacy_password.into()).await, Err(AppError::Conflict(_))));

            #[derive(diesel::QueryableByName)]
            struct Session {
                #[diesel(sql_type = SqlUuid)]
                user_id: Uuid,
                #[diesel(sql_type = Nullable<Text>)]
                revoke_reason: Option<String>,
            }
            let sessions: Vec<Session> = sql_query("SELECT user_id, revoke_reason FROM auth_sessions WHERE revoked_at IS NOT NULL")
                .load(&mut conn).await?;
            assert_eq!(sessions.len(), 2);
            assert!(sessions.iter().all(|session| session.user_id == uid && session.revoke_reason.as_deref() == Some("password_changed")));

            policy.change_on(&mut conn, uid, None, second_password.into()).await?;
            policy.change_on(&mut conn, uid, None, legacy_password.into()).await?;
            Ok(())
        })
    }

    fn test_policy() -> anyhow::Result<PasswordPolicy> {
        PasswordPolicy::from_config(|key| {
            Ok(match key {
                "SVOD_PASSWORD_ARGON2_M_COST" => Some("8".into()),
                "SVOD_PASSWORD_ARGON2_T_COST"
                | "SVOD_PASSWORD_HISTORY"
                | "SVOD_PASSWORD_MAX_AGE_DAYS" => Some("1".into()),
                _ => None,
            })
        })
    }

    fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }
}
