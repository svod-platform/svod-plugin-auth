use std::borrow::Cow;
use std::env::{self, VarError};
use std::net::IpAddr;

use diesel::result::Error as DbError;
use diesel::sql_query;
use diesel::sql_types::{Binary, Bool, Integer};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::storage::{PgPool, internal};

pub(crate) const SQL: &str = "
CREATE TABLE auth_attempts (
    fingerprint bytea PRIMARY KEY,
    expires_at timestamptz NOT NULL,
    hits timestamptz[] NOT NULL DEFAULT '{}',
    failures integer NOT NULL DEFAULT 0,
    blocked_until timestamptz NOT NULL DEFAULT '-infinity'
);
CREATE INDEX auth_attempts_expires_at_idx ON auth_attempts (expires_at);";

// Cover the pre2fa cookie lifetime plus JWT validation leeway.
const CHALLENGE_TTL_SECS: i32 = 600;
// Cover all three accepted 30-second TOTP steps.
const TOTP_REPLAY_TTL_SECS: i32 = 90;

#[derive(Debug)]
pub(crate) enum AttemptError {
    Limited,
    Api(AppError),
}

impl From<AppError> for AttemptError {
    fn from(error: AppError) -> Self {
        Self::Api(error)
    }
}

pub(crate) struct Attempts {
    pool: PgPool,
    fingerprints: Fingerprints,
    limits: Limits,
}

svod_kernel::port!(Attempts, "AuthAttempts");

struct Window {
    limit: i32,
    seconds: i32,
}

struct Limits {
    ip: Window,
    totp: Window,
    password_threshold: i32,
    password_min_delay: i32,
    password_max_delay: i32,
    password_ttl: i32,
}

fn bounded(
    name: &str,
    value: Result<String, VarError>,
    default: i32,
    max: i32,
) -> anyhow::Result<i32> {
    match value {
        Ok(value) => value
            .trim()
            .parse::<i32>()
            .ok()
            .filter(|value| (1..=max).contains(value))
            .ok_or_else(|| anyhow::anyhow!("{name} must be an integer between 1 and {max}")),
        Err(VarError::NotPresent) => Ok(default),
        Err(VarError::NotUnicode(_)) => anyhow::bail!("{name} must be valid UTF-8"),
    }
}

impl Limits {
    fn from_env() -> anyhow::Result<Self> {
        let get = |name, default, max| bounded(name, env::var(name), default, max);
        let limits = Self {
            ip: Window {
                limit: get("SVOD_AUTH_IP_LIMIT", 30, 1_000)?,
                seconds: get("SVOD_AUTH_IP_WINDOW_SECS", 60, 86_400)?,
            },
            totp: Window {
                limit: get("SVOD_AUTH_TOTP_LIMIT", 5, 1_000)?,
                seconds: get("SVOD_AUTH_TOTP_WINDOW_SECS", 300, 86_400)?,
            },
            password_threshold: get("SVOD_AUTH_PASSWORD_THRESHOLD", 5, 1_000)?,
            password_min_delay: get("SVOD_AUTH_PASSWORD_MIN_DELAY_SECS", 30, 86_400)?,
            password_max_delay: get("SVOD_AUTH_PASSWORD_MAX_DELAY_SECS", 900, 86_400)?,
            password_ttl: get("SVOD_AUTH_PASSWORD_TTL_SECS", 3_600, 604_800)?,
        };
        anyhow::ensure!(
            limits.password_min_delay <= limits.password_max_delay,
            "SVOD_AUTH_PASSWORD_MIN_DELAY_SECS must not exceed SVOD_AUTH_PASSWORD_MAX_DELAY_SECS"
        );
        anyhow::ensure!(
            limits.password_max_delay < limits.password_ttl,
            "SVOD_AUTH_PASSWORD_TTL_SECS must exceed SVOD_AUTH_PASSWORD_MAX_DELAY_SECS"
        );
        Ok(limits)
    }
}

struct Fingerprints(Hmac<Sha256>);

impl Fingerprints {
    fn new(secret: &[u8]) -> anyhow::Result<Self> {
        Ok(Self(Hmac::new_from_slice(secret)?))
    }

    fn hash(&self, domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = self.0.clone();
        mac.update(domain);
        mac.update(&[0]);
        for part in parts {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }
}

fn normalize(identifier: &str) -> Cow<'_, str> {
    let identifier = identifier.trim();
    if identifier
        .bytes()
        .all(|byte| byte.is_ascii() && !byte.is_ascii_uppercase())
    {
        Cow::Borrowed(identifier)
    } else {
        Cow::Owned(identifier.to_lowercase())
    }
}

impl Attempts {
    pub(crate) fn from_env(pool: PgPool) -> anyhow::Result<Self> {
        let secret = env::var("AUTH_SECRET")
            .map_err(|_| anyhow::anyhow!("AUTH_SECRET must be set and valid UTF-8"))?;
        anyhow::ensure!(!secret.trim().is_empty(), "AUTH_SECRET must not be blank");
        Ok(Self {
            pool,
            fingerprints: Fingerprints::new(secret.as_bytes())?,
            limits: Limits::from_env()?,
        })
    }

    pub(crate) async fn login(&self, ip: Option<IpAddr>, login: &str) -> Result<(), AttemptError> {
        let ip_key = self.ip_key(ip);
        let mut conn = self.pool.get().await.map_err(internal)?;
        Self::take(&mut conn, &ip_key, &self.limits.ip).await?;

        #[derive(diesel::QueryableByName)]
        struct PasswordLock {
            #[diesel(sql_type = Bool)]
            blocked: bool,
        }

        let key = self.password_key(login);
        let lock = sql_query(
            "SELECT EXISTS (
                 SELECT 1 FROM auth_attempts
                 WHERE fingerprint = $1 AND blocked_until > clock_timestamp()
             ) AS blocked",
        )
        .bind::<Binary, _>(key.as_slice())
        .get_result::<PasswordLock>(&mut *conn)
        .await
        .map_err(internal)?;
        if lock.blocked {
            Err(AttemptError::Limited)
        } else {
            Ok(())
        }
    }

    pub(crate) async fn failed(&self, login: &str) -> ApiResult<()> {
        let key = self.password_key(login);
        let mut conn = self.pool.get().await.map_err(internal)?;
        sql_query(
            "INSERT INTO auth_attempts AS previous (fingerprint, expires_at, failures, blocked_until)
             SELECT $1, ts + $5 * interval '1 second', 1,
                    CASE WHEN $2 = 1 THEN ts + $3 * interval '1 second' ELSE '-infinity' END
             FROM (SELECT clock_timestamp() AS ts) AS moment WHERE true
             ON CONFLICT (fingerprint) DO UPDATE SET (expires_at, failures, blocked_until) = (
                 SELECT ts + $5 * interval '1 second', failure_count,
                        CASE WHEN failure_count >= $2 THEN ts + interval '1 second' *
                            least($4::bigint, $3::bigint * (1::bigint << least(failure_count - $2, 30)))
                        ELSE '-infinity' END
                 FROM (SELECT clock_timestamp() AS ts) AS moment
                 CROSS JOIN LATERAL (
                     SELECT CASE WHEN previous.expires_at <= ts THEN 1
                                 ELSE least(previous.failures + 1, $2 + 30) END AS failure_count
                 ) AS updated
             ) WHERE previous.blocked_until <= clock_timestamp()",
        )
        .bind::<Binary, _>(key.as_slice())
        .bind::<Integer, _>(self.limits.password_threshold)
        .bind::<Integer, _>(self.limits.password_min_delay)
        .bind::<Integer, _>(self.limits.password_max_delay)
        .bind::<Integer, _>(self.limits.password_ttl)
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
        Ok(())
    }

    pub(crate) async fn success(&self, login: &str) -> ApiResult<()> {
        let key = self.password_key(login);
        let mut conn = self.pool.get().await.map_err(internal)?;
        sql_query("DELETE FROM auth_attempts WHERE fingerprint = $1")
            .bind::<Binary, _>(key.as_slice())
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        Ok(())
    }

    pub(crate) async fn factor(&self, username: &str) -> Result<(), AttemptError> {
        let username = normalize(username);
        let key = self
            .fingerprints
            .hash(b"totp-limit", &[username.as_bytes()]);
        let mut conn = self.pool.get().await.map_err(internal)?;
        Self::take(&mut conn, &key, &self.limits.totp).await
    }

    pub(crate) async fn consume_factor(
        &self,
        username: &str,
        challenge: &str,
        code: &str,
    ) -> ApiResult<()> {
        let username = normalize(username);
        let challenge_key = self
            .fingerprints
            .hash(b"challenge", &[challenge.as_bytes()]);
        let code_key = self.fingerprints.hash(
            b"totp-replay",
            &[username.as_bytes(), code.trim().as_bytes()],
        );
        let mut conn = self.pool.get().await.map_err(internal)?;
        let result = (*conn)
            .transaction::<_, DbError, _>(async |conn| {
                let written = sql_query(
                    "INSERT INTO auth_attempts AS previous (fingerprint, expires_at)
                     SELECT fingerprint, clock_timestamp() + seconds * interval '1 second'
                     FROM (VALUES ($1, $2), ($3, $4)) AS markers(fingerprint, seconds)
                     ORDER BY fingerprint
                     ON CONFLICT (fingerprint) DO UPDATE
                     SET expires_at = clock_timestamp() + interval '1 second' *
                         CASE WHEN EXCLUDED.fingerprint = $1 THEN $2 ELSE $4 END
                     WHERE previous.expires_at <= clock_timestamp()",
                )
                .bind::<Binary, _>(challenge_key.as_slice())
                .bind::<Integer, _>(CHALLENGE_TTL_SECS)
                .bind::<Binary, _>(code_key.as_slice())
                .bind::<Integer, _>(TOTP_REPLAY_TTL_SECS)
                .execute(conn)
                .await?;
                if written == 2 {
                    Ok(())
                } else {
                    Err(DbError::RollbackTransaction)
                }
            })
            .await;
        match result {
            Err(DbError::RollbackTransaction) => Err(AppError::Unauthorized),
            other => other.map_err(internal),
        }
    }

    fn ip_key(&self, ip: Option<IpAddr>) -> [u8; 32] {
        match ip.map(|ip| ip.to_canonical()) {
            Some(IpAddr::V4(ip)) => self.fingerprints.hash(b"ip", &[&ip.octets()]),
            Some(IpAddr::V6(ip)) => self.fingerprints.hash(b"ip", &[&ip.octets()]),
            None => self.fingerprints.hash(b"ip", &[]),
        }
    }

    fn password_key(&self, login: &str) -> [u8; 32] {
        self.fingerprints
            .hash(b"password", &[normalize(login).as_bytes()])
    }

    async fn take(
        conn: &mut AsyncPgConnection,
        key: &[u8],
        window: &Window,
    ) -> Result<(), AttemptError> {
        // Sweep with bounded work and without waiting on another request's rows.
        sql_query(
            "DELETE FROM auth_attempts WHERE fingerprint IN (
                 SELECT fingerprint FROM auth_attempts WHERE expires_at <= now()
                 ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED
             )",
        )
        .execute(conn)
        .await
        .map_err(internal)?;

        let written = sql_query(
            "INSERT INTO auth_attempts AS previous (fingerprint, expires_at, hits)
             SELECT $1, ts + $3 * interval '1 second', ARRAY[ts]
             FROM (SELECT clock_timestamp() AS ts) AS moment WHERE true
             ON CONFLICT (fingerprint) DO UPDATE SET (expires_at, hits) = (
                 SELECT ts + $3 * interval '1 second',
                        array_append(previous.hits[greatest(cardinality(previous.hits) - $2 + 2, 1):], ts)
                 FROM (SELECT clock_timestamp() AS ts) AS moment
             )
             WHERE cardinality(previous.hits) < $2 OR
                   previous.hits[cardinality(previous.hits) - $2 + 1]
                       <= clock_timestamp() - $3 * interval '1 second'",
        )
        .bind::<Binary, _>(key)
        .bind::<Integer, _>(window.limit)
        .bind::<Integer, _>(window.seconds)
        .execute(conn)
        .await
        .map_err(internal)?;
        if written == 0 {
            Err(AttemptError::Limited)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel_async::{SimpleAsyncConnection, pooled_connection::AsyncDieselConnectionManager};

    #[test]
    fn normalizes_and_separates_fingerprints() -> anyhow::Result<()> {
        assert_eq!(normalize("  ÓSCAR@Example.ORG  "), "óscar@example.org");
        let fingerprints = Fingerprints::new(b"test secret")?;
        assert_ne!(
            fingerprints.hash(b"password", &[b"alice"]),
            fingerprints.hash(b"totp-limit", &[b"alice"])
        );
        assert_ne!(
            fingerprints.hash(b"totp-replay", &[b"a", b"bc"]),
            fingerprints.hash(b"totp-replay", &[b"ab", b"c"])
        );
        assert_ne!(
            fingerprints.hash(b"password", &[b"alice"]),
            Fingerprints::new(b"other secret")?.hash(b"password", &[b"alice"])
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_limit_settings() -> anyhow::Result<()> {
        assert_eq!(bounded("LIMIT", Err(VarError::NotPresent), 5, 1000)?, 5);
        assert_eq!(bounded("LIMIT", Ok(" 1000 ".into()), 5, 1000)?, 1000);
        for value in ["", "0", "-1", "1.5", "1001", "99999999999999"] {
            assert!(bounded("LIMIT", Ok(value.into()), 5, 1000).is_err());
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires isolated PostgreSQL (SVOD_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
    fn postgres_attempts_are_shared_and_atomic() -> anyhow::Result<()> {
        let url = env::var("SVOD_TEST_DATABASE_URL")?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let mut admin = AsyncPgConnection::establish(&url).await?;
                let schema = format!("auth_attempts_test_{}", uuid::Uuid::new_v4().simple());
                admin
                    .batch_execute(&format!("CREATE SCHEMA {schema}"))
                    .await?;
                let result = tokio::spawn({
                    let schema = schema.clone();
                    async move { exercise_postgres(&url, &schema).await }
                })
                .await;
                let cleanup = admin
                    .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
                    .await;
                result??;
                cleanup?;
                Ok(())
            })
    }

    async fn exercise_postgres(url: &str, schema: &str) -> anyhow::Result<()> {
        use std::sync::Arc;

        let pool = PgPool::builder(AsyncDieselConnectionManager::new(url))
            .max_size(2)
            .build()?;
        {
            let mut first = pool.get().await?;
            let mut second = pool.get().await?;
            let search_path = format!("SET search_path TO {schema}");
            first.batch_execute(&search_path).await?;
            second.batch_execute(&search_path).await?;
            first.batch_execute(SQL).await?;
        }
        let attempts = Arc::new(Attempts {
            pool,
            fingerprints: Fingerprints::new(b"isolated test secret")?,
            limits: Limits {
                ip: Window {
                    limit: 2,
                    seconds: 60,
                },
                totp: Window {
                    limit: 2,
                    seconds: 300,
                },
                password_threshold: 5,
                password_min_delay: 30,
                password_max_delay: 60,
                password_ttl: 3_600,
            },
        });

        let ip = Some("192.0.2.1".parse()?);
        let mapped = Some("::ffff:192.0.2.1".parse()?);
        attempts.login(ip, "alice").await.map_err(test_error)?;
        attempts.login(mapped, "bob").await.map_err(test_error)?;
        assert!(matches!(
            attempts.login(ip, "carol").await,
            Err(AttemptError::Limited)
        ));
        attempts.login(None, "alice").await.map_err(test_error)?;

        {
            let key = attempts.ip_key(ip);
            let mut conn = attempts.pool.get().await?;
            sql_query("UPDATE auth_attempts SET hits[1] = now() - interval '61 seconds' WHERE fingerprint = $1")
                .bind::<Binary, _>(key.as_slice())
                .execute(&mut *conn)
                .await?;
        }
        attempts.login(ip, "alice").await.map_err(test_error)?;
        assert!(matches!(
            attempts.login(ip, "bob").await,
            Err(AttemptError::Limited)
        ));

        let first = tokio::spawn({
            let attempts = attempts.clone();
            async move { attempts.factor("Alice").await }
        });
        let second = tokio::spawn({
            let attempts = attempts.clone();
            async move { attempts.factor(" alice ").await }
        });
        first.await?.map_err(test_error)?;
        second.await?.map_err(test_error)?;
        assert!(matches!(
            attempts.factor("ALICE").await,
            Err(AttemptError::Limited)
        ));
        attempts.factor("bob").await.map_err(test_error)?;

        for _ in 0..4 {
            attempts.failed(" Alice ").await?;
        }
        attempts.login(None, "ALICE").await.map_err(test_error)?;
        attempts.failed("alice").await?;
        assert!(matches!(
            attempts.login(Some("192.0.2.2".parse()?), "ALICE").await,
            Err(AttemptError::Limited)
        ));
        attempts.failed("alice").await?;
        assert_eq!(password_state(&attempts, false).await?, (5, 30));
        assert_eq!(password_state(&attempts, true).await?, (5, 30));
        attempts.failed("alice").await?;
        assert_eq!(password_state(&attempts, true).await?, (6, 60));
        attempts.failed("alice").await?;
        assert_eq!(password_state(&attempts, false).await?, (7, 60));
        attempts.success(" ALICE ").await?;
        attempts.failed("alice").await?;
        attempts
            .login(Some("192.0.2.2".parse()?), "alice")
            .await
            .map_err(test_error)?;

        let first = tokio::spawn({
            let attempts = attempts.clone();
            async move { attempts.consume_factor("Alice", "first", "012345").await }
        });
        let second = tokio::spawn({
            let attempts = attempts.clone();
            async move {
                attempts
                    .consume_factor(" alice ", "second", " 012345 ")
                    .await
            }
        });
        let (winner, loser) = match (first.await?, second.await?) {
            (Ok(()), Err(AppError::Unauthorized)) => ("first", "second"),
            (Err(AppError::Unauthorized), Ok(())) => ("second", "first"),
            results => anyhow::bail!("expected one TOTP use, got {results:?}"),
        };
        assert!(matches!(
            attempts.consume_factor("alice", winner, "999999").await,
            Err(AppError::Unauthorized)
        ));
        attempts.consume_factor("alice", loser, "999999").await?;
        attempts.consume_factor("bob", "third", "012345").await?;

        {
            let mut conn = attempts.pool.get().await?;
            sql_query("UPDATE auth_attempts SET expires_at = now() - interval '1 second'")
                .execute(&mut *conn)
                .await?;
        }
        attempts.factor("alice").await.map_err(test_error)?;
        attempts.login(ip, "alice").await.map_err(test_error)?;
        attempts.consume_factor("alice", winner, "012345").await?;
        Ok(())
    }

    fn test_error(error: AttemptError) -> anyhow::Error {
        match error {
            AttemptError::Api(error) => error.into(),
            AttemptError::Limited => anyhow::anyhow!("unexpected attempt limit"),
        }
    }

    async fn password_state(attempts: &Attempts, unblock: bool) -> anyhow::Result<(i32, i32)> {
        #[derive(diesel::QueryableByName)]
        struct State {
            #[diesel(sql_type = Integer)]
            failures: i32,
            #[diesel(sql_type = Integer)]
            delay: i32,
        }
        let key = attempts.password_key("alice");
        let mut conn = attempts.pool.get().await?;
        let state = sql_query(
            "SELECT failures, 3600 - extract(epoch FROM expires_at - blocked_until)::int AS delay
             FROM auth_attempts WHERE fingerprint = $1",
        )
        .bind::<Binary, _>(key.as_slice())
        .get_result::<State>(&mut *conn)
        .await?;
        if unblock {
            sql_query("UPDATE auth_attempts SET blocked_until = now() WHERE fingerprint = $1")
                .bind::<Binary, _>(key.as_slice())
                .execute(&mut *conn)
                .await?;
        }
        Ok((state.failures, state.delay))
    }
}
