//! SVOD server-side sessions. The browser receives a random key; the database stores only its HMAC.
mod api;
pub(crate) mod login;
#[cfg(test)]
mod tests;
mod transport;

use crate::geoip::{ClientIp, GeoIp, SessionLocation};
use anyhow::{Context, ensure};
pub(crate) use api::{ManagedApi, logout, routes};

pub(crate) struct SessionSecret(String);

impl SessionSecret {
    pub(crate) fn from_env() -> anyhow::Result<Self> {
        let secret =
            svod_kernel::config::secret_var("AUTH_SECRET").context("AUTH_SECRET must be set")?;
        ensure!(
            secret.trim().len() >= 32,
            "AUTH_SECRET must contain at least 32 bytes"
        );
        Ok(Self(secret))
    }
}

impl Session for SessionSecret {
    fn signing_secret(&self) -> &str {
        &self.0
    }
}
use axum::http::HeaderMap;
use axum_extra::extract::cookie::CookieJar;
use diesel::{
    OptionalExtension, QueryableByName, sql_query,
    sql_types::{BigInt, Binary, Bool, Integer, Jsonb, Nullable, Text, Uuid as SqlUuid},
};
use diesel_async::{AsyncConnection, RunQueryDsl};
pub(crate) use login::{password_routes, totp_routes};
use std::sync::{Arc, OnceLock};
use svod_kernel::{
    error::{ApiResult, AppError},
    platform::Platform,
    session::{Session, SessionLayer, SessionLayerHost},
    storage::{PgPool, Storage, internal},
};
use transport::Policy;
use uuid::Uuid;

pub(crate) const SQL: &str = "
ALTER TABLE local_users ADD COLUMN auth_revision bigint NOT NULL DEFAULT 0;
CREATE TABLE auth_sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
    token_hash bytea UNIQUE NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    absolute_at timestamptz,
    revoked_at timestamptz,
    revoke_reason text,
    ip text,
    user_agent text,
    device text,
    location jsonb,
    timezone text,
    method text NOT NULL
);
CREATE INDEX auth_sessions_user_seen ON auth_sessions (user_id,last_seen_at DESC,id);
CREATE INDEX auth_sessions_live ON auth_sessions (user_id,created_at DESC) WHERE revoked_at IS NULL;
CREATE FUNCTION svod_auth_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.auth_revision := OLD.auth_revision + 1;
    UPDATE auth_sessions SET revoked_at=now(), revoke_reason=CASE
        WHEN NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN 'password_changed'
        WHEN NOT NEW.active THEN 'disabled'
        WHEN NEW.username = OLD.username AND NEW.role = OLD.role THEN 'credentials_changed'
        ELSE 'account_changed' END
    WHERE user_id=OLD.id AND revoked_at IS NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER svod_auth_user_updated BEFORE UPDATE ON local_users FOR EACH ROW
WHEN ((OLD.username,OLD.role,OLD.active,OLD.password_hash,OLD.source,OLD.auth_revision)
   IS DISTINCT FROM (NEW.username,NEW.role,NEW.active,NEW.password_hash,NEW.source,NEW.auth_revision))
EXECUTE FUNCTION svod_auth_revision();
CREATE FUNCTION svod_auth_factor_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (TG_OP <> 'DELETE' AND NEW.enabled) OR (TG_OP <> 'INSERT' AND OLD.enabled) THEN
        UPDATE local_users SET auth_revision=auth_revision+1 WHERE username=COALESCE(NEW.username,OLD.username);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER svod_auth_totp_updated AFTER INSERT OR UPDATE OR DELETE ON user_totp
FOR EACH ROW EXECUTE FUNCTION svod_auth_factor_changed();";

pub struct Sessions {
    pub(crate) pool: PgPool,
    policy: Policy,
    geo: OnceLock<Arc<GeoIp>>,
}
svod_kernel::port!(Sessions, "AuthSessions");

#[derive(Clone)]
pub struct Current {
    pub id: Uuid,
    pub user_id: Uuid,
    pub location: Option<SessionLocation>,
}

pub(crate) fn install(platform: &mut Platform, storage: &Storage) -> anyhow::Result<()> {
    ensure!(
        platform.get::<SessionLayerHost>().is_some(),
        "Managed auth requires a host with SessionLayer support"
    );
    let pool = storage.pool().context("Managed auth requires PostgreSQL")?;
    let secret = platform.require::<dyn Session>();
    let policy = Policy::from_env(secret.signing_secret(), platform.install().prod_mode)?;
    let sessions = Arc::new(Sessions {
        policy,
        pool: pool.clone(),
        geo: OnceLock::new(),
    });
    platform.provide::<dyn SessionLayer>(sessions.clone());
    platform.provide(sessions);
    Ok(())
}

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type=SqlUuid)]
    id: Uuid,
    #[diesel(sql_type=SqlUuid)]
    user_id: Uuid,
    #[diesel(sql_type=Text)]
    username: String,
    #[diesel(sql_type=Text)]
    name: String,
    #[diesel(sql_type=Text)]
    role: String,
    #[diesel(sql_type=Nullable<Jsonb>)]
    location: Option<serde_json::Value>,
    #[diesel(sql_type=Bool)]
    renewed: bool,
    #[diesel(sql_type=Integer)]
    ttl: i32,
}

#[derive(QueryableByName)]
struct Revision {
    #[diesel(sql_type=BigInt)]
    auth_revision: i64,
}

fn agent(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 1024)
}

macro_rules! live_session_query {
    ($head:literal, $tail:literal) => {
        concat!(
            $head,
            " FROM auth_sessions s JOIN local_users u ON u.id=s.user_id
              WHERE u.active AND s.revoked_at IS NULL AND s.expires_at>now() ",
            $tail
        )
    };
}

impl Sessions {
    pub(crate) fn attach_geoip(&self, geo: Arc<GeoIp>) -> anyhow::Result<()> {
        self.geo
            .set(geo)
            .map_err(|_| anyhow::anyhow!("GeoIP already registered"))
    }

    pub(crate) fn secure(&self) -> bool {
        self.policy.secure
    }

    pub(crate) fn clear(&self, jar: CookieJar) -> CookieJar {
        self.policy.clear(jar)
    }

    /// Checks the server-side session from request extensions without reading the cookie or
    /// extending the session.
    pub async fn is_active(&self, current: &Current) -> ApiResult<bool> {
        #[derive(QueryableByName)]
        struct Active {
            #[diesel(sql_type = Bool)]
            active: bool,
        }

        let mut db = self.pool.get().await.map_err(internal)?;
        sql_query(live_session_query!(
            "SELECT EXISTS (SELECT 1",
            "AND s.id=$1 AND s.user_id=$2 AND (s.absolute_at IS NULL OR s.absolute_at>now())) AS active"
        ))
        .bind::<SqlUuid, _>(current.id)
        .bind::<SqlUuid, _>(current.user_id)
        .get_result::<Active>(&mut *db)
        .await
        .map(|row| row.active)
        .map_err(internal)
    }

    async fn lookup(
        &self,
        token: &str,
        client: ClientIp,
        headers: &HeaderMap,
        allow_touch: bool,
    ) -> ApiResult<Option<Row>> {
        let p = &self.policy;
        let ip = client.0.map(|ip| ip.to_string());
        let ua = agent(headers);
        if (p.bind_ip && ip.is_none()) || (p.bind_agent && ua.is_none()) {
            return Ok(None);
        }
        let mut db = self.pool.get().await.map_err(internal)?;
        sql_query(live_session_query!(
            "WITH live AS (
            SELECT s.id,s.user_id,u.username,u.name,u.role,s.location,s.expires_at,
                $2 AND s.last_seen_at <= now() - make_interval(secs=>$3) AS due",
            "AND s.token_hash=$1 AND ($4 IS NULL OR s.ip=$4) AND ($5 IS NULL OR s.user_agent=$5)
        ), touched AS (
            UPDATE auth_sessions s SET last_seen_at=now(),expires_at=least(now()+make_interval(secs=>$6),s.absolute_at)
            FROM live l WHERE l.due AND s.id=l.id AND s.revoked_at IS NULL AND s.expires_at>now()
            AND s.last_seen_at <= now() - make_interval(secs=>$3) RETURNING s.id,s.expires_at
        ) SELECT l.*, t.id IS NOT NULL AS renewed, ceil(extract(epoch FROM coalesce(t.expires_at,l.expires_at)-now()))::int AS ttl
        FROM live l LEFT JOIN touched t ON l.id=t.id"))
            .bind::<Binary,_>(p.digest(token)).bind::<Bool,_>(allow_touch)
            .bind::<Integer,_>(p.touch).bind::<Nullable<Text>,_>(ip.filter(|_| p.bind_ip))
            .bind::<Nullable<Text>,_>(ua.filter(|_| p.bind_agent)).bind::<Integer,_>(p.idle)
            .get_result(&mut *db).await.optional().map_err(internal)
    }

    /// Call only from a trusted adapter, after verifying the identity and linking it to an SVOD
    /// account. The provider does not set the role, session lifetime, or cookie signature.
    pub async fn establish(
        &self,
        jar: CookieJar,
        headers: &HeaderMap,
        client: ClientIp,
        user_id: Uuid,
        method: &str,
        revision: i64,
    ) -> ApiResult<CookieJar> {
        let p = &self.policy;
        let ua = agent(headers);
        if (p.bind_ip && client.0.is_none()) || (p.bind_agent && ua.is_none()) {
            return Err(AppError::Unauthorized);
        }
        let ip = client.0.map(|ip| ip.to_string());
        let location = client
            .0
            .and_then(|ip| self.geo.get()?.lookup(ip))
            .map(serde_json::to_value)
            .transpose()
            .map_err(internal)?;
        let device = ua
            .and_then(|s| woothee::parser::Parser::new().parse(s))
            .map(|d| format!("{} / {}", d.name, d.os));
        let timezone = headers
            .get("x-client-timezone")
            .and_then(|v| v.to_str().ok())
            .filter(|s| s.len() <= 64 && jiff::tz::TimeZone::get(s).is_ok());
        let prior = p.token(&jar, headers)?.map(|t| p.digest(t));
        let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let digest = p.digest(&token);
        let ttl = if p.absolute == 0 {
            p.idle
        } else {
            p.absolute.min(p.idle)
        };
        let mut db = self.pool.get().await.map_err(internal)?;
        let issued = db.transaction::<_, diesel::result::Error, _>(async |db| {
            // Password changes and session issuance are serialized on the same user row.
            let row = sql_query("SELECT auth_revision FROM local_users WHERE id=$1 AND active FOR UPDATE")
                .bind::<SqlUuid,_>(user_id).get_result::<Revision>(db).await.optional()?;
            if row.is_none_or(|r| r.auth_revision != revision) { return Ok(false); }
            if let Some(prior) = prior {
                sql_query("UPDATE auth_sessions SET revoked_at=now(),revoke_reason='rotated' WHERE token_hash=$1 AND revoked_at IS NULL")
                    .bind::<Binary,_>(prior).execute(db).await?;
            }
            if p.limit > 0 {
                sql_query("UPDATE auth_sessions SET revoked_at=now(),revoke_reason='limit' WHERE id IN (
                    SELECT id FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now()
                    ORDER BY last_seen_at DESC,id OFFSET $2)")
                    .bind::<SqlUuid,_>(user_id).bind::<Integer,_>(p.limit-1).execute(db).await?;
            }
            sql_query("INSERT INTO auth_sessions (user_id,token_hash,ip,user_agent,device,location,timezone,method,expires_at,absolute_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(secs=>$9),now()+make_interval(secs=>NULLIF($10,0)))")
                .bind::<SqlUuid,_>(user_id).bind::<Binary,_>(digest).bind::<Nullable<Text>,_>(ip)
                .bind::<Nullable<Text>,_>(ua).bind::<Nullable<Text>,_>(device).bind::<Nullable<Jsonb>,_>(location)
                .bind::<Nullable<Text>,_>(timezone).bind::<Text,_>(method).bind::<Integer,_>(ttl)
                .bind::<Integer,_>(p.absolute).execute(db).await?;
            Ok(true)
        }).await.map_err(internal)?;
        if !issued {
            return Err(AppError::Unauthorized);
        }
        Ok(p.issue(jar, &token, ttl))
    }
}
