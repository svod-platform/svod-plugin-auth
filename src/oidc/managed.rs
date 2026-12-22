//! В модульной сборке внешнюю учётку определяют issuer и sub, а не изменяемые логин и почта.
use super::{IdClaims, Runtime};
use crate::{
    AuthCtx,
    geoip::ClientIp,
    sessions::{self, Current, Sessions},
};
use axum::{Extension, extract::State, http::HeaderMap, response::Response};
use axum_extra::extract::cookie::CookieJar;
use diesel::{
    OptionalExtension, QueryableByName, sql_query,
    sql_types::{BigInt, Nullable, Text, Uuid as SqlUuid},
};
use diesel_async::RunQueryDsl;
use std::sync::Arc;
use svod_kernel::{
    AppState,
    authz::RoleModel,
    domain::access::{AuthUser, Role},
    error::{ApiResult, AppError},
    migrations::Migration,
    session::OidcTokenResolver,
    storage::{PgPool, internal},
};
use uuid::Uuid;

pub(crate) const MIGRATIONS: &[Migration] = &[Migration::new(
    "2026-12-14-000000_oidc_subjects",
    "CREATE TABLE auth_oidc_subjects (
        issuer text NOT NULL, subject text NOT NULL,
        user_id uuid NOT NULL UNIQUE REFERENCES local_users(id) ON DELETE CASCADE,
        PRIMARY KEY (issuer, subject)
    )",
)];

#[derive(QueryableByName)]
struct Account {
    #[diesel(sql_type=SqlUuid)]
    id: Uuid,
    #[diesel(sql_type=BigInt)]
    auth_revision: i64,
    #[diesel(sql_type=Text)]
    username: String,
    #[diesel(sql_type=Text)]
    name: String,
    #[diesel(sql_type=Text)]
    role: String,
}

async fn account(pool: &PgPool, issuer: &str, subject: &str, allow_bound_local: bool) -> ApiResult<Option<Account>> {
    let mut db = pool.get().await.map_err(internal)?;
    sql_query("SELECT u.id,u.auth_revision,u.username,u.name,u.role FROM auth_oidc_subjects s
        JOIN local_users u ON u.id=s.user_id WHERE s.issuer=$1 AND s.subject=$2
          AND (u.source='oidc' OR ($3 AND u.source='local')) AND u.active")
        .bind::<Text,_>(issuer).bind::<Text,_>(subject).bind::<diesel::sql_types::Bool,_>(allow_bound_local).get_result(&mut *db).await.optional().map_err(internal)
}

#[cfg(test)]
async fn sign_in(
    pool: &PgPool,
    issuer: &str,
    claims: &IdClaims,
    default_role: &str,
    link_by_email: bool,
) -> ApiResult<Account> {
    sign_in_with_legacy_local(pool, issuer, claims, default_role, link_by_email, &[]).await
}

async fn sign_in_with_legacy_local(
    pool: &PgPool,
    issuer: &str,
    claims: &IdClaims,
    default_role: &str,
    link_by_email: bool,
    approved_local_users: &[Uuid],
) -> ApiResult<Account> {
    let subject = claims
        .sub
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .ok_or(AppError::Unauthorized)?;
    if let Some(user) = account(pool, issuer, subject, true).await? {
        return Ok(user);
    }
    let username = crate::user_admin::norm_username(&claims.preferred_username)?;
    let mut db = pool.get().await.map_err(internal)?;
    if let Some(email) = claims
        .email
        .as_deref()
        .map(str::trim)
        .filter(|email| !email.is_empty())
        && link_by_email
    {
        if claims.email_verified {
            let existing = sql_query(
                "WITH candidates AS (
                SELECT id,auth_revision,username,name,role,source,active FROM local_users
                WHERE lower(btrim(email))=lower($3) LIMIT 2
            ), linked AS (
                INSERT INTO auth_oidc_subjects (issuer,subject,user_id)
                SELECT $1,$2,c.id FROM candidates c
                WHERE (c.source='oidc' OR (c.source='local' AND c.id=ANY($5) AND c.username=$4))
                  AND c.active AND (SELECT count(*) FROM candidates)=1
                  AND NOT EXISTS (SELECT FROM local_users u WHERE u.username=$4 AND u.id<>c.id)
                ON CONFLICT DO NOTHING RETURNING user_id
            ) SELECT c.id,c.auth_revision,c.username,c.name,c.role
              FROM candidates c JOIN linked l ON l.user_id=c.id",
            )
            .bind::<Text, _>(issuer)
            .bind::<Text, _>(subject)
            .bind::<Text, _>(email)
            .bind::<Text, _>(&username)
            .bind::<diesel::sql_types::Array<SqlUuid>, _>(approved_local_users)
            .get_result(&mut *db)
            .await
            .optional()
            .map_err(internal)?;
            if let Some(user) = existing {
                return Ok(user);
            }
        }

        // Не заводим дубликат, если адрес уже есть, но связь нельзя подтвердить.
        #[derive(QueryableByName)]
        struct ExistingEmail {
            #[diesel(sql_type = diesel::sql_types::Bool)]
            found: bool,
        }
        let existing = sql_query(
            "SELECT EXISTS (
            SELECT FROM local_users WHERE lower(btrim(email))=lower($1)
        ) AS found",
        )
        .bind::<Text, _>(email)
        .get_result::<ExistingEmail>(&mut *db)
        .await
        .map_err(internal)?;
        if existing.found {
            return Err(AppError::Unauthorized);
        }
    }
    // Конфликт логина или внешнего ключа отменяет и создание учётки, и расход разового назначения роли.
    sql_query("WITH granted AS (
        UPDATE oidc_role_grants SET applied_at=now() WHERE username=$3 AND applied_at IS NULL RETURNING role
    ), created AS (
        INSERT INTO local_users (id,username,name,email,role,created_by,source)
        VALUES (gen_random_uuid(),$3,$4,$5,COALESCE((SELECT role FROM granted),$6),'oidc','oidc')
        RETURNING id,auth_revision,username,name,role
    ), linked AS (
        INSERT INTO auth_oidc_subjects (issuer,subject,user_id) SELECT $1,$2,id FROM created RETURNING user_id
    ) SELECT created.* FROM created JOIN linked ON linked.user_id=created.id")
        .bind::<Text,_>(issuer).bind::<Text,_>(subject).bind::<Text,_>(&username)
        .bind::<Text,_>(claims.name.as_deref().unwrap_or(&username)).bind::<Nullable<Text>,_>(claims.email.as_deref())
        .bind::<Text,_>(default_role).get_result(&mut *db).await.map_err(|error| match error {
            diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _) => AppError::Unauthorized,
            other => internal(other),
        })
}

pub(super) async fn complete(
    cx: &AuthCtx,
    rt: &Runtime,
    claims: &IdClaims,
    client: ClientIp,
    headers: &HeaderMap,
    jar: CookieJar,
) -> ApiResult<CookieJar> {
    let service = cx.platform.require::<Sessions>();
    let role = crate::pg::default_role(&cx.platform);
    // Only UUIDs explicitly reviewed by the operator are eligible for the one-time transfer.
    // Malformed input fails closed; the empty list preserves all existing behavior.
    let approved_local_users = std::env::var("SVOD_OIDC_LEGACY_LOCAL_USERS")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .and_then(|value| {
            value.split(',').map(|id| Uuid::parse_str(id.trim())).collect::<Result<Vec<_>, _>>().ok()
        })
        .unwrap_or_default();
    let user = sign_in_with_legacy_local(
        &service.pool,
        &rt.cfg.issuer,
        claims,
        &role,
        svod_kernel::config::flag("SVOD_OIDC_LINK_VERIFIED_EMAIL"),
        &approved_local_users,
    )
    .await?;
    let jar = service
        .establish(jar, headers, client, user.id, "oidc", user.auth_revision)
        .await?;
    super::record_login(cx, &user.username, client, headers).await;
    Ok(jar)
}

pub(super) fn secure(platform: &AppState) -> bool {
    platform.require::<Sessions>().secure()
}

#[utoipa::path(get, path = "/api/v1/auth/oidc/login", tag = "auth",
    responses((status = 303, description = "Редирект на провайдер OIDC или страницу входа")))]
pub(crate) async fn login(State(platform): State<AppState>, jar: CookieJar) -> Response {
    super::start_login(&platform, jar, secure(&platform))
}

#[utoipa::path(post,path="/api/v1/auth/oidc/logout",tag="auth",
    description="Завершить текущую серверную сессию и выйти у провайдера OIDC.",
    responses(
        (status=200,description="Адрес перехода для Accept: application/json",body=super::LogoutRedirect<'static>),
        (status=303,description="Возврат к провайдеру или на страницу входа"),
        (status=403)
    ))]
pub(crate) async fn logout(
    State(cx): State<AuthCtx>,
    ext: Option<Extension<Current>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let platform = cx.platform.clone();
    let secure = secure(&platform);
    let jar = sessions::logout(State(cx), ext, jar).await?;
    Ok(super::end_session(&platform, jar, secure, &headers))
}

pub(crate) fn configure(state: &AppState, settings: &svod_kernel::domain::settings::Settings) {
    let client = state.require::<super::Client>();
    let cfg = crate::oidc_config(settings);
    tokio::spawn(async move {
        if let Err(error) = client.configure(cfg).await {
            tracing::warn!(%error, "Cannot configure OIDC");
        }
    });
}

pub(crate) struct Resolver(pub Arc<Sessions>, pub Arc<super::Client>);
#[async_trait::async_trait]
impl OidcTokenResolver for Resolver {
    async fn resolve(&self, bearer: &str, model: Option<Arc<RoleModel>>) -> Option<AuthUser> {
        let rt = self.1.runtime()?;
        let audience = super::bearer_audience();
        if audience.is_empty() || bearer.split('.').count() != 3 {
            return None;
        }
        let claims = super::verify_access_token(&rt, bearer, &audience).await?;
        let user = account(&self.0.pool, &rt.cfg.issuer, &claims.sub?, false)
            .await
            .ok()??;
        Some(AuthUser {
            uid: user.id.to_string(),
            sub: user.username,
            name: user.name,
            role: Role::new(user.role),
            model,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel_async::{SimpleAsyncConnection, pooled_connection::AsyncDieselConnectionManager};
    use svod_kernel::plugin::Plugin;

    #[test]
    #[ignore = "requires isolated PostgreSQL (SVOD_TEST_DATABASE_URL)"]
    fn external_subject_cannot_claim_a_name_or_change_its_owner() -> anyhow::Result<()> {
        let url = std::env::var("SVOD_TEST_DATABASE_URL")?;
        tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
            let pool = PgPool::builder(AsyncDieselConnectionManager::new(url)).max_size(1).build()?;
            let mut db = pool.get().await?;
            let schema = format!("oidc_test_{}", Uuid::new_v4().simple());
            db.batch_execute(&format!("BEGIN; CREATE SCHEMA {schema}; SET LOCAL search_path TO {schema}")).await?;
            for m in crate::AuthPlugin::core().migrations().iter().chain(MIGRATIONS) { db.batch_execute(m.sql).await?; }
            db.batch_execute("INSERT INTO local_users (id,username,name,email,role,created_by) VALUES (gen_random_uuid(),'admin','Local','shared@example.org','admin','test'),
                ('9c946eb7-dc1c-4c55-9672-36029da064c0','legacy-admin','Legacy Local','legacy-local@example.org','admin','test'),
                (gen_random_uuid(),'emergency','Emergency','breakglass@example.org','admin','test');
                INSERT INTO oidc_role_grants (id,username,role,created_by) VALUES (gen_random_uuid(),'operator','member','test'); COMMIT").await?;
            db.batch_execute(&format!("SET search_path TO {schema}")).await?;
            drop(db);
            let result = async {
                let mut claims = IdClaims { sub: Some("uid".into()), preferred_username: "admin".into(), name: None, email: Some("shared@example.org".into()), email_verified: true, nonce: None };
                assert!(matches!(sign_in(&pool, "issuer", &claims, "reader", true).await, Err(AppError::Unauthorized)));
                // An administrator-approved subject binding preserves the local account and its role.
                // Neither a different subject nor the bearer resolver may use this local binding.
                pool.get().await?.batch_execute("INSERT INTO auth_oidc_subjects (issuer,subject,user_id)
                    SELECT 'issuer','approved-admin-subject',id FROM local_users WHERE username='admin'").await?;
                assert!(matches!(sign_in(&pool, "issuer", &claims, "reader", true).await, Err(AppError::Unauthorized)));
                let mut approved = IdClaims { sub: Some("approved-admin-subject".into()), preferred_username: "external-admin".into(), name: None, email: None, email_verified: false, nonce: None };
                let admin = sign_in(&pool, "issuer", &approved, "reader", true).await?;
                assert_eq!(admin.username, "admin");
                assert_eq!(admin.role, "admin");
                assert_eq!(account(&pool, "issuer", "approved-admin-subject", true).await?.unwrap().id, admin.id);
                assert!(account(&pool, "issuer", "approved-admin-subject", false).await?.is_none());
                assert!(account(&pool, "other", "approved-admin-subject", true).await?.is_none());
                pool.get().await?.batch_execute("UPDATE local_users SET active=false WHERE id IN
                    (SELECT user_id FROM auth_oidc_subjects WHERE subject='approved-admin-subject')").await?;
                assert!(account(&pool, "issuer", "approved-admin-subject", true).await?.is_none());
                approved.preferred_username = "admin".into();
                assert!(matches!(sign_in(&pool, "issuer", &approved, "reader", true).await, Err(AppError::Unauthorized)));
                let approved = [Uuid::parse_str("9c946eb7-dc1c-4c55-9672-36029da064c0")?];
                claims.preferred_username = "legacy-admin".into();
                claims.email = Some("legacy-local@example.org".into());
                claims.email_verified = false;
                assert!(matches!(sign_in_with_legacy_local(&pool, "issuer", &claims, "reader", true, &approved).await, Err(AppError::Unauthorized)));
                claims.email_verified = true;
                claims.preferred_username = "wrong-login".into();
                assert!(matches!(sign_in_with_legacy_local(&pool, "issuer", &claims, "reader", true, &approved).await, Err(AppError::Unauthorized)));
                claims.preferred_username = "emergency".into();
                claims.email = Some("breakglass@example.org".into());
                assert!(matches!(sign_in_with_legacy_local(&pool, "issuer", &claims, "reader", true, &approved).await, Err(AppError::Unauthorized)));
                claims.preferred_username = "legacy-admin".into();
                claims.email = Some("legacy-local@example.org".into());
                claims.sub = Some("legacy-admin".into());
                let migrated = sign_in_with_legacy_local(&pool, "issuer", &claims, "reader", true, &approved).await?;
                assert_eq!(migrated.id, approved[0]);
                assert_eq!(migrated.role, "admin");
                assert_eq!(sign_in(&pool, "issuer", &claims, "reader", false).await?.id, approved[0]);
                assert!(account(&pool, "issuer", "legacy-admin", false).await?.is_none());
                claims.sub = Some("uid".into());
                assert!(matches!(sign_in_with_legacy_local(&pool, "issuer", &claims, "reader", true, &approved).await, Err(AppError::Unauthorized)));
                claims.preferred_username = "operator".into();
                let first = sign_in(&pool, "issuer", &claims, "reader", false).await?;
                assert_eq!(first.role, "member");
                assert!(account(&pool, "other", "uid", false).await?.is_none());
                claims.preferred_username = "renamed".into();
                assert_eq!(sign_in(&pool, "issuer", &claims, "reader", false).await?.id, first.id);
                pool.get().await?.batch_execute("UPDATE local_users SET active=false WHERE username='operator'").await?;
                assert!(account(&pool, "issuer", "uid", false).await?.is_none());
                assert!(matches!(sign_in(&pool, "issuer", &claims, "reader", false).await, Err(AppError::Unauthorized)));
                let mut db = pool.get().await?;
                db.batch_execute("INSERT INTO local_users (id,username,name,email,role,created_by,source) VALUES
                    ('ab180a43-e2df-4dca-afd8-6e9a15b23d7c','legacy','Existing','Legacy@example.org','moderator','test','oidc'),
                    (gen_random_uuid(),'duplicate1','Duplicate 1','duplicate@example.org','reader','test','oidc'),
                    (gen_random_uuid(),'duplicate2','Duplicate 2','DUPLICATE@example.org','reader','test','oidc')").await?;
                drop(db);
                let mut claims = IdClaims {
                    sub: Some("first-subject".into()),
                    preferred_username: "fresh-login".into(),
                    email: Some("legacy@example.org".into()),
                    email_verified: false,
                    name: None,
                    nonce: None,
                };
                assert!(matches!(sign_in(&pool, "issuer", &claims, "reader", true).await, Err(AppError::Unauthorized)));
                claims.email_verified = true;
                claims.preferred_username = "admin".into();
                assert!(matches!(sign_in(&pool, "issuer", &claims, "reader", true).await, Err(AppError::Unauthorized)));
                claims.preferred_username = "fresh-login".into();
                let existing = sign_in(&pool, "issuer", &claims, "reader", true).await?;
                assert_eq!(existing.id, Uuid::parse_str("ab180a43-e2df-4dca-afd8-6e9a15b23d7c")?);
                assert_eq!(existing.role, "moderator");
                assert_eq!(existing.username, "legacy");

                claims.email = None;
                assert_eq!(sign_in(&pool, "issuer", &claims, "reader", false).await?.id, existing.id);
                claims.sub = Some("different-subject".into());
                claims.email = Some("legacy@example.org".into());
                assert!(matches!(sign_in(&pool, "issuer", &claims, "reader", true).await, Err(AppError::Unauthorized)));
                claims.email = Some("duplicate@example.org".into());
                assert!(matches!(sign_in(&pool, "issuer", &claims, "reader", true).await, Err(AppError::Unauthorized)));
                Ok(())
            }.await;
            pool.get().await?.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).await?;
            result
        })
    }
}
