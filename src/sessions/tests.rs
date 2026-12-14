use super::*;
use crate::AuthPlugin;
use diesel_async::{SimpleAsyncConnection, pooled_connection::AsyncDieselConnectionManager};
use svod_kernel::plugin::Plugin;

#[test]
fn products_choose_the_session_contract() -> anyhow::Result<()> {
    let classic = AuthPlugin
        .openapi()
        .ok_or_else(|| anyhow::anyhow!("missing auth"))?;
    let local = AuthPlugin::local()
        .openapi()
        .ok_or_else(|| anyhow::anyhow!("missing local auth"))?;
    let managed = AuthPlugin::managed()
        .openapi()
        .ok_or_else(|| anyhow::anyhow!("missing managed auth"))?;
    for path in ["/api/v1/auth/oidc/callback", "/api/v1/tokens"] {
        assert!(classic.paths.paths.contains_key(path));
        assert!(!local.paths.paths.contains_key(path));
        assert!(!managed.paths.paths.contains_key(path));
    }
    for path in ["/api/v1/me/sessions", "/api/v1/auth/password/change"] {
        assert!(!classic.paths.paths.contains_key(path));
        assert!(!local.paths.paths.contains_key(path));
        assert!(managed.paths.paths.contains_key(path));
    }
    assert!(
        AuthPlugin::managed()
            .migrations()
            .starts_with(AuthPlugin.migrations())
    );
    assert_eq!(AuthPlugin.migrations(), AuthPlugin::local().migrations());
    Ok(())
}

#[test]
#[ignore = "requires isolated PostgreSQL (SVOD_TEST_DATABASE_URL)"]
fn security_changes_invalidate_an_inflight_login_and_live_sessions() -> anyhow::Result<()> {
    let url = std::env::var("SVOD_TEST_DATABASE_URL")?;
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let pool = PgPool::builder(AsyncDieselConnectionManager::new(url)).max_size(1).build()?;
        let user = Uuid::new_v4();
        let mut db = pool.get().await?;
        let schema = format!("sessions_test_{}", Uuid::new_v4().simple());
        db.batch_execute(&format!("CREATE SCHEMA {schema}; SET search_path TO {schema}")).await?;
        let result = async {
        for migration in AuthPlugin::managed().migrations() { db.batch_execute(migration.sql).await?; }
        sql_query("INSERT INTO local_users (id,username,name,role,created_by) VALUES ($1,'operator','Operator','member','test')")
            .bind::<SqlUuid,_>(user).execute(&mut *db).await?;
        drop(db);
        let sessions = Sessions { pool: pool.clone(), policy: Policy::from_env(&Uuid::new_v4().simple().to_string(),false)?,
            geo: Arc::new(GeoIp::from_env()?), dummy_hash: String::new() };
        let client = ClientIp(Some("192.0.2.1".parse()?));
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "Browser".parse()?);
        let jar = sessions.establish(CookieJar::new(), &headers, client, user, "local", 0).await?;
        let first = sessions.policy.token(&jar, &headers)?.ok_or_else(|| anyhow::anyhow!("no cookie"))?.to_owned();
        let rotated = sessions.establish(jar, &headers, client, user, "local", 0).await?;
        assert!(sessions.lookup(&first,client,&headers,true).await?.is_none());
        let current = sessions.policy.token(&rotated,&headers)?.ok_or_else(||anyhow::anyhow!("missing rotated cookie"))?;
        assert_eq!(sessions.lookup(current,client,&headers,true).await?.map(|s| s.user_id), Some(user));
        sessions.pool.get().await?.batch_execute("UPDATE local_users SET active=false; UPDATE local_users SET active=true").await?;
        assert!(sessions.lookup(current,client,&headers,true).await?.is_none());
        assert!(matches!(sessions.establish(CookieJar::new(), &headers, client, user, "local", 0).await, Err(AppError::Unauthorized)));
        Ok(())
        }.await;
        pool.get().await?.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).await?;
        result
    })
}
