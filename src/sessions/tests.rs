use super::*;
use crate::{
    ApiTokenPlugin, AuthPlugin, GeoIpPlugin, OAuthPlugin, OidcPlugin, PasswordPlugin, TotpPlugin,
};
use diesel_async::{SimpleAsyncConnection, pooled_connection::AsyncDieselConnectionManager};
use svod_kernel::plugin::{Plugin, PluginRegistry};

#[test]
fn password_and_totp_extend_only_their_own_routes() {
    let mut registry = PluginRegistry::new([]);
    registry.register(Box::new(AuthPlugin::core()));
    let core = registry.enabled_openapi();
    assert!(core.paths.paths.contains_key("/api/v1/me/sessions"));
    assert!(!core.paths.paths.contains_key("/api/v1/auth/login"));
    assert!(core.paths.paths["/api/v1/admin/users"].post.is_none());
    registry.register(Box::new(PasswordPlugin));
    let local = registry.enabled_openapi();
    assert!(local.paths.paths.contains_key("/api/v1/auth/login"));
    assert!(!local.paths.paths.contains_key("/api/v1/auth/login/totp"));
    registry.register(Box::new(TotpPlugin));
    assert!(registry.check_manifests().is_empty());
    let spec = registry.enabled_openapi();
    let users = &spec.paths.paths["/api/v1/admin/users"];
    assert!(users.get.is_some() && users.post.is_some());
    assert!(spec.paths.paths["/api/v1/auth/login"].post.is_some());
    assert!(spec.paths.paths["/api/v1/auth/login/totp"].post.is_some());
    assert!(
        spec.paths.paths["/api/v1/auth/password/change"]
            .post
            .is_some()
    );
}

#[test]
fn geoip_is_optional_and_requires_auth_core() {
    let core = AuthPlugin::core().manifest();
    assert!(core.provides.contains(&"AuthTrustedProxies"));
    assert!(!core.provides.contains(&"GeoIp"));
    let mut modular = PluginRegistry::new([]);
    modular
        .register(Box::new(AuthPlugin::core()))
        .register(Box::new(GeoIpPlugin));
    assert!(modular.check_manifests().is_empty());
    let mut without_auth = PluginRegistry::new([]);
    without_auth.register(Box::new(GeoIpPlugin));
    assert!(!without_auth.check_manifests().is_empty());
}

#[test]
fn disabled_providers_do_not_advertise_routes_or_migrations() {
    let mut registry = PluginRegistry::new([
        "auth-password".into(),
        "auth-oidc".into(),
        "auth-api-token".into(),
    ]);
    registry
        .register(Box::new(AuthPlugin::core()))
        .register(Box::new(PasswordPlugin))
        .register(Box::new(TotpPlugin))
        .register(Box::new(OidcPlugin))
        .register(Box::new(ApiTokenPlugin))
        .register(Box::new(OAuthPlugin));
    assert!(registry.check_manifests().is_empty());
    let all = registry.openapi();
    let live = registry.enabled_openapi();
    for path in [
        "/api/v1/auth/login",
        "/api/v1/auth/login/totp",
        "/api/v1/auth/oidc/callback",
        "/api/v1/tokens",
        "/api/v1/oauth/token",
    ] {
        assert!(all.paths.paths.contains_key(path), "{path}");
        assert!(!live.paths.paths.contains_key(path), "{path}");
    }
    assert!(all.paths.paths["/api/v1/auth/oidc/logout"].post.is_some());
    assert!(all.paths.paths["/api/v1/auth/oidc/logout"].get.is_none());
    assert!(live.paths.paths.contains_key("/api/v1/me"));
    assert!(registry.migrations().iter().all(|(id, _)| *id == "auth"));
}

#[test]
fn second_factor_and_oauth_require_their_issuing_modules() {
    for method in [
        Box::new(TotpPlugin) as Box<dyn Plugin>,
        Box::new(OAuthPlugin),
    ] {
        let mut registry = PluginRegistry::new([]);
        registry
            .register(Box::new(AuthPlugin::core()))
            .register(method);
        assert!(!registry.check_manifests().is_empty());
    }
}

#[test]
fn oidc_logout_is_explicit_and_post_only() -> anyhow::Result<()> {
    let mut registry = PluginRegistry::new([]);
    registry.register(Box::new(AuthPlugin::core()));
    let core = registry.enabled_openapi();
    assert!(core.paths.paths["/api/v1/auth/logout"].post.is_some());
    assert!(!core.paths.paths.contains_key("/api/v1/auth/oidc/logout"));
    registry.register(Box::new(OidcPlugin));
    let doc = registry.enabled_openapi();
    let logout = doc
        .paths
        .paths
        .get("/api/v1/auth/oidc/logout")
        .ok_or_else(|| anyhow::anyhow!("missing OIDC logout"))?;
    assert!(logout.get.is_none());
    let responses = &logout
        .post
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing OIDC logout POST"))?
        .responses
        .responses;
    assert!(responses.contains_key("200"));
    assert!(responses.contains_key("303"));
    assert!(responses.contains_key("403"));
    Ok(())
}

#[derive(QueryableByName)]
struct RenamedUser {
    #[diesel(sql_type = SqlUuid)]
    id: Uuid,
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
        for migration in AuthPlugin::core().migrations() { db.batch_execute(migration.sql).await?; }
        sql_query("INSERT INTO local_users (id,username,name,role,created_by) VALUES ($1,'operator','Operator','member','test')")
            .bind::<SqlUuid,_>(user).execute(&mut *db).await?;
        drop(db);
        let sessions = Sessions { pool: pool.clone(), policy: Policy::from_env(&Uuid::new_v4().simple().to_string(),false)?,
            geo: OnceLock::new() };
        let client = ClientIp(Some("192.0.2.1".parse()?));
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "Browser".parse()?);
        let jar = sessions.establish(CookieJar::new(), &headers, client, user, "local", 0).await?;
        let first = sessions.policy.token(&jar, &headers)?.ok_or_else(|| anyhow::anyhow!("no cookie"))?.to_owned();
        let rotated = sessions.establish(jar, &headers, client, user, "local", 0).await?;
        assert!(sessions.lookup(&first,client,&headers,true).await?.is_none());
        let token = sessions.policy.token(&rotated,&headers)?.ok_or_else(||anyhow::anyhow!("missing rotated cookie"))?;
        let row = sessions.lookup(token,client,&headers,true).await?
            .ok_or_else(|| anyhow::anyhow!("missing rotated session"))?;
        assert_eq!(row.user_id, user);
        let current = Current { id: row.id, user_id: row.user_id, location: None };
        assert!(sessions.is_active(&current).await?);
        let other_user = Current { user_id: Uuid::new_v4(), ..current.clone() };
        assert!(!sessions.is_active(&other_user).await?);

        sql_query("UPDATE auth_sessions SET expires_at=now()+interval '1 minute',absolute_at=now() WHERE id=$1")
            .bind::<SqlUuid,_>(current.id).execute(&mut *pool.get().await?).await?;
        assert!(!sessions.is_active(&current).await?);
        sql_query("UPDATE auth_sessions SET expires_at=now(),absolute_at=NULL WHERE id=$1")
            .bind::<SqlUuid,_>(current.id).execute(&mut *pool.get().await?).await?;
        assert!(!sessions.is_active(&current).await?);
        sql_query("UPDATE auth_sessions SET expires_at=now()+interval '1 minute' WHERE id=$1")
            .bind::<SqlUuid,_>(current.id).execute(&mut *pool.get().await?).await?;
        assert!(sessions.is_active(&current).await?);

        sessions.pool.get().await?.batch_execute("UPDATE local_users SET active=false; UPDATE local_users SET active=true").await?;
        assert!(sessions.lookup(token,client,&headers,true).await?.is_none());
        assert!(!sessions.is_active(&current).await?);
        assert!(matches!(sessions.establish(CookieJar::new(), &headers, client, user, "local", 0).await, Err(AppError::Unauthorized)));
        let mut db = pool.get().await?;
        db.batch_execute("INSERT INTO user_totp (username,secret,enabled) VALUES ('operator','test',true);
            INSERT INTO totp_recovery_codes (id,username,code_hash) VALUES (gen_random_uuid(),'operator','test');
            INSERT INTO user_login_events (id,username,method,success) VALUES (gen_random_uuid(),'operator','local',true);
            UPDATE local_users SET username='renamed' WHERE username='operator';").await?;
        let owner = sql_query("SELECT u.id FROM local_users u
            JOIN user_totp t USING (username) JOIN totp_recovery_codes c USING (username)
            JOIN user_login_events e USING (username) WHERE u.username='renamed' AND t.enabled")
            .get_result::<RenamedUser>(&mut *db).await?;
        assert_eq!(owner.id, user);
        Ok(())
        }.await;
        pool.get().await?.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).await?;
        result
    })
}
