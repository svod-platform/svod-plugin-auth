use super::{Current, Sessions};
use crate::{AuthCtx, geoip::SessionLocation};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use axum_extra::extract::cookie::CookieJar;
use diesel::{
    QueryableByName, sql_query,
    sql_types::{BigInt, Bool, Integer, Jsonb, Nullable, Text, Uuid as SqlUuid},
};
use diesel_async::RunQueryDsl;
use serde::{Deserialize, Serialize};
use svod_kernel::{
    error::{ApiResult, AppError},
    session::CurrentUser,
    storage::internal,
};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

pub(crate) fn routes() -> axum::Router<svod_kernel::AppState> {
    use axum::routing::{delete, get, post};
    axum::Router::new()
        .route("/auth/logout", post(logout))
        .route("/me/sessions", get(list))
        .route("/me/sessions/{id}", delete(revoke))
        .route("/me/sessions/logout-others", post(logout_others))
        .route("/admin/users/{id}/sessions", delete(revoke_all))
}

#[derive(OpenApi)]
#[openapi(
    paths(logout, list, revoke, logout_others, revoke_all),
    components(schemas(SessionView, SessionPage, Terminated))
)]
pub(crate) struct ManagedApi;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct Filters {
    /// active, revoked, expired, or all (default).
    #[param(pattern = "^(active|revoked|expired|all)$")]
    status: Option<String>,
    /// Page number, starting at 1.
    #[param(minimum = 1)]
    page: Option<i32>,
    /// From 1 to 100. Defaults to 25.
    #[param(minimum = 1, maximum = 100)]
    limit: Option<i32>,
    /// last_seen:desc, last_seen:asc, created_at:desc, or created_at:asc.
    #[param(pattern = "^(last_seen|created_at):(asc|desc)$")]
    sort: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SessionView {
    id: Uuid,
    current: bool,
    status: String,
    method: String,
    #[schema(format = DateTime)]
    created_at: String,
    #[schema(format = DateTime)]
    last_seen_at: String,
    #[schema(format = DateTime)]
    expires_at: String,
    #[schema(required = true, format = DateTime)]
    revoked_at: Option<String>,
    #[schema(required = true)]
    revoke_reason: Option<String>,
    #[schema(required = true)]
    ip: Option<String>,
    #[schema(required = true)]
    user_agent: Option<String>,
    #[schema(required = true)]
    device: Option<String>,
    #[schema(required = true)]
    timezone: Option<String>,
    #[schema(required = true)]
    location: Option<SessionLocation>,
}

#[derive(Serialize, ToSchema, QueryableByName)]
struct SessionPage {
    #[diesel(sql_type=BigInt)]
    total: i64,
    #[diesel(sql_type=Integer)]
    page: i32,
    #[diesel(sql_type=Integer)]
    limit: i32,
    #[diesel(sql_type=Jsonb)]
    #[schema(value_type = Vec<SessionView>)]
    items: serde_json::Value,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Terminated {
    terminated_count: usize,
}

fn current(ext: Option<Extension<Current>>) -> ApiResult<Current> {
    ext.map(|e| e.0).ok_or(AppError::Unauthorized)
}

#[utoipa::path(get, path="/api/v1/me/sessions",tag="auth", params(Filters),
    description="Sessions and devices for the current user. The identifiers do not grant access to a session.",
    responses(
        (status=200,body=SessionPage),
        (status=400,description="Invalid filter or page number",
            content((String="text/plain"),(svod_kernel::error::ErrorBody="application/json"))),
        (status=401)
    ))]
async fn list(
    State(cx): State<AuthCtx>,
    ext: Option<Extension<Current>>,
    Query(q): Query<Filters>,
) -> ApiResult<Json<SessionPage>> {
    let me = current(ext)?;
    let page = q.page.unwrap_or(1);
    let limit = q.limit.unwrap_or(25);
    let status = q.status.as_deref().unwrap_or("all");
    if !(1..=100).contains(&limit)
        || page < 1
        || !matches!(status, "all" | "active" | "revoked" | "expired")
    {
        return Err(AppError::BadRequest("Check status, page, and limit".into()));
    }
    let order = match q.sort.as_deref().unwrap_or("last_seen:desc") {
        "last_seen:desc" => "last_seen_at DESC",
        "last_seen:asc" => "last_seen_at ASC",
        "created_at:desc" => "created_at DESC",
        "created_at:asc" => "created_at ASC",
        _ => {
            return Err(AppError::BadRequest("Invalid sort order".into()));
        }
    };
    let sessions = cx.platform.require::<Sessions>();
    let mut db = sessions.pool.get().await.map_err(internal)?;
    let rows = sql_query(format!("WITH filtered AS (
        SELECT id,created_at,last_seen_at,status FROM auth_sessions
        CROSS JOIN LATERAL (SELECT CASE WHEN revoked_at IS NOT NULL THEN 'revoked'
            WHEN expires_at<=now() THEN 'expired' ELSE 'active' END AS status) state
        WHERE user_id=$1 AND ($2='all' OR status=$2)
    ), selected AS (
        SELECT id,status FROM filtered ORDER BY {order},id LIMIT $3 OFFSET $4
    ) SELECT (SELECT count(*) FROM filtered) AS total,$3 AS \"limit\",$5 AS page,
        coalesce(jsonb_agg(jsonb_build_object('id',s.id,'current',s.id=$6,'status',f.status,'method',s.method,
        'createdAt',s.created_at,'lastSeenAt',s.last_seen_at,'expiresAt',s.expires_at,'revokedAt',s.revoked_at,
        'revokeReason',s.revoke_reason,'ip',s.ip,'userAgent',s.user_agent,'device',s.device,'timezone',s.timezone,
        'location',s.location) ORDER BY s.{order},s.id),'[]'::jsonb) AS items
        FROM selected f JOIN auth_sessions s ON s.id=f.id"))
        .bind::<SqlUuid,_>(me.user_id).bind::<Text,_>(status).bind::<Integer,_>(limit)
        .bind::<BigInt,_>(i64::from(page-1)*i64::from(limit)).bind::<Integer,_>(page)
        .bind::<SqlUuid,_>(me.id).get_result(&mut *db).await.map_err(internal)?;
    Ok(Json(rows))
}

impl Sessions {
    async fn revoke(
        &self,
        user: Uuid,
        id: Option<Uuid>,
        except: bool,
        reason: &str,
    ) -> ApiResult<usize> {
        let mut db = self.pool.get().await.map_err(internal)?;
        sql_query(
            "UPDATE auth_sessions SET revoked_at=now(),revoke_reason=$4 WHERE user_id=$1
            AND ($2 IS NULL OR (id=$2)<>$3) AND revoked_at IS NULL AND expires_at>now()",
        )
        .bind::<SqlUuid, _>(user)
        .bind::<Nullable<SqlUuid>, _>(id)
        .bind::<Bool, _>(except)
        .bind::<Text, _>(reason)
        .execute(&mut *db)
        .await
        .map_err(internal)
    }
}

#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth",
    description = "End the current server-side session.",
    responses((status = 200, headers(("Set-Cookie" = String))), (status = 403)))]

pub(crate) async fn logout(
    State(cx): State<AuthCtx>,
    ext: Option<Extension<Current>>,
    jar: CookieJar,
) -> ApiResult<CookieJar> {
    let sessions = cx.platform.require::<Sessions>();
    if let Some(Extension(me)) = ext {
        sessions
            .revoke(me.user_id, Some(me.id), false, "logout")
            .await?;
    }
    Ok(sessions.policy.clear(jar))
}

#[utoipa::path(delete,path="/api/v1/me/sessions/{id}",operation_id="revoke_session",tag="auth",params(("id"=Uuid,Path,)),
    description="End your session on the selected device.",
    responses((status=204,headers(("Set-Cookie"=String))),(status=401),(status=403),(status=404)))]
async fn revoke(
    State(cx): State<AuthCtx>,
    ext: Option<Extension<Current>>,
    Path(id): Path<Uuid>,
    jar: CookieJar,
) -> ApiResult<(StatusCode, CookieJar)> {
    let me = current(ext)?;
    let sessions = cx.platform.require::<Sessions>();
    if sessions
        .revoke(me.user_id, Some(id), false, "logout")
        .await?
        == 0
    {
        return Err(AppError::NotFound);
    }
    Ok((
        StatusCode::NO_CONTENT,
        if me.id == id {
            sessions.policy.clear(jar)
        } else {
            jar
        },
    ))
}

#[utoipa::path(post,path="/api/v1/me/sessions/logout-others",tag="auth",description="Sign out on other devices.",
    responses((status=200,body=Terminated),(status=401),(status=403)))]
async fn logout_others(
    State(cx): State<AuthCtx>,
    ext: Option<Extension<Current>>,
) -> ApiResult<Json<Terminated>> {
    let me = current(ext)?;
    let terminated_count = cx
        .platform
        .require::<Sessions>()
        .revoke(me.user_id, Some(me.id), true, "logout_others")
        .await?;
    Ok(Json(Terminated { terminated_count }))
}

#[utoipa::path(delete,path="/api/v1/admin/users/{id}/sessions",tag="auth",params(("id"=Uuid,Path,)),
    description="Administrator ends all sessions for a user.",responses((status=200,body=Terminated),(status=401),(status=403)))]
async fn revoke_all(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Terminated>> {
    crate::user_admin::require_admin(&user)?;
    let terminated_count = cx
        .platform
        .require::<Sessions>()
        .revoke(id, None, false, "admin")
        .await?;
    Ok(Json(Terminated { terminated_count }))
}
