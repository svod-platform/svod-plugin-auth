use super::{Current, Sessions, login};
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
        .route("/auth/login", post(login::password))
        .route("/auth/login/totp", post(login::factor))
        .route("/auth/totp/enable", post(login::enable))
        .route("/auth/totp/disable", post(login::disable))
        .route("/auth/logout", post(logout))
        .route(
            "/auth/password/change",
            post(crate::password::change_password),
        )
        .route("/me/sessions", get(list))
        .route("/me/sessions/{id}", delete(revoke))
        .route("/me/sessions/logout-others", post(logout_others))
        .route("/admin/users/{id}/sessions", delete(revoke_all))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list,
        revoke,
        logout_others,
        revoke_all,
        crate::password::change_password
    ),
    components(schemas(
        SessionView,
        SessionPage,
        Terminated,
        crate::password::ChangePasswordRequest
    ))
)]
pub(crate) struct ManagedApi;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct Filters {
    /// active, revoked, expired или all (по умолчанию).
    status: Option<String>,
    /// Номер страницы, начиная с 1.
    page: Option<i32>,
    /// От 1 до 100. По умолчанию 25.
    limit: Option<i32>,
    /// last_seen:desc, last_seen:asc, created_at:desc или created_at:asc.
    sort: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SessionView {
    id: Uuid,
    current: bool,
    status: String,
    method: String,
    created_at: String,
    last_seen_at: String,
    expires_at: String,
    revoked_at: Option<String>,
    revoke_reason: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    device: Option<String>,
    timezone: Option<String>,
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
    description="Сессии и устройства текущего пользователя. Идентификаторы не дают доступа к сессии.",
    responses((status=200,body=SessionPage),(status=400),(status=401)))]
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
        return Err(AppError::BadRequest(
            "Проверьте status, page и limit".into(),
        ));
    }
    let order = match q.sort.as_deref().unwrap_or("last_seen:desc") {
        "last_seen:desc" => "last_seen_at DESC",
        "last_seen:asc" => "last_seen_at ASC",
        "created_at:desc" => "created_at DESC",
        "created_at:asc" => "created_at ASC",
        _ => {
            return Err(AppError::BadRequest(
                "Недопустимый порядок сортировки".into(),
            ));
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

pub(super) async fn logout(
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

#[utoipa::path(delete,path="/api/v1/me/sessions/{id}",tag="auth",params(("id"=Uuid,Path,)),
    description="Завершить свою сессию на выбранном устройстве.",responses((status=204),(status=401),(status=403),(status=404)))]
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

#[utoipa::path(post,path="/api/v1/me/sessions/logout-others",tag="auth",description="Выйти на остальных устройствах.",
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
    description="Администратор завершает все сессии пользователя.",responses((status=200,body=Terminated),(status=401),(status=403)))]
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
