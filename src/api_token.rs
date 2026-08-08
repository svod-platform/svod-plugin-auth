//! Долгоживущие API-токены (`mytask_*`) для агентов/интеграций.
//!
//! Токен предъявляется как `Authorization: Bearer mytask_…`; в БД хранится только
//! SHA-256 hex (сам токен виден один раз при создании). Личность владельца —
//! СНИМОК на момент создания (uid/username/имя/роль), поэтому аутентификация по
//! токену не ходит в справочник пользователей. Резолвер (`ApiTokenResolver`)
//! подключается в ядро — экстрактор `CurrentUser` принимает bearer, когда cookie
//! нет.
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;

use svod_kernel::domain::access::{AuthUser, Role};
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::session::{ApiTokenResolver, CurrentUser};

use crate::AuthCtx;
use crate::store::{ApiToken, ApiTokenNew, ApiTokenRepo};
use std::sync::Arc;

/// SHA-256 hex от строки токена (ручное hex-кодирование — как в handlers.rs,
/// без внешнего крейта `hex`).
fn hash_token(plaintext: &str) -> String {
    Sha256::digest(plaintext.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Сгенерировать новый plaintext-токен `mytask_<256 бит hex>`.
fn gen_plaintext() -> String {
    format!(
        "mytask_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
}

/// Разобрать срок жизни (`30d`/`90d`/`365d`/`Nd`) в момент истечения от now.
/// Пусто/None — бессрочный. Некорректное значение — ошибка.
fn expires_from(spec: Option<&str>) -> ApiResult<Option<chrono::DateTime<chrono::Utc>>> {
    match spec.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => {
            let days: i64 = s
                .strip_suffix('d')
                .unwrap_or(s)
                .parse()
                .map_err(|_| AppError::BadRequest("expires_in: ожидается число дней, напр. 90d".into()))?;
            if days <= 0 {
                return Err(AppError::BadRequest("expires_in: срок должен быть положительным".into()));
            }
            Ok(Some(chrono::Utc::now() + chrono::Duration::days(days)))
        }
    }
}

// ── DTO ──────────────────────────────────────────────────────────────────────
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiTokenRequest {
    /// Человекочитаемая метка токена (напр. «CI», «Claude Code»).
    pub name: String,
    /// Срок жизни: `30d`/`90d`/`365d`. Пусто — бессрочный.
    #[serde(default)]
    pub expires_in: Option<String>,
}

/// Представление токена без секрета (для списка/управления).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiTokenView {
    pub id: Uuid,
    pub name: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Унаследованный токен (перенесён из прежней системы): работает, но требует
    /// ротации. Фронт показывает бейдж и кнопку «Ротировать».
    pub legacy: bool,
}

impl From<ApiToken> for ApiTokenView {
    fn from(t: ApiToken) -> Self {
        ApiTokenView {
            id: t.id,
            name: t.name,
            role: t.role,
            expires_at: t.expires_at,
            created_at: t.created_at,
            legacy: t.legacy,
        }
    }
}

/// Ответ создания: сам токен (виден ОДИН раз) + его представление.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiTokenResponse {
    /// Plaintext `mytask_…` — показывается только сейчас, больше не восстановить.
    pub token: String,
    #[serde(flatten)]
    pub view: ApiTokenView,
}

// ── Хендлеры ───────────────────────────────────────────────────────────────
#[utoipa::path(
    post, path = "/api/v1/tokens", tag = "api-tokens",
    description = "Создать API-токен (mytask_*) от своей личности. Токен виден один раз.",
    request_body = CreateApiTokenRequest,
    responses((status = 201, body = CreateApiTokenResponse), (status = 400), (status = 401))
)]
pub async fn create(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Json(req): Json<CreateApiTokenRequest>,
) -> ApiResult<(StatusCode, Json<CreateApiTokenResponse>)> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("имя токена обязательно".into()));
    }
    let expires_at = expires_from(req.expires_in.as_deref())?;
    let plaintext = gen_plaintext();
    let token = cx
        .api_tokens
        .create_api_token(ApiTokenNew {
            user_id: user.uid.clone(),
            username: user.sub.clone(),
            owner_name: user.name.clone(),
            name,
            role: user.role.key().to_string(),
            token_hash: hash_token(&plaintext),
            expires_at,
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(CreateApiTokenResponse {
            token: plaintext,
            view: token.into(),
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/v1/tokens", tag = "api-tokens",
    description = "Свои API-токены (без секретов).",
    responses((status = 200, body = [ApiTokenView]), (status = 401))
)]
pub async fn list(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<ApiTokenView>>> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let list = cx.api_tokens.list_api_tokens(&user.uid).await?;
    Ok(Json(list.into_iter().map(ApiTokenView::from).collect()))
}

#[utoipa::path(
    delete, path = "/api/v1/tokens/{id}", tag = "api-tokens",
    description = "Отозвать свой API-токен.",
    params(("id" = Uuid, Path, description = "uuid токена")),
    responses((status = 204), (status = 401), (status = 404))
)]
pub async fn revoke(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    if cx.api_tokens.delete_api_token(id, &user.uid).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

#[utoipa::path(
    post, path = "/api/v1/tokens/{id}/rotate", tag = "api-tokens",
    description = "Ротировать токен: выпустить новый (виден один раз) и отозвать старый. \
Так унаследованные (legacy) токены заменяются нативными.",
    params(("id" = Uuid, Path, description = "uuid ротируемого токена")),
    responses((status = 201, body = CreateApiTokenResponse), (status = 401), (status = 404))
)]
pub async fn rotate(
    State(cx): State<AuthCtx>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<CreateApiTokenResponse>)> {
    if user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    // Старый токен — среди своих (по владельцу), иначе 404.
    let old = cx
        .api_tokens
        .list_api_tokens(&user.uid)
        .await?
        .into_iter()
        .find(|t| t.id == id)
        .ok_or(AppError::NotFound)?;
    // Новый нативный токен наследует метку/срок/личность старого.
    let plaintext = gen_plaintext();
    let created = cx
        .api_tokens
        .create_api_token(ApiTokenNew {
            user_id: user.uid.clone(),
            username: user.sub.clone(),
            owner_name: user.name.clone(),
            name: old.name.clone(),
            role: user.role.key().to_string(),
            token_hash: hash_token(&plaintext),
            expires_at: old.expires_at,
        })
        .await?;
    // Старый отзываем — прежний секрет перестаёт действовать.
    cx.api_tokens.delete_api_token(id, &user.uid).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreateApiTokenResponse {
            token: plaintext,
            view: created.into(),
        }),
    ))
}

// ── Резолвер для ядра ────────────────────────────────────────────────────────
/// Реализация ядрового порта: bearer `mytask_…` → личность из снимка токена.
pub struct TokenResolver {
    pub repo: Arc<dyn ApiTokenRepo>,
}

#[async_trait::async_trait]
impl ApiTokenResolver for TokenResolver {
    async fn resolve(
        &self,
        plaintext: &str,
        model: Option<Arc<svod_kernel::authz::RoleModel>>,
    ) -> Option<AuthUser> {
        let t = self
            .repo
            .find_api_token_by_hash(&hash_token(plaintext))
            .await
            .ok()
            .flatten()?;
        // Просроченный — не пускаем.
        if let Some(exp) = t.expires_at
            && exp <= chrono::Utc::now()
        {
            return None;
        }
        Some(AuthUser {
            uid: t.user_id,
            sub: t.username,
            name: t.owner_name,
            role: Role::new(t.role),
            model,
        })
    }
}
