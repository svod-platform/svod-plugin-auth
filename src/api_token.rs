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
use jiff::{SignedDuration, Timestamp};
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

/// Область токена: всё, что может владелец.
pub const SCOPE_FULL: &str = "full";
/// Область токена ИИ-помощника: только создание и правка своих черновиков.
/// Какие запросы это значит, решает продукт (он знает маршруты каталога).
pub const SCOPE_DRAFTS: &str = "drafts";

/// SHA-256 hex от строки токена (ручное hex-кодирование — как в handlers.rs,
/// без внешнего крейта `hex`). Публичный: по нему продукт находит токен запроса.
pub fn hash_token(plaintext: &str) -> String {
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
fn expires_from(spec: Option<&str>, now: Timestamp) -> ApiResult<Option<Timestamp>> {
    match spec.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => {
            let days: i64 = s.strip_suffix('d').unwrap_or(s).parse().map_err(|_| {
                AppError::BadRequest("expires_in: ожидается число дней, напр. 90d".into())
            })?;
            if days <= 0 {
                return Err(AppError::BadRequest(
                    "expires_in: срок должен быть положительным".into(),
                ));
            }
            days.checked_mul(86_400)
                .and_then(|seconds| now.checked_add(SignedDuration::from_secs(seconds)).ok())
                .map(Some)
                .ok_or_else(|| AppError::BadRequest("expires_in: срок слишком велик".into()))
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
    /// Область: `full` (по умолчанию) или `drafts` — только черновики.
    #[serde(default)]
    pub scope: Option<String>,
}

/// Представление токена без секрета (для списка/управления).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiTokenView {
    pub id: Uuid,
    pub name: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<Timestamp>,
    #[schema(value_type = String, format = DateTime)]
    pub created_at: Timestamp,
    /// Унаследованный токен (перенесён из прежней системы): работает, но требует
    /// ротации. Фронт показывает бейдж и кнопку «Ротировать».
    pub legacy: bool,
    /// Последнее использование. По нему владелец нескольких токенов понимает,
    /// какой из них сейчас в деле: секрет в базе не хранится, сравнить не с чем.
    /// `None` — с момента появления отметки токеном не пользовались.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_used_at: Option<Timestamp>,
    /// Область: `full` или `drafts`.
    pub scope: String,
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
            last_used_at: t.last_used_at,
            scope: t.scope,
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
    let expires_at = expires_from(req.expires_in.as_deref(), Timestamp::now())?;
    let scope = match req.scope.as_deref().map(str::trim) {
        None | Some("") | Some(SCOPE_FULL) => SCOPE_FULL,
        Some(SCOPE_DRAFTS) => SCOPE_DRAFTS,
        Some(other) => {
            return Err(AppError::BadRequest(format!(
                "scope: ожидается «{SCOPE_FULL}» или «{SCOPE_DRAFTS}», получено «{other}»"
            )));
        }
    };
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
            scope: scope.to_string(),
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
    // Новый токен наследует метку и срок старого, а личность берёт СВЕЖУЮ из
    // справочника по стабильному uid. Раньше она бралась из `user` — то есть из
    // снимка того, кто вызывает; при ротации самим токеном устаревший логин
    // просто переезжал в новый токен и продолжал врать.
    let fresh = svod_kernel::directory::entries_of(&cx.platform)
        .await
        .into_iter()
        .find(|e| e.uid == user.uid);
    let (username, owner_name, role) = match fresh {
        Some(e) => (e.username, e.name, e.role),
        None => (
            user.sub.clone(),
            user.name.clone(),
            user.role.key().to_string(),
        ),
    };
    let plaintext = gen_plaintext();
    let created = cx
        .api_tokens
        .create_api_token(ApiTokenNew {
            user_id: user.uid.clone(),
            username,
            owner_name,
            name: old.name.clone(),
            role,
            token_hash: hash_token(&plaintext),
            expires_at: old.expires_at,
            // Ротация меняет секрет, а не права: узкий токен остаётся узким.
            scope: old.scope.clone(),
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
/// Насколько загрубляется отметка использования: чаще раза в N минут в БД не
/// пишем. Для ответа на вопрос «каким токеном сейчас ходят» точности хватает.
const TOUCH_EVERY_MIN: i64 = 5;

/// Реализация ядрового порта: bearer `mytask_…` → личность из снимка токена.
pub struct TokenResolver {
    pub repo: Arc<dyn ApiTokenRepo>,
    /// Справочник учёток: личность берём отсюда по стабильному uid.
    pub users: Arc<dyn crate::store::UserRepo>,
}

#[async_trait::async_trait]
impl ApiTokenResolver for TokenResolver {
    async fn resolve(
        &self,
        plaintext: &str,
        model: Option<Arc<svod_kernel::authz::RoleModel>>,
    ) -> Option<AuthUser> {
        self.resolve_owner(plaintext, model, true).await
    }
}

pub(crate) struct ManagedResolver(pub TokenResolver);

#[async_trait::async_trait]
impl ApiTokenResolver for ManagedResolver {
    async fn resolve(
        &self,
        plaintext: &str,
        model: Option<Arc<svod_kernel::authz::RoleModel>>,
    ) -> Option<AuthUser> {
        self.0.resolve_owner(plaintext, model, false).await
    }
}

impl TokenResolver {
    async fn resolve_owner(
        &self,
        plaintext: &str,
        model: Option<Arc<svod_kernel::authz::RoleModel>>,
        allow_builtin: bool,
    ) -> Option<AuthUser> {
        let t = self
            .repo
            .find_api_token_by_hash(&hash_token(plaintext))
            .await
            .ok()
            .flatten()?;
        // Просроченный — не пускаем.
        if let Some(exp) = t.expires_at
            && exp <= Timestamp::now()
        {
            return None;
        }
        // Отметка использования — с загрублением до TOUCH_EVERY и в фоне: она
        // нужна человеку в настройках, а не запросу, и платить за неё записью в
        // БД на каждый вызов API незачем.
        let now = Timestamp::now();
        let stale = t
            .last_used_at
            .is_none_or(|prev| now - prev >= SignedDuration::from_mins(TOUCH_EVERY_MIN));
        if stale {
            let repo = self.repo.clone();
            let id = t.id;
            tokio::spawn(async move {
                if let Err(e) = repo.touch_api_token(id, now).await {
                    tracing::warn!("отметка использования токена не записана: {e}");
                }
            });
        }
        // Личность — из справочника по стабильному uid, а НЕ из снимка в токене.
        // Снимок делается один раз при выдаче и с тех пор врёт: у человека
        // сменился логин — и всё, что ищется по логину, перестало находиться.
        // Наблюдалось на проде: `/tokens` (ключ — uid) отдавал токены, а
        // `/notifications` (ключ — логин) отдавал пустой список тому же
        // человеку. Роль тоже обновляем: понижение в правах должно доходить до
        // выданных токенов, иначе отобранный доступ живёт до отзыва токена.
        let fresh = self
            .users
            .find_local_user_by_uid(&t.user_id)
            .await
            .ok()
            .flatten();
        let (sub, name, role) = match fresh {
            Some(u) if u.active => (u.username, u.name, u.role),
            // Учётка отключена — токен под ней больше не пускаем.
            Some(_) => return None,
            // Встроенные аккаунты строки в БД не имеют: остаётся снимок.
            None if allow_builtin => (t.username, t.owner_name, t.role),
            None => return None,
        };
        Some(AuthUser {
            uid: t.user_id,
            sub,
            name,
            role: Role::new(role),
            model,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pg::MemAuth;
    use crate::store::ApiTokenNew;

    fn new_token(user_id: &str, username: &str, role: &str) -> ApiTokenNew {
        ApiTokenNew {
            user_id: user_id.into(),
            username: username.into(),
            owner_name: "Кто-то".into(),
            name: "agent".into(),
            role: role.into(),
            token_hash: hash_token(&gen_plaintext()),
            expires_at: None,
            scope: SCOPE_FULL.into(),
        }
    }

    #[test]
    fn expiry_uses_fixed_days_and_rejects_out_of_range_values() -> anyhow::Result<()> {
        let now: Timestamp = "2026-03-08T06:59:15.123456Z".parse()?;
        let tomorrow: Timestamp = "2026-03-09T06:59:15.123456Z".parse()?;

        for spec in [" 1d ", "1"] {
            assert_eq!(expires_from(Some(spec), now)?, Some(tomorrow));
        }
        for spec in [None, Some(" ")] {
            assert_eq!(expires_from(spec, now)?, None);
        }
        for spec in ["0d", "-1d", "1h", "10000000d", "9223372036854775807d"] {
            assert!(matches!(
                expires_from(Some(spec), now),
                Err(AppError::BadRequest(_))
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn expired_bearer_is_rejected() -> anyhow::Result<()> {
        let repo = Arc::new(MemAuth::default());
        let resolver = TokenResolver {
            repo: repo.clone(),
            users: repo.clone(),
        };
        let mut token = new_token("uid-1", "ivanov", "author");
        token.token_hash = hash_token("mytask_expired");
        token.expires_at = Some(Timestamp::UNIX_EPOCH);
        repo.create_api_token(token).await?;

        let mut token = new_token("uid-1", "ivanov", "author");
        token.token_hash = hash_token("mytask_permanent");
        repo.create_api_token(token).await?;

        assert!(resolver.resolve("mytask_expired", None).await.is_none());
        assert_eq!(
            resolver
                .resolve("mytask_permanent", None)
                .await
                .ok_or_else(|| anyhow::anyhow!("permanent user missing"))?
                .uid,
            "uid-1"
        );
        assert!(
            ManagedResolver(resolver)
                .resolve("mytask_permanent", None)
                .await
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn api_token_view_preserves_json_and_openapi_timestamps() -> anyhow::Result<()> {
        use serde_json::{json, to_value};
        use utoipa::OpenApi;

        let at = "2026-03-08T06:59:15.123456Z";
        let timestamp: Timestamp = at.parse()?;
        let mut view = ApiTokenView {
            id: Uuid::nil(),
            name: "agent".into(),
            role: "author".into(),
            expires_at: None,
            created_at: timestamp,
            legacy: false,
            last_used_at: None,
            scope: SCOPE_FULL.into(),
        };
        let mut expected = json!({
            "id": Uuid::nil(),
            "name": "agent",
            "role": "author",
            "createdAt": at,
            "legacy": false,
            "scope": SCOPE_FULL,
        });
        assert_eq!(to_value(&view)?, expected);
        view.expires_at = Some(timestamp);
        view.last_used_at = Some(timestamp);
        expected["expiresAt"] = json!(at);
        expected["lastUsedAt"] = json!(at);
        assert_eq!(to_value(&view)?, expected);

        let spec = to_value(crate::openapi::PluginApi::openapi())?;
        let schema = &spec["components"]["schemas"]["ApiTokenView"];
        let properties = &schema["properties"];
        let required = schema["required"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("required fields missing"))?;
        assert_eq!(properties["createdAt"]["type"], json!("string"));
        assert_eq!(properties["createdAt"]["format"], json!("date-time"));
        assert!(required.contains(&json!("createdAt")));
        for name in ["expiresAt", "lastUsedAt"] {
            assert_eq!(properties[name]["type"], json!(["string", "null"]));
            assert_eq!(properties[name]["format"], json!("date-time"));
            assert!(!required.contains(&json!(name)));
        }
        Ok(())
    }

    #[tokio::test]
    async fn object_ownership_is_scoped_to_the_token() -> anyhow::Result<()> {
        let repo = MemAuth::default();
        let a = repo
            .create_api_token(new_token("u1", "ivanov", "author"))
            .await?;
        let b = repo
            .create_api_token(new_token("u1", "ivanov", "author"))
            .await?;
        let obj = Uuid::new_v4();
        repo.remember_token_object(a.id, obj).await?;
        repo.remember_token_object(a.id, obj).await?; // повтор — без ошибки
        assert!(repo.token_owns_object(a.id, obj).await?);
        assert!(
            !repo.token_owns_object(b.id, obj).await?,
            "чужой токен того же человека"
        );
        assert!(!repo.token_owns_object(a.id, Uuid::new_v4()).await?);
        repo.remember_token_object(a.id, Uuid::new_v4()).await?;
        assert_eq!(
            repo.count_token_objects(a.id).await?,
            2,
            "повтор не считается дважды"
        );
        assert_eq!(repo.count_token_objects(b.id).await?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn token_owner_snapshot_tracks_account_changes() -> anyhow::Result<()> {
        let repo = MemAuth::default();
        repo.create_api_token(new_token("uid-1", "badlord", "admin"))
            .await?;
        repo.create_api_token(new_token("uid-2", "чужой", "employee"))
            .await?;

        let n = repo
            .refresh_api_token_owner("uid-1", "pr0tankist", "Сергей Раскутин", "manager")
            .await?;
        assert_eq!(n, 1, "тронут только токен своего владельца");

        let mine = repo.list_api_tokens("uid-1").await?;
        assert_eq!(mine[0].username, "pr0tankist");
        assert_eq!(mine[0].owner_name, "Сергей Раскутин");
        // Роль тоже часть снимка: иначе понижённый администратор сохранял бы
        // прежние права, пока ходит токеном.
        assert_eq!(mine[0].role, "manager");

        let other = repo.list_api_tokens("uid-2").await?;
        assert_eq!(other[0].username, "чужой", "чужой токен не задет");
        assert_eq!(other[0].role, "employee");
        Ok(())
    }

    #[tokio::test]
    async fn touching_token_updates_last_used_at() -> anyhow::Result<()> {
        let repo = MemAuth::default();
        let t = repo
            .create_api_token(new_token("uid-1", "badlord", "admin"))
            .await?;
        assert!(t.last_used_at.is_none(), "свежий токен ещё не использован");

        let at = Timestamp::now();
        repo.touch_api_token(t.id, at).await?;
        let after = repo.list_api_tokens("uid-1").await?;
        assert_eq!(after[0].last_used_at, Some(at));
        Ok(())
    }
}
