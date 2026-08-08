//! Описание поверхности плагина для OpenAPI (фаза 6, шаг 7).
//!
//! Пути и схемы объявляет тот, кто их создаёт, а хост только склеивает: новый
//! проект собирает спеку из своих плагинов, не правя общий код.
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    // Раздел спеки описывает тот, чьи это маршруты: хост не должен знать
    // названия чужих разделов.
    tags(
        (name = "auth", description = "Аутентификация и профиль"),
        (name = "setup", description = "Первичная настройка (First Setup, админ)"),
    ),
    paths(
        crate::handlers::login,
        crate::handlers::login_totp,
        crate::handlers::totp_status,
        crate::handlers::totp_setup,
        crate::handlers::totp_enable,
        crate::handlers::totp_disable,
        crate::user_admin::reset_user_totp,
        crate::handlers::forgot_password,
        crate::handlers::logout,
        crate::handlers::me,
        crate::handlers::set_my_avatar,
        crate::handlers::users,
        crate::handlers::user_profile,
        crate::oidc::providers,
        crate::oidc::login,
        crate::oidc::callback,
        crate::oidc::logout,
        crate::user_admin::list_users,
        crate::user_admin::create_user,
        crate::user_admin::update_user,
        crate::user_admin::set_password,
        crate::user_admin::user_logins,
        crate::user_admin::delete_user,
        crate::user_admin::list_tokens,
        crate::user_admin::create_token,
        crate::user_admin::delete_token,
        crate::user_admin::list_oidc_grants,
        crate::user_admin::create_oidc_grant,
        crate::user_admin::delete_oidc_grant,
        crate::handlers::register_info,
        crate::handlers::register,
        crate::setup::status,
        crate::setup::state,
        crate::setup::complete,
        crate::api_token::create,
        crate::api_token::list,
        crate::api_token::revoke,
        crate::api_token::rotate,
    ),
    components(schemas(
        crate::dto::LocalUserView,
        crate::dto::CreateUserRequest,
        crate::dto::UpdateUserRequest,
        crate::dto::SetPasswordRequest,
        crate::dto::LoginEventView,
        crate::dto::RegistrationTokenView,
        crate::dto::CreateTokenRequest,
        crate::dto::OidcRoleGrantView,
        crate::dto::CreateOidcRoleGrantRequest,
        crate::dto::RegisterInfo,
        crate::dto::RegisterRequest,
        crate::dto::ForgotPasswordRequest,
        crate::handlers::LoginRequest,
        crate::handlers::UserInfo,
        crate::handlers::AvatarRequest,
        crate::handlers::LoginResponse,
        crate::handlers::TotpCodeRequest,
        crate::handlers::TotpSetupResponse,
        crate::handlers::TotpStatusResponse,
        crate::handlers::TotpEnableResponse,
        crate::oidc::AuthProviders,
        crate::setup::SetupStatus,
        crate::setup::SetupState,
        crate::api_token::CreateApiTokenRequest,
        crate::api_token::ApiTokenView,
        crate::api_token::CreateApiTokenResponse,
    ))
)]
pub struct PluginApi;
