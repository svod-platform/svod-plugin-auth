//! Contracts for accounts and individual login methods.
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    tags(
        (name = "auth", description = "Authentication and profile"),
        (name = "setup", description = "Initial setup (First Setup, admin)"),
    ),
    paths(
        crate::handlers::me, crate::handlers::set_my_avatar,
        crate::handlers::set_my_timezone, crate::handlers::roles, crate::handlers::users,
        crate::handlers::user_profile, crate::providers::available, crate::user_admin::list_users,
        crate::user_admin::update_user, crate::user_admin::user_logins, crate::user_admin::delete_user,
        crate::setup::status, crate::setup::state, crate::setup::complete,
    ),
    components(schemas(
        crate::dto::LocalUserView, crate::dto::UpdateUserRequest, crate::dto::LoginEventView,
        crate::handlers::UserInfo, crate::handlers::SessionInfo, crate::geoip::SessionLocation,
        crate::handlers::RoleInfo, crate::handlers::AvatarRequest, crate::handlers::TimeZoneRequest,
        crate::oidc::AuthProviders, crate::oidc::CsrfTransport,
        crate::setup::SetupStatus, crate::setup::SetupState,
    ))
)]
pub(crate) struct CoreApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::sessions::login::password,
        crate::password::change_password,
        crate::handlers::forgot_password,
        crate::handlers::register_info,
        crate::handlers::register,
        crate::user_admin::create_user,
        crate::user_admin::set_password,
        crate::user_admin::list_tokens,
        crate::user_admin::create_token,
        crate::user_admin::delete_token
    ),
    components(schemas(
        crate::dto::CreateUserRequest,
        crate::dto::SetPasswordRequest,
        crate::dto::RegistrationTokenView,
        crate::dto::CreateTokenRequest,
        crate::dto::RegisterInfo,
        crate::dto::RegisterRequest,
        crate::dto::ForgotPasswordRequest,
        crate::handlers::ForgotPasswordResponse,
        crate::password::ChangePasswordRequest,
        crate::handlers::LoginRequest,
        crate::handlers::LoginResponse
    ))
)]
pub(crate) struct PasswordApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::sessions::login::factor,
        crate::handlers::totp_status,
        crate::handlers::totp_setup,
        crate::sessions::login::enable,
        crate::sessions::login::disable,
        crate::user_admin::reset_user_totp
    ),
    components(schemas(
        crate::handlers::TotpCodeRequest,
        crate::handlers::TotpSetupResponse,
        crate::handlers::TotpStatusResponse,
        crate::handlers::TotpEnableResponse
    ))
)]
pub(crate) struct TotpApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::oidc::managed::login,
        crate::oidc::managed::logout,
        crate::oidc::callback,
        crate::user_admin::list_oidc_grants,
        crate::user_admin::create_oidc_grant,
        crate::user_admin::delete_oidc_grant
    ),
    components(schemas(
        crate::dto::OidcRoleGrantView, crate::dto::CreateOidcRoleGrantRequest,
        crate::oidc::LogoutRedirect<'static>
    ))
)]
pub(crate) struct OidcApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::api_token::create,
        crate::api_token::list,
        crate::api_token::revoke,
        crate::api_token::rotate
    ),
    components(schemas(
        crate::api_token::CreateApiTokenRequest,
        crate::api_token::ApiTokenView,
        crate::api_token::CreateApiTokenResponse
    ))
)]
pub(crate) struct TokenApi;
