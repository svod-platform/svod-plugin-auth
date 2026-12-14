//! Контракты способов входа. Прежний `PluginApi` собирается из тех же частей.
use utoipa::{OpenApi, openapi::OpenApi as Document};

#[derive(OpenApi)]
#[openapi(
    tags(
        (name = "auth", description = "Аутентификация и профиль"),
        (name = "setup", description = "Первичная настройка (First Setup, админ)"),
    ),
    paths(
        crate::handlers::logout, crate::handlers::me, crate::handlers::set_my_avatar,
        crate::handlers::set_my_timezone, crate::handlers::roles, crate::handlers::users,
        crate::handlers::user_profile, crate::oidc::providers, crate::user_admin::list_users,
        crate::user_admin::update_user, crate::user_admin::user_logins, crate::user_admin::delete_user,
        crate::setup::status, crate::setup::state, crate::setup::complete,
    ),
    components(schemas(
        crate::dto::LocalUserView, crate::dto::UpdateUserRequest, crate::dto::LoginEventView,
        crate::handlers::UserInfo, crate::handlers::SessionInfo, crate::geoip::SessionLocation,
        crate::handlers::RoleInfo, crate::handlers::AvatarRequest, crate::handlers::TimeZoneRequest,
        crate::oidc::AuthProviders, crate::setup::SetupStatus, crate::setup::SetupState,
    ))
)]
pub(crate) struct CoreApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::handlers::login,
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
        crate::handlers::LoginRequest,
        crate::handlers::LoginResponse
    ))
)]
struct PasswordApi;

#[derive(OpenApi)]
#[openapi(
    paths(crate::password::change_password),
    components(schemas(crate::password::ChangePasswordRequest))
)]
struct ChangePasswordApi;

pub(crate) fn password(managed: bool) -> Document {
    let mut doc = PasswordApi::openapi();
    if managed {
        doc.merge(ChangePasswordApi::openapi());
    }
    doc
}

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::handlers::login_totp,
        crate::handlers::totp_status,
        crate::handlers::totp_setup,
        crate::handlers::totp_enable,
        crate::handlers::totp_disable,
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
        crate::oidc::login,
        crate::oidc::callback,
        crate::user_admin::list_oidc_grants,
        crate::user_admin::create_oidc_grant,
        crate::user_admin::delete_oidc_grant
    ),
    components(schemas(crate::dto::OidcRoleGrantView, crate::dto::CreateOidcRoleGrantRequest))
)]
struct OidcApi;

#[derive(OpenApi)]
#[openapi(paths(crate::oidc::logout))]
struct LegacyLogout;
#[derive(OpenApi)]
#[openapi(paths(crate::oidc::managed::logout))]
struct ManagedLogout;

pub(crate) fn oidc(managed: bool) -> Document {
    let mut doc = OidcApi::openapi();
    doc.merge(if managed {
        ManagedLogout::openapi()
    } else {
        LegacyLogout::openapi()
    });
    doc
}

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

pub struct PluginApi;
impl OpenApi for PluginApi {
    fn openapi() -> Document {
        let mut doc = CoreApi::openapi();
        doc.merge(password(false));
        doc.merge(TotpApi::openapi());
        doc.merge(oidc(false));
        doc.merge(TokenApi::openapi());
        doc
    }
}
