# Authentication operations and migration

[Back to overview](../README.md)

## Auth and RBAC migration

1. Update `svod-kernel` 0.4, `svod-host` with `SessionLayer` support, and `svod-plugin-auth` together. Replace `AuthPlugin`, `AuthPlugin::local()`, and `AuthPlugin::managed()` with `AuthPlugin::core()` and explicitly register the required login modules. Preserve the application's `RoleModel`.
2. Back up PostgreSQL and stop old instances. Set the same `AUTH_SECRET` of at least 32 bytes on all instances. Standard migrations preserve existing UUIDs, roles, password hashes, and tokens. For the first login without OIDC, prepare an active PostgreSQL account in advance with a role that has the `admin` capability. This crate no longer creates built-in accounts from `BOOTSTRAP_ADMIN_*` or demo settings. Tokens with `legacy=true` no longer grant access. Replace them from an active owner session. If a token referred to a built-in account without a UUID, issue a new one for the account in the database. Old records do not need to be deleted.
3. If the service used OIDC, first apply the `auth-oidc` module migration. Before allowing traffic, record verified `issuer` and `sub` pairs and UUIDs of existing `source='oidc'` records in `auth_oidc_subjects`. Matching email addresses or usernames is not sufficient. For Bearer, set the allowed `aud` values in `OIDC_BEARER_AUDIENCE`; without them, Bearer login via OIDC is disabled. To change settings in a running application, use `oidc::reconfigure(&state, Some(config))`.
4. Legacy JWT cookies are not accepted: users migrating from JWT must sign in again. For mutating requests with an active session, send a CSRF header. Replace OIDC GET logout with `POST /api/v1/auth/oidc/logout`; regular logout remains `POST /api/v1/auth/logout`. Do not serve the same domain with the old and new applications at the same time.
5. If the application uses RBAC, prepare group and permission assignments by scope in PostgreSQL for existing UUIDs, then register `RbacPlugin::core()`. `RoleModel` remains the application's role model; the `roles`, `hybrid`, and `SVOD_RBAC_MODE` modes are no longer used.

## Choosing Sign-In Methods

Register `AuthPlugin::core()` and the authentication modules you need from `svod_plugin_auth`. For example:

```rust
use svod_plugin_auth::{AuthPlugin, GeoIpPlugin, PasswordPlugin, TotpPlugin};
use svod_kernel::plugin::Plugin;

let plugins: Vec<Box<dyn Plugin>> = vec![
    Box::new(AuthPlugin::core()),
    Box::new(PasswordPlugin),
    Box::new(TotpPlugin),
    Box::new(GeoIpPlugin),
];
```

| Plugin | ID | What it provides |
|---|---|---|
| `GeoIpPlugin` | `auth-geoip` | Determines sign-in location using a local City MMDB |
| `PasswordPlugin` | `auth-password` | Password sign-in, password rules, attempt limits, invitations, and password reset |
| `TotpPlugin` | `auth-totp` | Second factor and backup codes. Requires `auth-password`. Without this module, a user with active TOTP cannot sign in with only a password |
| `OidcPlugin` | `auth-oidc` | OIDC sign-in and role assignments. Logout via `POST /api/v1/auth/oidc/logout` with CSRF. `OIDC_BEARER_AUDIENCE` must be set for Bearer |
| `ApiTokenPlugin` | `auth-api-token` | Personal tokens. An active account is required for every request |
| `OAuthPlugin` | `auth-oauth` | Issues tokens to applications using OAuth 2.0 with PKCE. Requires `auth-api-token` |

Static OIDC requires `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` or their equivalents in Settings. The provider stays disabled if any of them is blank. Configure a local administrator before migrating.

OIDC accounts are identified by `issuer` and `sub`, so a provider-side username change does not change the linked account. By default, the first sign-in with a new pair creates a user if the username is available. To allow migration by verified email, set `SVOD_OIDC_LINK_VERIFIED_EMAIL=true`. This requests the `email` scope and can link a new subject to one active OIDC account with a matching address. It never links local accounts or changes the existing account's role.

`GET /api/v1/auth/providers` reports the available interactive sign-in methods and, when enabled, the CSRF cookie and header names in `csrf`. To log out through OIDC without following a cross-origin HTTP redirect, send `Accept: application/json` with the logout POST and navigate to the returned `redirectUrl`. Without that header, the same destination is returned as a 303 redirect. The host exposes only enabled modules in its live Swagger document.

Use the sibling checkout layout documented in the [README](../README.md). All modules must use the same kernel version and checkout.

The module checks for the `admin` capability when changing one's own account and selecting recipients for password reset requests. If the application has multiple administrative roles, all of them receive the requests. This checks `RoleModel`, not RBAC permissions.

## Managed Sessions

`POST /api/v1/auth/login` accepts `username` and `password`. For the second factor, send `code` to `/api/v1/auth/login/totp` with the same `pre2fa` cookie within five minutes. An authenticator code or a one-time backup code is accepted. Successful sign-in replaces the client's previous session. The database stores an HMAC of the key, not the cookie itself. Rotating `AUTH_SECRET` requires users to sign in again. Change the secret synchronously across all instances and do not revert to the old value.

The session cookie is always `HttpOnly`. For mutating requests with an active session, including GraphQL POST, send the value of the readable `svod_csrf` cookie in `X-CSRF-Token`. If the CSRF cookie is missing, request `GET /api/v1/me`. For a non-browser client, `X-Session-ID` replaces only the session cookie; the CSRF requirement remains. A UUID from the device list alone does not grant access to a session.

| Route relative to `/api/v1` | Action |
|---|---|
| `GET /me/sessions` | Own devices, status, sign-in, activity, and expiration times, address, and location. Filters `status=active\|expired\|revoked\|all`, `page`, `limit` (up to 100), `sort=last_seen:desc` or `created_at:asc` |
| `DELETE /me/sessions/{id}` | End your own session, including the current one |
| `POST /me/sessions/logout-others` | End other sessions |
| `POST /auth/logout` | Revoke the current session and clear the cookie |
| `DELETE /admin/users/{id}/sessions` | An administrator ends all sessions for the specified user |
| `POST /auth/password/change` | Change the password using `currentPassword` and `password`. After changing the password, role, username, second factor, or account lock status, a new sign-in is required |

### Startup Settings

Use the same database, identical settings, and synchronized clocks for all instances. If the database is unavailable, the server does not fall back to JWT.

| Variables prefixed with `SVOD_SESSION_` | Default |
|---|---|
| `MAX_AGE_SECONDS`, `TOUCH_SECONDS` | 2,592,000 seconds of inactivity. Refreshed no more often than every 120 seconds or one quarter of the lifetime, whichever is shorter |
| `ABSOLUTE_SECONDS`, `MAX_ACTIVE` | `0` disables the overall time limit and device limit. When the limit is exceeded, the least active session is terminated |
| `COOKIE`, `HEADER` | `session`, `X-Session-ID`. An empty `HEADER` disables the header |
| `PATH`, `DOMAIN` | `/`, current host only |
| `SECURE`, `SAME_SITE` | `COOKIE_SECURE` or `false` for development, `true` in production. `Lax`; `None` requires HTTPS and `Secure` |
| `CSRF`, `CSRF_COOKIE`, `CSRF_HEADER` | `true`, `svod_csrf`, `X-CSRF-Token`. Disable only with `SameSite=Strict` |
| `BIND_IP`, `BIND_USER_AGENT` | `false`. When enabled, changing the address or client requires a new login |

Prefix `SVOD_AUTH_`: `IP_LIMIT=30` per `IP_WINDOW_SECS=60`, `TOTP_LIMIT=5` per `TOTP_WINDOW_SECS=300`. After `PASSWORD_THRESHOLD=5` incorrect passwords, the delay doubles from `PASSWORD_MIN_DELAY_SECS=30` to `PASSWORD_MAX_DELAY_SECS=900`. The counter is stored for `PASSWORD_TTL_SECS=3600`. Exceeding the limit returns HTTP 429.

Prefix `SVOD_PASSWORD_`: `MIN_LENGTH=12`, `MAX_LENGTH=128`, `REQUIRE_UPPERCASE`, `REQUIRE_LOWERCASE`, `REQUIRE_DIGIT`, and `REQUIRE_SPECIAL` are enabled. A digit and an ASCII punctuation mark are required. `HISTORY=5` prohibits the five previous passwords and the current one. `MAX_AGE_DAYS=0` disables expiration. If enabled for existing accounts, the countdown starts from the creation date until the password is first changed. When the password expires, login returns 409; an administrator must reset the password. New passwords are hashed with Argon2id (`ARGON2_M_COST=19456` KiB, `ARGON2_T_COST=2`, `ARGON2_P_COST=1`). Old hashes are not replaced at login.

### GeoIP

`AuthPlugin::core()` does not open a database without `GeoIpPlugin`, even if a path is specified. Trusted proxy checks, login limits, and binding a session to an IP do not depend on GeoIP.

`SVOD_GEOIP_DATABASE_PATH` points to a local City database in MMDB format. If the file at this path is missing, startup fails. If the variable is unset, location lookup is disabled. `GET /api/v1/me` returns `sessionLocation` as of login; the `/api/v1/admin/users/{id}/logins` log shows `location` based on the current database. These fields are omitted for internal and unknown addresses. Behind a reverse proxy, list its IP addresses, comma-separated, in `SVOD_TRUSTED_PROXIES`. Without a trusted proxy, only the TCP connection address is used.

## Browser and API integration

All paths below are under `/api/v1` when using the SVOD host.

1. Fetch `GET /auth/providers` to discover available sign-in methods and CSRF names.
2. With password login enabled, send `POST /auth/login` with JSON fields `username` and `password`. The response contains `twoFactorRequired`; if true, retain the challenge cookie and send `POST /auth/login/totp` with JSON `{"code":"..."}`. Do not treat the challenge as an authenticated session.
3. On successful sign-in, fetch `GET /me` for the current identity. Use the cookie and CSRF token for writes; do not store passwords or copy credentials into URL query parameters.
4. Sign out with the appropriate POST logout route. If a password, role, or second-factor change revokes the session, have the user authenticate again.

| Module | Other API routes (relative to `/api/v1`) |
| --- | --- |
| Core | `GET /me`, `PUT /me/avatar`, `PUT /me/timezone`, `GET /roles`, `GET /users`, `GET /users/{username}`, `GET /admin/users`, `PATCH/DELETE /admin/users/{id}`, `GET /admin/users/{id}/logins`, `GET /setup/state`, `GET /setup/status`, `POST /setup/complete` |
| Password | `POST /auth/forgot-password`, `GET/POST /auth/register/{token}`, `POST /admin/users`, `POST /admin/users/{id}/password`, `GET/POST /admin/registration-tokens`, `DELETE /admin/registration-tokens/{id}` |
| TOTP | `GET /auth/totp/status`, `POST /auth/totp/setup`, `POST /auth/totp/enable`, `POST /auth/totp/disable`, `POST /admin/users/{id}/totp-reset` |
| OIDC | `GET /auth/oidc/login`, `GET /auth/oidc/callback`, `POST /auth/oidc/logout`, `GET/POST /admin/oidc-role-grants`, `DELETE /admin/oidc-role-grants/{id}` |
| API tokens | `GET/POST /tokens`, `DELETE /tokens/{id}`, `POST /tokens/{id}/rotate` |
| OAuth | `GET /oauth/client`, `POST /oauth/authorize`, `POST /oauth/token` |

### API tokens and OAuth

For an authenticated user, create a token with `POST /tokens`. Example body:

```json
{"name":"Reporting client","expiresIn":"30d","scope":"full"}
```

The plaintext token is returned once; store it securely and pass it as `Authorization: Bearer <token>`. The database stores a SHA-256 digest. Current identity and role are resolved from the active account at request time. Expired and legacy tokens are rejected. The `drafts` scope is available, but the application must enforce its own route-level restrictions for that scope; it is not a universal read-only permission.

The OAuth module issues authorization codes with S256 PKCE for one configured client. Set the following variables:

| Variable | Meaning |
| --- | --- |
| `OAUTH_CLIENT_ID` | Required to enable app sign-in |
| `OAUTH_CLIENT_NAME` | Optional display name, defaults to client ID |
| `OAUTH_REDIRECT_URIS` | Comma-separated allowed redirect URIs, matched exactly |
| `OAUTH_TOKEN_TTL_HOURS` | Token lifetime, defaults to 8 hours |

Authorization codes expire after 60 seconds and live only in process memory. Multi-replica installations need to handle this constraint (both steps must reach the instance that issued the code). Restarting that instance invalidates pending codes. The module issues `drafts`-scope API tokens.

### Provider configuration checklist

- `DISABLE_LOCAL_LOGIN=true` suppresses local sign-in when PasswordPlugin is registered.
- `DISABLE_OIDC_AUTO_REDIRECT=true` disables the OIDC auto-redirect hint.
- Set `OIDC_REDIRECT_URI` and `OIDC_POST_LOGIN_URL` to the actual deployment's HTTPS callback and UI destination; development fallbacks are not suitable for production.
- Configure OIDC through the Settings plugin (including its environment source) or a product-specific settings implementation. Provider credentials are never invented if incomplete.
- Keep `SVOD_OIDC_LINK_VERIFIED_EMAIL` disabled unless account migration has been explicitly reviewed. Stable issuer/subject links are preferred.

## Integration tests

Run unit tests with `cargo test --all`. To test the PostgreSQL paths, set `SVOD_TEST_DATABASE_URL` to a dedicated scratch database. Some tests create schemas, so the test account needs CREATE SCHEMA permission. For the ignored GeoIP fixture test, set `SVOD_TEST_GEOIP_DATABASE_PATH` to the MaxMind `GeoIP2-City-Test.mmdb` fixture. Then use:

```sh
cargo test -- --ignored
```

The database and fixture tests have different prerequisites; run individual tests by name if only one prerequisite is available.
