# svod-plugin-auth

Authentication and account management for [SVOD](https://github.com/svod-platform). The plugin issues and revokes PostgreSQL-backed sessions, resolves user identities for the host, and lets the application choose its sign-in methods. It is an embeddable Rust library, not a standalone identity server.

## What it provides

- Stable account UUIDs, user profiles, account administration and a people directory.
- Server-side sessions with expiration, revocation and CSRF protection.
- Optional local passwords, TOTP and recovery codes, OpenID Connect, API tokens, OAuth 2.0 with PKCE and GeoIP.
- Independent sign-in modules: an application registers only the methods it needs, and the host publishes their routes and OpenAPI descriptions.

The application owns its `RoleModel` and domain authorization policy; authentication is not a substitute for resource-level access checks. Use [svod-plugin-rbac](https://github.com/svod-platform/svod-plugin-rbac) for scoped authorization if required.

## Integration

Compatible with SVOD kernel 0.4; plugin version 0.5.0. Use a host that supports the kernel's `SessionLayer` port (for example [svod-host](https://github.com/svod-platform/svod-host)). The core requires PostgreSQL-backed `Storage` and a `SettingsRepo` implementation, typically [svod-plugin-settings](https://github.com/svod-platform/svod-plugin-settings).

From a common directory, check out the required repositories alongside your application:

```sh
git clone https://github.com/svod-platform/svod-kernel.git
git clone https://github.com/svod-platform/svod-tracing.git
git clone https://github.com/svod-platform/svod-plugin-settings.git
git clone https://github.com/svod-platform/svod-plugin-auth.git
```

In the application's `Cargo.toml`, use source dependencies (the examples assume sibling directories):

```toml
svod-plugin-auth = { version = "0.5", path = "../svod-plugin-auth" }
svod-plugin-settings = { version = "0.4", path = "../svod-plugin-settings" }
svod-kernel = { version = "0.4", path = "../svod-kernel" }
```

Register the modules in your application's `Product::plugins()` method:

```rust
use svod_kernel::plugin::Plugin;
use svod_plugin_auth::{AuthPlugin, PasswordPlugin, TotpPlugin};
use svod_plugin_settings::SettingsPlugin;

fn plugins(&self) -> Vec<Box<dyn Plugin>> {
    vec![
        Box::new(SettingsPlugin::core()),
        Box::new(AuthPlugin::core()),
        Box::new(PasswordPlugin),
        Box::new(TotpPlugin),
    ]
}
```

Configure `DATABASE_URL` through the host and supply a strong, independently generated `AUTH_SECRET` (at least 32 bytes). Prepare an active database administrator through your application's provisioning procedure or configure OIDC. No demo administrator or automatic bootstrap password is created by this module. Use HTTPS in production; keep database credentials and the session secret out of source control.

## Sign-in modules

| Module | Plugin ID | Purpose |
| --- | --- | --- |
| `AuthPlugin::core()` | `auth` | Accounts, sessions and core HTTP routes |
| `PasswordPlugin` | `auth-password` | Local sign-in, invitations, password recovery and password administration |
| `TotpPlugin` | `auth-totp` | TOTP and backup codes (requires password module) |
| `OidcPlugin` | `auth-oidc` | Federated logins and OIDC role assignments |
| `ApiTokenPlugin` | `auth-api-token` | Personal Bearer tokens |
| `OAuthPlugin` | `auth-oauth` | Authorization code with PKCE (requires API-token module) |
| `GeoIpPlugin` | `auth-geoip` | Optional local City MMDB lookup |

The `GET /api/v1/auth/providers` endpoint advertises configured interactive providers and the CSRF transport. Pass the session cookie (or configured session header) and CSRF header for authenticated browser writes. Use the runtime OpenAPI schema for exact request and response types.

See the [operations and migration guide](docs/guide.md) for session lifetimes, login flow, routes, OIDC configuration, password policy and security notes.

## Development

Use current stable Rust (edition 2024) and libpq development headers (`libpq-dev` on Debian/Ubuntu). Check this crate out beside kernel and tracing, then run from the crate directory:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
```

Database integration tests are ignored by default; run them against a dedicated test database, not production. Additional GeoIP fixture requirements are described in the [guide](docs/guide.md#integration-tests).

See the [SVOD workspace setup and dependency map](https://github.com/svod-platform/.github/blob/main/docs/workspace.md) for the full source checkout.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Applications built on SVOD may optionally include the attribution **Powered by SVOD**.
