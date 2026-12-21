use super::{Current, Sessions};
use crate::geoip::ClientIp;
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderName, Method, StatusCode, header},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use svod_kernel::{
    AppState,
    error::{ApiResult, AppError},
    session::{SessionLayer, SessionUser},
};

pub(super) struct Policy {
    key: Hmac<Sha256>,
    cookie: String,
    csrf_cookie: String,
    csrf_header: HeaderName,
    header: Option<HeaderName>,
    path: String,
    domain: Option<String>,
    pub(super) secure: bool,
    same_site: SameSite,
    csrf: bool,
    pub idle: i32,
    pub absolute: i32,
    pub touch: i32,
    pub limit: i32,
    pub bind_ip: bool,
    pub bind_agent: bool,
}

fn setting(name: &str, default: &str) -> Result<String> {
    match std::env::var(format!("SVOD_SESSION_{name}")) {
        Ok(value) => Ok(value.trim().to_owned()),
        Err(std::env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(e) => Err(e).context(format!("SVOD_SESSION_{name}")),
    }
}

fn number(name: &str, default: i32, min: i32, max: i32) -> Result<i32> {
    let n: i32 = setting(name, &default.to_string())?
        .parse()
        .with_context(|| format!("SVOD_SESSION_{name}"))?;
    ensure!(
        (min..=max).contains(&n),
        "SVOD_SESSION_{name}: expected {min}..={max}"
    );
    Ok(n)
}

fn flag(name: &str, default: bool) -> Result<bool> {
    match setting(name, if default { "true" } else { "false" })?
        .to_ascii_lowercase()
        .as_str()
    {
        "true" | "yes" | "1" | "on" => Ok(true),
        "false" | "no" | "0" | "off" => Ok(false),
        _ => anyhow::bail!("SVOD_SESSION_{name}: expected a boolean"),
    }
}

fn header_name(name: &str) -> Result<HeaderName> {
    let h = HeaderName::from_bytes(name.as_bytes())?;
    ensure!(
        h.as_str().starts_with("x-") && !h.as_str().starts_with("x-forwarded-") && h != "x-real-ip",
        "Expected a dedicated X- header"
    );
    Ok(h)
}

impl Policy {
    pub fn from_env(secret: &str, prod: bool) -> Result<Self> {
        ensure!(
            secret.trim().len() >= 32,
            "AUTH_SECRET must contain at least 32 bytes"
        );
        let secure = flag("SECURE", prod || svod_kernel::config::flag("COOKIE_SECURE"))?;
        let same_site = match setting("SAME_SITE", "Lax")?.to_ascii_lowercase().as_str() {
            "strict" => SameSite::Strict,
            "lax" => SameSite::Lax,
            "none" => SameSite::None,
            _ => anyhow::bail!("SVOD_SESSION_SAME_SITE: expected Strict, Lax or None"),
        };
        ensure!(
            secure || (!prod && same_site != SameSite::None),
            "Secure cookies required in production and for SameSite=None"
        );
        let csrf = flag("CSRF", true)?;
        ensure!(
            csrf || same_site == SameSite::Strict,
            "CSRF can only be disabled with SameSite=Strict"
        );
        let path = setting("PATH", "/")?;
        ensure!(
            path.starts_with('/') && path.bytes().all(|b| b.is_ascii_graphic() && b != b';'),
            "Invalid SVOD_SESSION_PATH"
        );
        let domain = setting("DOMAIN", "")?;
        ensure!(
            domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')),
            "Invalid SVOD_SESSION_DOMAIN"
        );
        let cookie = setting("COOKIE", "session")?;
        let csrf_cookie = setting("CSRF_COOKIE", "svod_csrf")?;
        for name in [&cookie, &csrf_cookie] {
            ensure!(
                HeaderName::from_bytes(name.as_bytes()).is_ok()
                    && !matches!(
                        name.as_str(),
                        "pre2fa" | "oidc_tx" | "oidc_logout" | "oidc_id"
                    ),
                "Invalid or reserved cookie name"
            );
            ensure!(
                !name.starts_with("__Host-") || (secure && domain.is_empty() && path == "/"),
                "Invalid __Host- cookie attributes"
            );
            ensure!(
                !name.starts_with("__Secure-") || secure,
                "__Secure- requires Secure"
            );
        }
        let csrf_header = header_name(&setting("CSRF_HEADER", "X-CSRF-Token")?)?;
        let h = setting("HEADER", "X-Session-ID")?;
        let header = (!h.is_empty()).then(|| header_name(&h)).transpose()?;
        ensure!(
            cookie != csrf_cookie && header.as_ref() != Some(&csrf_header),
            "Session and CSRF names must differ"
        );
        let idle = number("MAX_AGE_SECONDS", 2_592_000, 1, 31_536_000)?;
        Ok(Self {
            key: Hmac::new_from_slice(secret.as_bytes())?,
            cookie,
            csrf_cookie,
            csrf_header,
            header,
            path,
            domain: (!domain.is_empty()).then_some(domain),
            secure,
            same_site,
            csrf,
            idle,
            absolute: number("ABSOLUTE_SECONDS", 0, 0, 315_360_000)?,
            touch: number("TOUCH_SECONDS", (idle / 4).min(120), 0, idle - 1)?,
            limit: number("MAX_ACTIVE", 0, 0, 10000)?,
            bind_ip: flag("BIND_IP", false)?,
            bind_agent: flag("BIND_USER_AGENT", false)?,
        })
    }

    fn mac(&self, label: &[u8], token: &str) -> Hmac<Sha256> {
        let mut mac = self.key.clone();
        mac.update(label);
        mac.update(token.as_bytes());
        mac
    }

    pub fn digest(&self, token: &str) -> Vec<u8> {
        self.mac(b"svod.session.v1:", token)
            .finalize()
            .into_bytes()
            .to_vec()
    }

    fn csrf_token(&self, token: &str) -> String {
        URL_SAFE_NO_PAD.encode(self.mac(b"svod.csrf.v1:", token).finalize().into_bytes())
    }

    fn accepts_csrf(&self, token: &str, headers: &HeaderMap) -> bool {
        let mut matches = headers.get_all(&self.csrf_header).iter();
        let Some(proof) = matches
            .next()
            .and_then(|v| URL_SAFE_NO_PAD.decode(v.as_bytes()).ok())
        else {
            return false;
        };
        matches.next().is_none()
            && self
                .mac(b"svod.csrf.v1:", token)
                .verify_slice(&proof)
                .is_ok()
    }

    pub fn token<'a>(
        &self,
        jar: &'a CookieJar,
        headers: &'a HeaderMap,
    ) -> ApiResult<Option<&'a str>> {
        let cookie = jar.get(&self.cookie).map(Cookie::value);
        let Some(h) = &self.header else {
            return Ok(cookie);
        };
        let mut values = headers.get_all(h).iter();
        let Some(value) = values.next() else {
            return Ok(cookie);
        };
        let value = value.to_str().map_err(|_| AppError::Unauthorized)?;
        if values.next().is_some() || cookie.is_some_and(|c| c != value) {
            return Err(AppError::Unauthorized);
        }
        Ok(Some(value))
    }

    pub fn make_cookie(&self, name: &str, value: String, ttl: i32) -> Cookie<'static> {
        let mut cookie = Cookie::build((name.to_owned(), value))
            .path(self.path.clone())
            .secure(self.secure)
            .same_site(self.same_site)
            .http_only(name != self.csrf_cookie)
            .max_age(time::Duration::seconds(i64::from(ttl)));
        if let Some(domain) = &self.domain {
            cookie = cookie.domain(domain.clone());
        }
        cookie.build()
    }

    pub fn issue(&self, jar: CookieJar, token: &str, ttl: i32) -> CookieJar {
        let jar = jar.add(self.make_cookie(&self.cookie, token.to_owned(), ttl));
        if self.csrf {
            jar.add(self.make_cookie(&self.csrf_cookie, self.csrf_token(token), ttl))
        } else {
            jar
        }
    }

    pub fn clear(&self, jar: CookieJar) -> CookieJar {
        jar.add(self.make_cookie(&self.cookie, String::new(), 0))
            .add(self.make_cookie(&self.csrf_cookie, String::new(), 0))
            .add(self.make_cookie("pre2fa", String::new(), 0))
    }
}

impl SessionLayer for Sessions {
    fn wrap(&self, app: Router, state: &AppState) -> Router {
        app.layer(from_fn_with_state(state.clone(), authenticate))
    }

    fn csrf_transport(&self) -> Option<(&str, &str)> {
        let p = &self.policy;
        p.csrf.then_some((&p.csrf_cookie, p.csrf_header.as_str()))
    }

    fn request_headers(&self) -> Vec<HeaderName> {
        let p = &self.policy;
        p.header
            .iter()
            .chain(p.csrf.then_some(&p.csrf_header))
            .cloned()
            .collect()
    }
}

async fn authenticate(
    State(state): State<AppState>,
    client: ClientIp,
    mut req: Request,
    next: Next,
) -> ApiResult<Response> {
    let sessions = state.require::<Sessions>();
    let p = &sessions.policy;
    let jar = CookieJar::from_headers(req.headers());
    let Some(token) = p.token(&jar, req.headers())? else {
        return Ok(next.run(req).await);
    };
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(next.run(req).await);
    }
    let invalid_csrf = p.csrf
        && !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        && !p.accepts_csrf(token, req.headers());
    let Some(row) = sessions
        .lookup(token, client, req.headers(), !invalid_csrf)
        .await?
    else {
        return Ok(next.run(req).await);
    };
    if invalid_csrf {
        return Err(AppError::Forbidden);
    }
    let renewed = row.renewed;
    let current = Current {
        id: row.id,
        user_id: row.user_id,
        location: row
            .location
            .map(serde_json::from_value)
            .transpose()
            .map_err(svod_kernel::storage::internal)?,
    };
    let cookies = if jar.get(&p.cookie).is_some()
        && (renewed
            || (p.csrf
                && !jar
                    .get(&p.csrf_cookie)
                    .is_some_and(|c| c.value() == p.csrf_token(token))))
    {
        Some(p.issue(CookieJar::new(), token, row.ttl))
    } else {
        None
    };
    req.extensions_mut().insert(current);
    req.extensions_mut()
        .insert(SessionUser(svod_kernel::domain::access::AuthUser {
            uid: row.user_id.to_string(),
            sub: row.username,
            name: row.name,
            role: svod_kernel::domain::access::Role::new(row.role),
            model: state.get(),
        }));
    let mut res = next.run(req).await;
    // A login, logout or password change owns the response cookies, even when renewal was due.
    if let Some(cookies) = cookies
        && !res.headers().contains_key(header::SET_COOKIE)
        && res.status() != StatusCode::UNAUTHORIZED
    {
        for v in cookies
            .into_response()
            .headers()
            .get_all(header::SET_COOKIE)
        {
            res.headers_mut().append(header::SET_COOKIE, v.clone());
        }
    }
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("private, no-store"),
    );
    Ok(res)
}
