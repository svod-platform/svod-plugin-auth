use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, request::Parts},
};
use maxminddb::{Reader, geoip2};
use serde::{Deserialize, Serialize};
use svod_kernel::{
    AppState,
    platform::{Platform, Port},
    plugin::{Plugin, PluginDep, PluginManifest},
};
use utoipa::ToSchema;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionLocation {
    #[schema(required = true)]
    pub country_code: Option<String>,
    #[schema(required = true)]
    pub country: Option<String>,
    #[schema(required = true)]
    pub region: Option<String>,
    #[schema(required = true)]
    pub city: Option<String>,
}

pub struct GeoIp {
    database: Option<Reader<Vec<u8>>>,
}

svod_kernel::port!(GeoIp, "GeoIp");

pub struct GeoIpPlugin;

#[async_trait::async_trait]
impl Plugin for GeoIpPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "auth-geoip",
            name: "Local session geolocation",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            deps: &[PluginDep {
                id: "auth",
                version: "0.5",
            }],
            default_enabled: true,
            requires: &[crate::sessions::Sessions::NAME],
            provides: &[GeoIp::NAME],
            features: &["geoip"],
        }
    }

    async fn provide_ports(&self, platform: &mut Platform) -> Result<()> {
        install(platform).await
    }

    fn routes(&self) -> axum::Router<AppState> {
        axum::Router::new()
    }
}

async fn install(platform: &mut Platform) -> Result<()> {
    let database = match std::env::var_os("SVOD_GEOIP_DATABASE_PATH") {
        Some(path) => Some(tokio::task::spawn_blocking(move || GeoIp::open(path)).await??),
        None => None,
    };
    let geo = Arc::new(GeoIp { database });
    platform
        .require::<crate::sessions::Sessions>()
        .attach_geoip(geo.clone())?;
    platform.provide(geo);
    Ok(())
}

// IP is needed for rate limits and session binding, even without a geolocation database.
pub(crate) struct TrustedProxies {
    trusted: Vec<IpAddr>,
}
svod_kernel::port!(TrustedProxies, "AuthTrustedProxies");

impl TrustedProxies {
    pub(crate) fn from_env() -> Result<Self> {
        let trusted = svod_kernel::config::str_var("SVOD_TRUSTED_PROXIES")
            .iter()
            .flat_map(|s| s.split(','))
            .map(|s| s.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()))
            .collect::<Result<Vec<_>, _>>()
            .context("Invalid IP in SVOD_TRUSTED_PROXIES")?;
        Ok(Self { trusted })
    }
}

impl GeoIp {
    fn open(path: impl AsRef<std::path::Path>) -> Result<Reader<Vec<u8>>> {
        let db = Reader::open_readfile(path).context("Cannot open SVOD_GEOIP_DATABASE_PATH")?;
        ensure!(
            db.metadata()
                .database_type
                .to_ascii_lowercase()
                .contains("city"),
            "GeoIP requires a City MMDB"
        );
        Ok(db)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<SessionLocation> {
        let ip = ip.to_canonical();
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || match ip {
                IpAddr::V4(v) => {
                    v.is_private() || v.is_link_local() || v.is_documentation() || v.is_broadcast()
                }
                IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
            }
        {
            return None;
        }
        let db = self.database.as_ref()?;
        let record = match db.lookup(ip).and_then(|hit| hit.decode::<geoip2::City>()) {
            Ok(record) => record?,
            Err(error) => {
                tracing::warn!(%error, "GeoIP lookup failed");
                return None;
            }
        };
        let region = record
            .subdivisions
            .iter()
            .rev()
            .find_map(|s| s.names.english);
        let city = record.city.names.english;
        let country = record.country.names.english;
        let code = record.country.iso_code;
        city.or(region).or(country).or(code)?;
        Some(SessionLocation {
            country_code: code.map(str::to_owned),
            country: country.map(str::to_owned),
            region: region.map(str::to_owned),
            city: city.map(str::to_owned),
        })
    }
}

impl TrustedProxies {
    fn client(&self, peer: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
        let mut ip = peer.to_canonical();
        if !self.trusted.contains(&ip) {
            return Some(ip);
        }
        if !headers.contains_key("x-forwarded-for") {
            return headers
                .get("x-real-ip")?
                .to_str()
                .ok()?
                .trim()
                .parse::<IpAddr>()
                .ok()
                .map(|ip| ip.to_canonical());
        }
        for value in headers.get_all("x-forwarded-for").iter().rev() {
            for part in value.to_str().ok()?.rsplit(',') {
                ip = part.trim().parse::<IpAddr>().ok()?.to_canonical();
                if !self.trusted.contains(&ip) {
                    return Some(ip);
                }
            }
        }
        None
    }
}

#[derive(Clone, Copy)]
pub struct ClientIp(pub Option<IpAddr>);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .and_then(|addr| {
                    state
                        .require::<TrustedProxies>()
                        .client(addr.0.ip(), &parts.headers)
                }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_trusted_peers_can_forward_addresses() -> Result<()> {
        let proxy = "127.0.0.1".parse()?;
        let geo = TrustedProxies {
            trusted: vec![proxy],
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "10.0.0.5, 81.2.69.142, 127.0.0.1".parse()?,
        );
        let peer = "192.168.1.1".parse()?;
        assert_eq!(geo.client(peer, &headers), Some(peer));
        assert_eq!(geo.client(proxy, &headers), Some("81.2.69.142".parse()?));
        headers.insert("x-forwarded-for", "81.2.69.142, invalid".parse()?);
        assert_eq!(geo.client(proxy, &headers), None);
        Ok(())
    }

    #[test]
    #[ignore = "requires SVOD_TEST_GEOIP_DATABASE_PATH pointing to GeoIP2-City-Test.mmdb"]
    fn resolves_local_city_database() -> Result<()> {
        let geo = GeoIp {
            database: Some(GeoIp::open(std::env::var(
                "SVOD_TEST_GEOIP_DATABASE_PATH",
            )?)?),
        };
        for ip in ["81.2.69.142", "::ffff:81.2.69.142"] {
            let location = geo.lookup(ip.parse()?).context("expected London")?;
            assert_eq!(location.city.as_deref(), Some("London"));
            assert_eq!(location.country_code.as_deref(), Some("GB"));
        }
        assert_eq!(
            geo.lookup("2001:218::".parse()?)
                .and_then(|s| s.country_code)
                .as_deref(),
            Some("JP")
        );
        for ip in [
            "10.1.2.3",
            "127.0.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "192.0.2.1",
        ] {
            assert!(geo.lookup(ip.parse()?).is_none());
        }
        Ok(())
    }
}
