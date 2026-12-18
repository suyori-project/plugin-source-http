//! SSRF protection, host allowlist enforcement, and DNS-pinning resolver.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

use crate::config::HttpSourceConfig;

/// Validation error returned when a URL violates syntax, scheme, allowlist, or SSRF policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlValidationError {
    /// Malformed or incomplete URL.
    Invalid(String),
    /// Disallowed scheme, host, or resolved IP address.
    Disallowed(String),
}

/// Return `true` if `ip` must never be contacted even when `allow_private_hosts` is enabled
/// (link-local cloud metadata, unspecified, multicast, broadcast/reserved).
pub fn is_always_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_always_forbidden_v4(v4),
        IpAddr::V6(v6) => is_always_forbidden_v6(v6),
    }
}

/// Return `true` if `ip` belongs to a loopback, private (RFC 1918), CGNAT, ULA, or
/// non-public test/documentation address space.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

/// Return `true` if `ip` is blocked under the given `allow_private_hosts` policy.
pub fn is_forbidden_ip(ip: IpAddr, allow_private_hosts: bool) -> bool {
    is_always_forbidden_ip(ip) || (!allow_private_hosts && is_private_ip(ip))
}

fn is_always_forbidden_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_unspecified()
        || o[0] == 0 // 0.0.0.0/8 ("this network")
        || v4.is_link_local() // 169.254.0.0/16 (includes cloud metadata 169.254.169.254)
        || v4.is_multicast() // 224.0.0.0/4
        || v4.is_broadcast() // 255.255.255.255
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback() // 127.0.0.0/8
        || v4.is_private() // 10/8, 172.16/12, 192.168/16
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 (CGNAT)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 (TEST-NET-1)
        || (o[0] == 198 && (o[1] & 0b1111_1110) == 18) // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 (TEST-NET-2)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 (TEST-NET-3)
}

fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some(mapped);
    }
    let segs = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] <= 1 && segs[3..6] == [0, 0, 0] {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // Deprecated IPv4-compatible ::a.b.c.d (excluding :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    None
}

fn is_always_forbidden_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = embedded_ipv4(v6)
        && is_always_forbidden_v4(v4)
    {
        return true;
    }
    let segs = v6.segments();
    v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = embedded_ipv4(v6)
        && is_private_v4(v4)
    {
        return true;
    }
    let segs = v6.segments();
    v6.is_loopback()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 documentation
}

/// Parse and validate URL syntax, scheme, host allowlist, and IP literal SSRF policy.
pub fn parse_and_validate_url(
    config: &HttpSourceConfig,
    raw: &str,
) -> Result<Url, UrlValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UrlValidationError::Invalid("payload_uri is empty".into()));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| UrlValidationError::Invalid(format!("invalid URL: {err}")))?;
    validate_url_static(config, &parsed)?;
    Ok(parsed)
}

/// Validate a parsed [`Url`] against scheme, host allowlist, and literal IP / localhost rules.
pub fn validate_url_static(config: &HttpSourceConfig, url: &Url) -> Result<(), UrlValidationError> {
    match url.scheme() {
        "https" => {}
        "http" if config.allow_http => {}
        scheme => {
            return Err(UrlValidationError::Disallowed(format!(
                "URL scheme `{scheme}` is not permitted"
            )));
        }
    }

    let host_str = url
        .host_str()
        .ok_or_else(|| UrlValidationError::Invalid("URL is missing a host".into()))?;
    if !config.is_host_allowed(host_str) {
        return Err(UrlValidationError::Disallowed(format!(
            "host `{host_str}` is not in the configured allowlist"
        )));
    }

    match url.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            if is_forbidden_ip(ip, config.allow_private_hosts) {
                return Err(UrlValidationError::Disallowed(format!(
                    "target IP `{ip}` is blocked by SSRF policy"
                )));
            }
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if is_forbidden_ip(ip, config.allow_private_hosts) {
                return Err(UrlValidationError::Disallowed(format!(
                    "target IP `{ip}` is blocked by SSRF policy"
                )));
            }
        }
        Some(Host::Domain(domain)) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if !config.allow_private_hosts
                && (lower == "localhost" || lower.ends_with(".localhost"))
            {
                return Err(UrlValidationError::Disallowed(format!(
                    "host `{domain}` is blocked by SSRF policy"
                )));
            }
        }
        None => {
            return Err(UrlValidationError::Invalid("URL is missing a host".into()));
        }
    }

    Ok(())
}

/// Validate URL scheme, host allowlist, AND resolved DNS IP addresses against SSRF rules.
pub async fn validate_url_with_dns(
    config: &HttpSourceConfig,
    url: &Url,
) -> Result<Vec<SocketAddr>, UrlValidationError> {
    validate_url_static(config, url)?;

    let port = url
        .port_or_known_default()
        .ok_or_else(|| UrlValidationError::Invalid("URL has no resolvable port".into()))?;

    match url.host() {
        Some(Host::Ipv4(v4)) => Ok(vec![SocketAddr::new(IpAddr::V4(v4), port)]),
        Some(Host::Ipv6(v6)) => Ok(vec![SocketAddr::new(IpAddr::V6(v6), port)]),
        Some(Host::Domain(domain)) => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|err| {
                    UrlValidationError::Invalid(format!("failed resolving host `{domain}`: {err}"))
                })?
                .collect();

            if addrs.is_empty() {
                return Err(UrlValidationError::Invalid(format!(
                    "host `{domain}` resolved to zero addresses"
                )));
            }

            for addr in &addrs {
                if is_forbidden_ip(addr.ip(), config.allow_private_hosts) {
                    return Err(UrlValidationError::Disallowed(format!(
                        "resolved IP `{}` for host `{domain}` is blocked by SSRF policy",
                        addr.ip()
                    )));
                }
            }

            Ok(addrs)
        }
        None => Err(UrlValidationError::Invalid("URL is missing a host".into())),
    }
}

/// Custom `reqwest` DNS resolver enforcing SSRF IP checks at connection time to prevent
/// DNS rebinding between URL validation and socket connect.
#[derive(Debug, Clone)]
pub(crate) struct SsrfDnsResolver {
    allow_private_hosts: bool,
}

impl SsrfDnsResolver {
    pub(crate) fn new(allow_private_hosts: bool) -> Self {
        Self {
            allow_private_hosts,
        }
    }
}

impl Resolve for SsrfDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.allow_private_hosts;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution for `{host}` returned no addresses"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if is_forbidden_ip(addr.ip(), allow_private) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "resolved IP `{}` for `{host}` is blocked by SSRF policy",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_ip_blocks_private_loopback_link_local_cgnat_ula_and_mapped_v6() {
        let blocked_by_default = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::169.254.169.254",
        ];

        for raw in blocked_by_default {
            let ip: IpAddr = raw.parse().expect("valid IP");
            assert!(
                is_forbidden_ip(ip, false),
                "expected `{raw}` to be blocked by default"
            );
        }

        // Public IPs must remain permitted.
        for raw in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = raw.parse().expect("valid public IP");
            assert!(!is_forbidden_ip(ip, false), "public IP `{raw}` blocked");
        }

        // When allow_private_hosts=true, loopback/LAN/CGNAT/ULA are allowed,
        // while link-local metadata / unspecified / multicast remain blocked.
        for allowed in [
            "127.0.0.1",
            "10.0.0.5",
            "172.18.0.2",
            "192.168.1.20",
            "::1",
            "fd00::1",
        ] {
            let ip: IpAddr = allowed.parse().expect("valid private IP");
            assert!(
                !is_forbidden_ip(ip, true),
                "private IP `{allowed}` should be permitted"
            );
        }
        for still_blocked in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "fe80::1",
        ] {
            let ip: IpAddr = still_blocked.parse().expect("valid ip");
            assert!(
                is_forbidden_ip(ip, true),
                "metadata/link-local/unspecified `{still_blocked}` must stay blocked"
            );
        }
    }
}
