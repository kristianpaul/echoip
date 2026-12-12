//! IP handling: resolving the client IP from a request, decimal conversion,
//! reverse DNS and port reachability. Mirrors `iputil` + `ipFromRequest`
//! from the Go version.

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::str::FromStr;
use std::time::Duration;

use crate::httpd::Request;

/// Timeout for port probes (Go: `net.DialTimeout(..., 2*time.Second)`).
const PORT_TIMEOUT: Duration = Duration::from_secs(2);

/// Parse `s` as an IP, tolerating a `host:port` suffix the way the Go code
/// does (try parsing, then split the host off if that fails).
pub fn parse_ip(s: &str) -> Result<IpAddr, String> {
    if let Ok(ip) = IpAddr::from_str(s) {
        return Ok(canonicalize(ip));
    }
    let host = if let Some(end) = s.find(']') {
        // "[::1]:80" style
        if s.starts_with('[') {
            &s[1..end]
        } else {
            return Err(format!("could not parse IP: {s}"));
        }
    } else if s.contains(':') {
        // At most one colon is allowed outside brackets (Go SplitHostPort
        // rejects "too many colons").
        let (h, _) = s.rsplit_once(':').unwrap_or((s, ""));
        if h.contains(':') {
            return Err(format!("could not parse IP: {s}"));
        }
        h
    } else {
        return Err(format!("could not parse IP: {s}"));
    };
    IpAddr::from_str(host)
        .map(canonicalize)
        .map_err(|_| format!("could not parse IP: {s}"))
}

/// Collapse IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`, as produced by
/// dual-stack listeners) to plain IPv4, the way Go's `net.IP.String()`
/// never prints the mapped form.
fn canonicalize(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return IpAddr::V4(v4);
        }
    }
    ip
}

/// The first (left-most) entry of an X-Forwarded-For value.
fn first_forwarded(v: &str) -> &str {
    v.split(',').next().unwrap_or(v)
}

/// Detect the IP address for this transaction, mirroring Go's
/// `ipFromRequest`:
///
/// 1. `?ip=` query parameter (when `custom_ip` is allowed);
/// 2. the first set value among the trusted `ip_headers`;
/// 3. the peer address of the TCP connection.
pub fn ip_from_request(
    ip_headers: &[String],
    req: &Request,
    custom_ip: bool,
) -> Result<IpAddr, String> {
    let mut remote = String::new();
    if custom_ip {
        if let Some(v) = req.query_get("ip") {
            remote = v.to_string();
        }
    }
    if remote.is_empty() {
        for h in ip_headers {
            let v = req.header(h).unwrap_or("");
            // Go compares the canonical header name for X-Forwarded-For.
            let v = if h.eq_ignore_ascii_case("X-Forwarded-For") {
                first_forwarded(v)
            } else {
                v
            };
            if !v.is_empty() {
                remote = v.to_string();
                break;
            }
        }
    }
    if remote.is_empty() {
        remote = req.remote_addr.clone();
    }
    parse_ip(&remote)
}

/// IP as an unsigned integer (Go: `iputil.ToDecimal` using `big.Int`).
pub fn to_decimal(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => {
            let o = v6.octets();
            (o[0] as u128) << 120
                | (o[1] as u128) << 112
                | (o[2] as u128) << 104
                | (o[3] as u128) << 96
                | (o[4] as u128) << 88
                | (o[5] as u128) << 80
                | (o[6] as u128) << 72
                | (o[7] as u128) << 64
                | (o[8] as u128) << 56
                | (o[9] as u128) << 48
                | (o[10] as u128) << 40
                | (o[11] as u128) << 32
                | (o[12] as u128) << 24
                | (o[13] as u128) << 16
                | (o[14] as u128) << 8
                | o[15] as u128
        }
    }
}

/// Reverse DNS lookup (Go: `iputil.LookupAddr`). Returns the first name
/// with the trailing dot stripped, or `None`.
pub fn reverse_lookup(ip: IpAddr) -> Option<String> {
    crate::ptr::reverse_lookup(ip)
}


/// Port reachability status (Go: `http.PortStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortStatus {
    Open,        // TCP handshake completed
    Refused,     // RST (nothing listening)
    Timeout,     // packet dropped
    Unreachable, // host/network unreachable
    Unknown,     // anything else
}

impl PortStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PortStatus::Open => "open",
            PortStatus::Refused => "refused",
            PortStatus::Timeout => "timeout",
            PortStatus::Unreachable => "unreachable",
            PortStatus::Unknown => "unknown",
        }
    }
}

/// Try to open a TCP connection to `ip:port` with a 2 s timeout.
pub fn probe_port(ip: IpAddr, port: u16) -> PortStatus {
    let addr = SocketAddr::new(ip, port);
    match TcpStream::connect_timeout(&addr, PORT_TIMEOUT) {
        Ok(_) => PortStatus::Open,
        Err(e) => {
            match e.kind() {
                std::io::ErrorKind::TimedOut => PortStatus::Timeout,
                std::io::ErrorKind::ConnectionRefused => PortStatus::Refused,
                _ => {
                    // Go checks the syscall errno for EHOSTUNREACH/ENETUNREACH.
                    // Linux: ENETUNREACH is 100 on all arches; EHOSTUNREACH is
                    // 113 on x86_64 and 111 on aarch64/arm.
                    match e.raw_os_error() {
                        Some(100) | Some(111) | Some(113) => {
                            PortStatus::Unreachable
                        }
                        _ => PortStatus::Unknown,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parse_plain_ips() {
        assert_eq!(
            parse_ip("192.168.1.1").unwrap(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(parse_ip("::1").unwrap(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(
            parse_ip("2001:db8::1").unwrap(),
            IpAddr::V6("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn parse_host_port() {
        assert_eq!(
            parse_ip("10.0.0.1:54321").unwrap(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            parse_ip("[::1]:8080").unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn parse_garbage() {
        assert!(parse_ip("not-an-ip").is_err());
        // Many colons outside brackets: Go's SplitHostPort fails.
        assert!(parse_ip("1:2:3:4:5:6:7:8:9:80").is_err());
    }

    #[test]
    fn decimal_v4() {
        assert_eq!(to_decimal("1.2.3.4".parse().unwrap()), 0x0102_0304);
        assert_eq!(to_decimal("255.255.255.255".parse().unwrap()), 0xFFFF_FFFF);
    }

    #[test]
    fn decimal_v6() {
        // 2001:db8::1 == 20010000000000000000000000000001 hex
        assert_eq!(
            to_decimal("2001:db8::1".parse().unwrap()),
            0x2001_0db8_0000_0000_0000_0000_0000_0001
        );
    }

    #[test]
    fn first_forwarded_entries() {
        assert_eq!(first_forwarded("1.2.3.4, 5.6.7.8"), "1.2.3.4");
        assert_eq!(first_forwarded("9.9.9.9"), "9.9.9.9");
    }

    #[test]
    fn v4_mapped_normalized() {
        assert_eq!(
            parse_ip("::ffff:1.2.3.4").unwrap(),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))
        );
    }

    #[test]
    fn probe_refused() {
        // Nothing listens on this ephemeral port on localhost.
        let st = probe_port(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        assert_eq!(st, PortStatus::Refused);
    }
}
