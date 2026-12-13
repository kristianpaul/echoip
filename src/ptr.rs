//! Reverse DNS (PTR) via a minimal DNS-over-UDP client, since `std`
//! exposes no PTR lookup API.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Cap on concurrent in-flight PTR lookups. A `?ip=` flood must not be able
/// to hold unbounded worker threads each blocked on a 1.2 s DNS timeout;
/// beyond this many concurrent lookups, new ones are skipped (hostname left
/// empty) rather than queued. (M5)
const MAX_CONCURRENT_PTR: usize = 8;
static PTR_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

struct PtrGuard;
impl Drop for PtrGuard {
    fn drop(&mut self) {
        PTR_INFLIGHT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Resolve the PTR record for `ip`, returning the first hostname (no
/// trailing dot), or `None` when the lookup fails or there is no record.
pub fn reverse_lookup(ip: IpAddr) -> Option<String> {
    // Admission control on concurrent DNS queries (M5).
    if PTR_INFLIGHT.fetch_add(1, Ordering::Relaxed) >= MAX_CONCURRENT_PTR {
        PTR_INFLIGHT.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    let _guard = PtrGuard;

    let name = reverse_name(ip);
    for server in resolv_conf_servers() {
        match ptr_query(server, &name) {
            Ok(result) => return result,
            Err(_) => continue, // try the next nameserver
        }
    }
    None
}

/// `1.2.3.4` -> `4.3.2.1.in-addr.arpa.`; IPv6 -> reversed nibbles
/// (`<nibbles>.ip6.arpa.`, most significant nibble last).
fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut nibbles: Vec<String> = Vec::with_capacity(32);
            for &b in o.iter().rev() {
                nibbles.push(format!("{:x}", b & 0xF));
                nibbles.push(format!("{:x}", b >> 4));
            }
            format!("{}.ip6.arpa.", nibbles.join("."))
        }
    }
}

/// Nameservers from /etc/resolv.conf, falling back to common defaults.
fn resolv_conf_servers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                    out.push(SocketAddr::new(ip, 53));
                }
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53));
        out.push(SocketAddr::new("8.8.8.8".parse().unwrap(), 53));
    }
    out
}

/// One DNS PTR query. Returns `Some(host)` when a PTR (or CNAME) name was
/// found, `None` for a definite answer without one, `Err` on transport
/// failure (so the caller can try the next server).
fn ptr_query(server: SocketAddr, name: &str) -> Result<Option<String>, String> {
    let id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_micros())
        .unwrap_or(0) as u16;

    // Build the query: header + one question (TYPE PTR, CLASS IN).
    let mut packet = [0u8; 512];
    let mut w = 0;
    packet[w..w + 2].copy_from_slice(&id.to_be_bytes());
    w += 2;
    packet[w..w + 2].copy_from_slice(&0x0100u16.to_be_bytes()); // RD
    w += 2;
    packet[w..w + 2].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    w += 2;
    // ANCOUNT, NSCOUNT, ARCOUNT
    packet[w..w + 6].copy_from_slice(&0u64.to_be_bytes()[2..]);
    w += 6;
    for label in name.trim_end_matches('.').split('.') {
        packet[w] = label.len() as u8;
        w += 1;
        packet[w..w + label.len()].copy_from_slice(label.as_bytes());
        w += label.len();
    }
    packet[w] = 0; // root label
    w += 1;
    packet[w..w + 2].copy_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
    w += 2;
    packet[w..w + 2].copy_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    w += 2;

    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_millis(1200)))
        .ok();
    sock.send_to(&packet[..w], server)
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; 4096];
    let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
    if from != server {
        return Err("unexpected source".into());
    }
    let r = &buf[..n];
    if r.len() < 12 {
        return Err("short response".into());
    }
    if u16::from_be_bytes([r[0], r[1]]) != id {
        return Err("id mismatch".into());
    }
    let flags = u16::from_be_bytes([r[2], r[3]]);
    let rcode = (flags & 0xF) as u8;
    let qd = u16::from_be_bytes([r[4], r[5]]) as usize;
    let an = u16::from_be_bytes([r[6], r[7]]) as usize;
    if rcode == 3 {
        return Ok(None); // NXDOMAIN
    }
    if rcode != 0 {
        return Err(format!("rcode {rcode}"));
    }

    // Skip the question section (qname + QTYPE + QCLASS = qname + 4 bytes).
    let mut off = 12;
    for _ in 0..qd {
        while off < r.len() && r[off] != 0 {
            off += 1 + r[off] as usize;
        }
        off += 1; // root label
        off += 4; // QTYPE + QCLASS
    }

    // Walk the answers for the first PTR (or CNAME) record.
    for _ in 0..an {
        if off + 2 > r.len() {
            break;
        }
        let (after_name, _) = read_domain(r, off)?;
        if after_name + 8 > r.len() {
            break;
        }
        let rtype = u16::from_be_bytes([r[after_name], r[after_name + 1]]);
        let rdlen = u16::from_be_bytes([r[after_name + 8], r[after_name + 9]]) as usize;
        let value_off = after_name + 10;
        if (rtype == 12 || rtype == 1) && value_off + rdlen <= r.len() {
            if let Ok((_, host)) = read_domain(r, value_off) {
                if !host.is_empty() {
                    return Ok(Some(host));
                }
            }
        }
        off = value_off + rdlen;
    }
    Ok(None)
}

/// Decode a (possibly name-compressed) domain name at `off`.
///
/// Returns `(offset-just-past-the-name, decoded-name)`. When the name
/// contains a compression pointer, the first offset returned is the one
/// after the pointer bytes (so the caller can continue walking records).
fn read_domain(r: &[u8], mut off: usize) -> Result<(usize, String), String> {
    let mut parts: Vec<String> = Vec::new();
    let mut end: Option<usize> = None;
    // Pointer-follow budget (M6): RFC 1035 requires compression pointers to
    // point *backward* in the message; we enforce that and additionally cap
    // the hop count so a pointer cycle from a hostile nameserver cannot spin
    // a worker thread forever.
    let mut pointer_hops = 0;
    loop {
        let len = *r.get(off).ok_or("truncated name")? as usize;
        if len == 0 {
            end.get_or_insert(off + 1);
            break;
        }
        if len & 0xC0 == 0xC0 {
            let next = *r.get(off + 1).ok_or("bad compression pointer")? as usize;
            end.get_or_insert(off + 2);
            let target = (len & 0x3F) * 256 + next;
            if target >= off || pointer_hops >= 16 {
                return Err("malformed name compression".into());
            }
            pointer_hops += 1;
            off = target;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err("invalid label".into());
        }
        if off + 1 + len > r.len() {
            return Err("truncated label".into());
        }
        parts.push(
            r[off + 1..off + 1 + len]
                .iter()
                .map(|b| *b as char)
                .collect(),
        );
        off += 1 + len;
    }
    Ok((end.unwrap(), parts.join(".")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn v4_reverse_name() {
        assert_eq!(
            reverse_name("1.2.3.4".parse::<IpAddr>().unwrap()),
            "4.3.2.1.in-addr.arpa."
        );
    }

    #[test]
    fn v6_reverse_name() {
        assert_eq!(
            reverse_name("2001:db8::1".parse::<IpAddr>().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );
    }

    #[test]
    fn read_domain_plain() {
        // "a.example." as DNS labels
        let r = [1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0];
        assert_eq!(read_domain(&r, 0).unwrap(), (11, "a.example".to_string()));
    }

    #[test]
    fn read_domain_compressed() {
        // "a.example." at offset 0 (11 bytes); the name being decoded starts
        // at offset 11: label "x" + a pointer back to offset 0.
        let r = [
            1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 1, b'x', 0xC0, 0x00,
        ];
        // Continuation offset is just past the pointer bytes (15).
        assert_eq!(
            read_domain(&r, 11).unwrap(),
            (15, "x.a.example".to_string())
        );
    }

    #[test]
    fn read_domain_rejects_pointer_cycle() {
        // A pointer that points forward (or at itself) is not a valid RFC
        // 1035 name — must error instead of looping.
        let forward = [
            1, b'x', 0xC0, 0x04, 1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ];
        assert!(read_domain(&forward, 0).is_err());
        let selfref = [0xC0, 0x00, 0]; // pointer to itself
        assert!(read_domain(&selfref, 0).is_err());
    }
}

#[cfg(test)]
mod live {
    use super::*;
    /// Requires network access to a DNS server.
    #[test]
    #[ignore]
    fn live_ptr() {
        let ip = "200.29.119.146".parse::<IpAddr>().unwrap();
        eprintln!("servers: {:?}", resolv_conf_servers());
        let name = reverse_name(ip);
        eprintln!("name: {name}");
        for s in resolv_conf_servers() {
            match ptr_query(s, &name) {
                Ok(v) => eprintln!("{s}: {v:?}"),
                Err(e) => eprintln!("{s}: err {e}"),
            }
        }
    }
}
