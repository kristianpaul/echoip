//! Response cache: an LRU keyed by IP, mirroring the Go `http.Cache`.
//!
//! The Go version keys entries with FNV-1a over the IP bytes and stores a
//! `Response` (without the per-request User-Agent) in an LRU list. Capacity
//! 0 means caching is disabled.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

use crate::model::Response;

/// FNV-1a 64-bit (Go: `hash/fnv` New64a).
/// 16-byte form of an IP (v4 zero-extended), for the cache key.
fn ip_bytes(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let mut out = [0u8; 16];
            out[12..16].copy_from_slice(&v4.octets());
            out
        }
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn key(ip: IpAddr) -> u64 {
    let mut h: u64 = 0xcbcf_3c5b_15b6_43cf;
    for b in ip_bytes(ip) {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[derive(Default)]
struct Inner {
    capacity: i64,
    evictions: u64,
    entries: HashMap<u64, Response>,
    order: VecDeque<u64>, // front = least recently used
}

pub struct Cache {
    inner: Mutex<Inner>,
}

impl Cache {
    pub fn new(capacity: i64) -> Self {
        Cache {
            inner: Mutex::new(Inner {
                capacity: capacity.max(0),
                ..Default::default()
            }),
        }
    }

    /// Store a response, evicting LRU entries when at/over capacity.
    pub fn set(&self, ip: IpAddr, resp: Response) {
        let mut inner = self.inner.lock().unwrap();
        if inner.capacity == 0 {
            return;
        }
        let k = key(ip);
        let min_evictions = (inner.entries.len() as i64) - inner.capacity + 1;
        if min_evictions > 0 {
            let mut evicted = 0;
            while evicted < min_evictions {
                match inner.order.pop_front() {
                    Some(old) => {
                        inner.entries.remove(&old);
                        evicted += 1;
                    }
                    None => break,
                }
            }
            inner.evictions += evicted as u64;
        }
        if inner.entries.remove(&k).is_some() {
            // Refresh: drop the old position, re-insert at the back.
            inner.order.retain(|&o| o != k);
        }
        inner.entries.insert(k, resp);
        inner.order.push_back(k);
    }

    pub fn get(&self, ip: IpAddr) -> Option<Response> {
        let inner = self.inner.lock().unwrap();
        inner.entries.get(&key(ip)).cloned()
    }

    pub fn resize(&self, capacity: i64) -> Result<(), String> {
        if capacity < 0 {
            return Err(format!("invalid capacity: {capacity}"));
        }
        let mut inner = self.inner.lock().unwrap();
        inner.capacity = capacity;
        inner.evictions = 0;
        // Shrink now if needed (Go trims on the next Set; trimming here is
        // harmless and keeps Stats() sane immediately).
        let min_evictions = (inner.entries.len() as i64) - capacity + 1;
        if min_evictions > 0 {
            for _ in 0..min_evictions {
                if let Some(old) = inner.order.pop_front() {
                    inner.entries.remove(&old);
                    inner.evictions += 1;
                }
            }
        }
        Ok(())
    }

    pub fn stats(&self) -> (usize, i64, u64) {
        let inner = self.inner.lock().unwrap();
        (inner.entries.len(), inner.capacity, inner.evictions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(n))
    }
    fn resp(n: u32) -> Response {
        Response {
            ip: ip(n),
            ip_decimal: n as u128,
            ..Response::default_test()
        }
    }

    #[test]
    fn disabled_when_zero() {
        let c = Cache::new(0);
        c.set(ip(1), resp(1));
        assert!(c.get(ip(1)).is_none());
    }

    #[test]
    fn lru_evicts_oldest() {
        let c = Cache::new(2);
        c.set(ip(1), resp(1));
        c.set(ip(2), resp(2));
        c.set(ip(3), resp(3)); // evicts ip 1
        assert!(c.get(ip(1)).is_none());
        assert!(c.get(ip(2)).is_some());
        assert!(c.get(ip(3)).is_some());
        let (size, cap, ev) = c.stats();
        assert_eq!((size, cap, ev), (2, 2, 1));
    }

    #[test]
    fn update_does_not_evict() {
        let c = Cache::new(2);
        c.set(ip(1), resp(1));
        c.set(ip(1), resp(1));
        assert_eq!(c.stats().0, 1);
        assert_eq!(c.stats().2, 0);
    }

    #[test]
    fn resize_negative_rejected() {
        let c = Cache::new(2);
        assert!(c.resize(-1).is_err());
        assert_eq!(c.resize(5).unwrap(), ());
        assert_eq!(c.stats().1, 5);
    }
}
