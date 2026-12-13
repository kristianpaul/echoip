//! A MaxMind DB (`.mmdb`) reader using only the standard library.
//!
//! File layout (binary format v2, 2026-era files):
//!
//! ```text
//! [0      .. T)          search tree   (node_count * record_size/4 bytes)
//! [T      .. T+16)       16-byte separator
//! [T+16   .. M)          data section
//! [M      .. M+14)       marker  AB CD EF "MaxMind.com"
//! [M+14   .. EOF)        metadata map
//! ```
//!
//! where `T = node_count * record_size / 4` bytes and `M` is the position
//! of the last occurrence of the marker in the file.
//!
//! Tree traversal: a binary trie over the IP bits (MSB first). An IPv4
//! address in an IPv6 database uses 96 leading zero bits (the `::/96`
//! subtree). Each internal node stores two child pointers (left = bit 0,
//! right = bit 1). A pointer `> node_count` is a data pointer: the record
//! lives at data-section offset `pointer - node_count - 16`. A pointer
//! `== node_count` is an empty record.
//!
//! Record-size layouts:
//! - 24-bit: 6 bytes/node, 3-byte big-endian child pointers;
//! - 28-bit: 7 bytes/node `[A B C S][D E F]`;
//!   left  = `(S&0xF0)<<20 | A<<16 | B<<8 | C`,
//!   right = `(S&0x0F)<<24 | D<<16 | E<<8 | F`;
//! - 32-bit: 8 bytes/node, 4-byte big-endian child pointers.
//!
//! Data-section values: one control byte per value.
//! - bits 7-5: kind (1-7) or 0 = extended, in which case the next byte `t`
//!   gives kind `t + 7`;
//! - bits 4-0: size — 0-28 literal, 29 => `29 + next byte`, 30 =>
//!   `285 + next 2 bytes`, 31 => `65821 + next 3 bytes`. Pointers excepted:
//!   their size field encodes the pointer width instead.
//!
//! Kinds: 1 pointer, 2 string, 3 float64, 4 bytes, 5 uint16, 6 uint32,
//! 7 map, 8 int32, 9 uint64, 10 uint128, 11 array, 12 container, 13
//! end-marker, 14 bool, 15 float32.
//!
//! Pointers are offsets relative to the start of the slice being decoded
//! (metadata pointers are metadata-relative, record pointers are
//! data-section-relative), with bases 2048 (2-byte) and 526336 (3-byte).
//! Map/array sizes are element counts. Integer kinds use `size` big-endian
//! bytes.

use std::net::IpAddr;

const MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
const SEPARATOR: u64 = 16;
const MAX_DEPTH: usize = 64;

/// A decoded data-section value.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Nothing,
    Bool(bool),
    Str(String),
    Int(i64),
    Uint(u64),
    F32(f32),
    F64(f64),
    Array(Vec<Val>),
    Map(Vec<(String, Val)>),
}

impl Val {
    pub fn get(&self, key: &str) -> Option<&Val> {
        match self {
            Val::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Val::Uint(v) => Some(*v),
            Val::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Val::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Val::F64(f) => Some(*f),
            Val::F32(f) => Some(*f as f64),
            _ => None,
        }
    }
}

pub struct Mmdb {
    buf: Vec<u8>,
    data_start: usize,
    data_end: usize,
    node_count: u64,
    record_size: u8,
    ip_version: u16,
}

impl Mmdb {
    pub fn open(path: &str) -> Result<Self, String> {
        let buf = std::fs::read(path).map_err(|e| format!("failed to open {path}: {e}"))?;
        let m = find_marker(&buf)
            .ok_or_else(|| format!("{path}: not a MaxMind DB file (marker not found)"))?;

        // Pointers are relative to the start of the slice being decoded, so
        // the metadata is decoded from its own slice (it can contain
        // pointers to other metadata values).
        let (meta, _) = decode_val(&buf[m + MARKER.len()..], 0, 0)
            .ok_or_else(|| format!("{path}: unreadable metadata"))?;
        let map = match meta {
            Val::Map(m) => m,
            _ => return Err(format!("{path}: metadata is not a map")),
        };
        let get_u64 = |k: &str| -> Option<u64> {
            map.iter()
                .find(|(key, _)| key == k)
                .and_then(|(_, v)| v.as_u64())
        };
        let node_count = get_u64("node_count").ok_or("metadata: missing node_count")?;
        let record_size = get_u64("record_size").ok_or("metadata: missing record_size")? as u8;
        if ![24, 28, 32].contains(&record_size) {
            return Err(format!("unsupported record size: {record_size}"));
        }
        let ip_version = get_u64("ip_version").unwrap_or(6) as u16;
        if ip_version != 4 && ip_version != 6 {
            return Err(format!("unsupported ip_version: {ip_version}"));
        }

        let tree_bytes = node_count * (record_size / 4) as u64;
        if tree_bytes + SEPARATOR > m as u64 {
            return Err(format!("{path}: invalid file layout"));
        }
        Ok(Mmdb {
            buf,
            data_start: (tree_bytes + SEPARATOR) as usize,
            data_end: m,
            node_count,
            record_size,
            ip_version,
        })
    }

    /// Child pointer of `node` for the given bit. `node < node_count` is a
    /// precondition (callers check it).
    fn child(&self, node: u64, bit: u64) -> u64 {
        let base = node * (self.record_size / 4) as u64;
        match self.record_size {
            24 => be3(&self.buf, (base + bit * 3) as usize) as u64,
            28 => {
                let b = &self.buf[base as usize..(base + 7) as usize];
                let (a, b1, c, s, d, e, f) = (b[0], b[1], b[2], b[3], b[4], b[5], b[6]);
                if bit == 0 {
                    ((s & 0xF0) as u64) << 20 | (a as u64) << 16 | (b1 as u64) << 8 | c as u64
                } else {
                    ((s & 0x0F) as u64) << 24 | (d as u64) << 16 | (e as u64) << 8 | f as u64
                }
            }
            _ => be4(&self.buf, (base + bit * 4) as usize) as u64,
        }
    }

    /// Walk the tree for `ip`. Returns the data-section offset of the
    /// record, or `None` for an empty record.
    fn locate(&self, ip: IpAddr) -> Result<Option<usize>, String> {
        let octets: [u8; 16] = match ip {
            IpAddr::V4(v4) => {
                let mut o = [0u8; 16];
                o[12..16].copy_from_slice(&v4.octets());
                o
            }
            IpAddr::V6(v6) => v6.octets(),
        };
        if self.ip_version == 4 && matches!(ip, IpAddr::V6(_)) {
            return Err("IPv6 address in an IPv4-only database".into());
        }
        // A v6 database stores v4 addresses under the ::/96 prefix, so the
        // traversal always covers all 128 bits (v4 inputs are zero-padded).
        let last_bit = if self.ip_version == 4 { 32 } else { 128 };

        let mut node: u64 = 0;
        for i in 0..last_bit {
            if node >= self.node_count {
                break;
            }
            // In a v4 database the address is the last 4 octets of the
            // 16-byte representation.
            let byte = if self.ip_version == 4 {
                octets[12 + i / 8]
            } else {
                octets[i / 8]
            };
            let bit = ((byte >> (7 - i % 8)) & 1) as u64;
            node = self.child(node, bit);
        }

        if node > self.node_count {
            Ok(Some((node - self.node_count - SEPARATOR) as usize))
        } else if node == self.node_count {
            Ok(None) // empty record
        } else {
            Err("search tree ended at an internal node".into())
        }
    }

    /// Look up `ip`, returning the decoded record (or `None` when the
    /// record is empty).
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<Val>, String> {
        let off = match self.locate(ip)? {
            Some(o) => o,
            None => return Ok(None),
        };
        // Data records are decoded from the data-section slice; pointers
        // within them are relative to its start.
        let data = &self.buf[self.data_start..self.data_end];
        match decode_val(data, off, 0) {
            Some((v, _)) => Ok(Some(v)),
            None => Err("could not decode record".into()),
        }
    }
}

/// Position of the last occurrence of the marker in `buf`.
fn find_marker(buf: &[u8]) -> Option<usize> {
    if buf.len() < MARKER.len() + 1 {
        return None;
    }
    // The marker may coincidentally appear inside the data section, so the
    // last occurrence (which always terminates the data section) wins.
    let mut i = buf.len() - MARKER.len();
    while i > 0 {
        if &buf[i..i + MARKER.len()] == MARKER {
            return Some(i);
        }
        i -= 1;
    }
    (&buf[..MARKER.len()] == MARKER).then_some(0)
}

/// Big-endian reads.
fn be2(buf: &[u8], off: usize) -> u16 {
    (buf[off] as u16) << 8 | buf[off + 1] as u16
}
fn be3(buf: &[u8], off: usize) -> u32 {
    (buf[off] as u32) << 16 | (buf[off + 1] as u32) << 8 | buf[off + 2] as u32
}
fn be4(buf: &[u8], off: usize) -> u32 {
    (buf[off] as u32) << 24
        | (buf[off + 1] as u32) << 16
        | (buf[off + 2] as u32) << 8
        | buf[off + 3] as u32
}
fn f32_be(buf: &[u8], off: usize) -> f32 {
    f32::from_bits(be4(buf, off))
}
fn f64_be(buf: &[u8], off: usize) -> f64 {
    let hi = be4(buf, off) as u64;
    let lo = be4(buf, off + 4) as u64;
    f64::from_bits((hi << 32) | lo)
}

/// Decode one value at byte offset `off` in `buf`.
///
/// Returns `(value, offset-just-past-the-value)` or `None` on any bounds or
/// format violation (corrupt database) — never panics.
fn decode_val(buf: &[u8], mut off: usize, depth: usize) -> Option<(Val, usize)> {
    if depth > MAX_DEPTH {
        return None;
    }
    let cb = *buf.get(off)?;
    off += 1;
    let (kind, size_raw) = match cb >> 5 {
        0 => {
            let t = *buf.get(off)?;
            off += 1;
            (t + 7, cb & 0x1F)
        }
        k => (k, cb & 0x1F),
    };

    match kind {
        // Pointers: the size field encodes the pointer width, not an
        // extended size. The referenced value is decoded at `p`; the next
        // sibling (in a map/array) follows the pointer bytes themselves.
        1 => {
            let hi = (cb & 0x7) as u64;
            let width: usize = ((size_raw >> 3) & 3) as usize + 1;
            if off + width > buf.len() {
                return None;
            }
            let p = match width {
                1 => hi << 8 | *buf.get(off)? as u64,
                // Short pointers add a base offset (MaxMind-DB spec): a
                // 2-byte pointer encodes `offset - 2048` and a 3-byte
                // pointer `offset - 526336`, so the bases must be added
                // back when decoding (L3).
                2 => (hi << 16 | be2(buf, off) as u64) + 2048,
                3 => (hi << 24 | be3(buf, off) as u64) + 526336,
                _ => be4(buf, off) as u64,
            };
            off += width;
            let (v, _) = decode_val(buf, p as usize, depth + 1)?;
            Some((v, off))
        }
        _ => {
            let size: usize = match size_raw {
                0..=28 => size_raw as usize,
                29 => {
                    off += 1;
                    29 + *buf.get(off - 1)? as usize
                }
                30 => {
                    if off + 2 > buf.len() {
                        return None;
                    }
                    off += 2;
                    285 + be2(buf, off - 2) as usize
                }
                _ => {
                    if off + 3 > buf.len() {
                        return None;
                    }
                    off += 3;
                    65821 + (be3(buf, off - 3) & 0x0FFF_FFFF) as usize
                }
            };

            let val = match kind {
                2 => {
                    let end = off + size;
                    let s = std::str::from_utf8(buf.get(off..end)?).ok()?;
                    off = end;
                    Val::Str(s.to_string())
                }
                3 => {
                    if size != 8 {
                        return None;
                    }
                    if off + 8 > buf.len() {
                        return None;
                    }
                    let v = f64_be(buf, off);
                    off += 8;
                    Val::F64(v)
                }
                5 | 6 => {
                    if size > 4 {
                        return None;
                    }
                    if off + size > buf.len() {
                        return None;
                    }
                    let mut v: u64 = 0;
                    for &b in &buf[off..off + size] {
                        v = (v << 8) | b as u64;
                    }
                    off += size;
                    Val::Uint(v)
                }
                7 => {
                    let mut m = Vec::with_capacity(size);
                    for _ in 0..size {
                        let (k, o) = decode_val(buf, off, depth + 1)?;
                        off = o;
                        let k = match k {
                            Val::Str(s) => s,
                            _ => return None,
                        };
                        let (v, o) = decode_val(buf, off, depth + 1)?;
                        off = o;
                        m.push((k, v));
                    }
                    Val::Map(m)
                }
                8 => {
                    if size > 8 || off + size > buf.len() {
                        return None;
                    }
                    let mut v: i64 = 0;
                    for &b in &buf[off..off + size] {
                        v = (v << 8) | b as i64;
                    }
                    // Sign-extend only when there is at least one byte.
                    if (1..8).contains(&size) && buf[off] & 0x80 != 0 {
                        v -= 1 << (8 * size);
                    }
                    off += size;
                    Val::Int(v)
                }
                9 => {
                    if size > 8 || off + size > buf.len() {
                        return None;
                    }
                    let mut v: u64 = 0;
                    for &b in &buf[off..off + size] {
                        v = (v << 8) | b as u64;
                    }
                    off += size;
                    Val::Uint(v)
                }
                11 => {
                    let mut arr = Vec::with_capacity(size);
                    for _ in 0..size {
                        let (v, o) = decode_val(buf, off, depth + 1)?;
                        off = o;
                        arr.push(v);
                    }
                    Val::Array(arr)
                }
                14 => {
                    if size > 1 {
                        return None;
                    }
                    let v = *buf.get(off)? != 0;
                    off += 1;
                    Val::Bool(v)
                }
                15 => {
                    if size != 4 || off + 4 > buf.len() {
                        return None;
                    }
                    let v = f32_be(buf, off);
                    off += 4;
                    Val::F32(v)
                }
                13 => Val::Nothing, // end marker
                // 4 (bytes), 10 (uint128), 12 (container): not used by
                // GeoLite2; treat as absent.
                _ => return None,
            };
            Some((val, off))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-built 32-bit IPv4 database with one internal node:
    /// bit0=0 -> "nothing" (end marker), bit0=1 -> map {"hello": 42}.
    #[test]
    fn decode_synthetic_32bit_v4() {
        // Metadata map (3 entries): ip_version=4, node_count=1, record_size=32.
        // Control bytes: kind<<5 | size (or extended 0x1F <kind-7>).
        let mut meta = Vec::new();
        meta.push(0xE3); // map, 3 entries
        meta.extend_from_slice(b"\x4Aip_version"); // string, len 10
        meta.extend_from_slice(&[0xA2, 0x00, 0x04]); // uint16 = 4
        meta.extend_from_slice(b"\x4Anode_count"); // string, len 10
        meta.extend_from_slice(&[0xA1, 0x01]); // uint16 (1 byte) = 1
        meta.extend_from_slice(b"\x4Brecord_size"); // string, len 11
        meta.extend_from_slice(&[0xA2, 0x00, 0x20]); // uint16 = 32

        // Data section:
        //   end marker (kind 13 via extended) @ offset 0: 0x1F 0x06
        //   map(1) {"hello": uint16=42} @ offset 2
        let data = [
            0x1F, 0x06, // end marker
            0xE1, // map, 1 entry
            0x45, b'h', b'e', b'l', b'l', b'o', // string "hello"
            0xA2, 0x00, 0x2A, // uint16 = 42
        ];

        // Tree (node_count=1, 32-bit records, 8 bytes total):
        //   left  = data pointer at offset 0 => 16 + 1 + 0 = 17
        //   right = data pointer at offset 2 => 16 + 1 + 2 = 19
        let tree: [u32; 2] = [17, 19];

        let mut buf = Vec::new();
        buf.extend(tree.iter().flat_map(|x| x.to_be_bytes()));
        buf.extend(std::iter::repeat_n(0u8, 16)); // separator
        buf.extend_from_slice(&data);
        buf.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        buf.extend_from_slice(&meta);

        std::fs::write("/tmp/synthetic.mmdb", &buf).unwrap();
        let db = Mmdb::open("/tmp/synthetic.mmdb").unwrap_or_else(|e| panic!("open: {e}"));
        // 128.x.x.x -> bit0=1 -> map{hello:42}
        let v = db.lookup("128.0.0.1".parse().unwrap()).unwrap().unwrap();
        assert_eq!(v.get("hello").and_then(|x| x.as_u64()), Some(42));
        // 0.x.x.x -> bit0=0 -> end marker ("nothing")
        assert!(matches!(
            db.lookup("0.0.0.1".parse().unwrap()).unwrap(),
            Some(Val::Nothing)
        ));
    }

    // L3: 2-byte pointers must add base 2048.
    #[test]
    fn pointer_2byte_base() {
        // 2050-byte slice: a 2-byte pointer (be16=0) at offset 0 targets
        // offset 0 + 2048; the string "A" lives there.
        let mut buf = vec![0u8; 2050];
        buf[0] = 0x28; // kind 1 (pointer), width 2, hi=0
                       // buf[1..3] = 0x0000
        buf[2048] = 0x41; // kind 2 (string), size 1
        buf[2049] = b'A';
        let (v, off) = decode_val(&buf, 0, 0).unwrap();
        assert_eq!(off, 3);
        assert_eq!(v.as_str(), Some("A"));
    }

    // L3: 3-byte pointers must add base 526336.
    #[test]
    fn pointer_3byte_base() {
        // 526338-byte slice: a 3-byte pointer (be24=0) at offset 0 targets
        // offset 0 + 526336; the string "B" lives there.
        let mut buf = vec![0u8; 526338];
        buf[0] = 0x30; // kind 1 (pointer), width 3, hi=0
                       // buf[1..4] = 0x000000
        buf[526336] = 0x41; // kind 2 (string), size 1
        buf[526337] = b'B';
        let (v, off) = decode_val(&buf, 0, 0).unwrap();
        assert_eq!(off, 4);
        assert_eq!(v.as_str(), Some("B"));
    }

    // L2: crafted bytes must yield None (or a value), never panic.
    #[test]
    fn l2_bounds_no_panic() {
        // int32 (kind 8) size 0, buffer ends right after the kind byte —
        // the old sign-extension `buf[off]` would be out of bounds.
        assert_eq!(decode_val(&[0x00, 0x01], 0, 0).unwrap().0.as_u64(), Some(0));
        // bool (kind 14) size 1 with no data byte present.
        assert!(decode_val(&[0x01, 0x07], 0, 0).is_none());
        // float64 (kind 3) size 8 with no bytes present.
        assert!(decode_val(&[0x68], 0, 0).is_none());
        // float32 (kind 15) size 4 with no bytes present.
        assert!(decode_val(&[0x04, 0x08], 0, 0).is_none());
        // uint64 (kind 9) size 2 truncated to 1 byte.
        assert!(decode_val(&[0x02, 0x02, 0xAA], 0, 0).is_none());
    }
}
