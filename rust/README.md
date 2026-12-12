# echoip — Rust port

A faithful port of the [Go original](../) to Rust, using **only the standard
library** (`[dependencies]` is empty). No TLS, no HTTP/2 — deploy it behind a
TLS/protocol-terminating reverse proxy (nginx), exactly like the Go binary.

```text
$ echoip -l :8080 -f GeoIP2-Country.mmdb -c GeoIP2-City.mmdb -a GeoIP2-ASN.mmdb \
      -H x-real-ip -p -r -C 100
```

| Flag | Meaning |
|------|---------|
| `-C int` | Response cache size (0 disables) |
| `-H name` | Header to trust for the remote IP (repeatable, e.g. `x-real-ip`) |
| `-P` | Enable `/debug/cache/` and `/debug/cache/resize` |
| `-a`, `-c`, `-f` | GeoIP ASN / city / country MaxMind DB files |
| `-l addr` | Listen address (default `:8080`) |
| `-L` | Disable custom IP lookup (`?ip=`) |
| `-p` | Enable port lookup (`/port/<n>`) |
| `-r` | Reverse hostname lookups |
| `-s` | Show sponsor logo on the HTML page |
| `-t dir` | Template dir (default `html`) |

## Endpoints

Same surface as the Go binary:

- `/` — HTML page (browsers) / JSON (`Accept: application/json`) / bare IP
  (CLI user agents: curl, wget, …)
- `/json` — full JSON response
- `/ip`, `/country`, `/country-iso`, `/city`, `/coordinates`, `/asn`,
  `/asn-org` — single-field text responses
- `/port/<n>` — TCP reachability probe of the client IP (open/refused/timeout)
- `?ip=` — look up a specific IP instead of the connecting one
- `/health` — `{"status":"OK"}`
- `/debug/cache/`, `/debug/cache/resize` (with `-P`)

## What the port contains

| Module | Lines | Notes |
|--------|-------|-------|
| `httpd.rs` | ~720 | HTTP/1.1 server (thread-per-connection), request parser, router, all handlers |
| `mmdb.rs` | ~480 | MaxMind DB reader: 24/28/32-bit trees, full data-section decoder |
| `tmpl.rs` | ~390 | Minimal `html/template` subset (vars, `if`/`not`/`or`, `else`/`end`, `{{ template "…" }}`, trim markers, context-aware escaping) |
| `json.rs` | ~255 | Hand-rolled JSON encoder matching Go's `json.MarshalIndent(_, "", "  ")` |
| `ptr.rs` | ~250 | Reverse DNS: minimal DNS-over-UDP PTR client (`std` has no PTR API) |
| `ip.rs` | ~230 | IP parsing, decimal conversion, port probing, header trust |
| `main.rs` | ~240 | CLI parsing mirroring Go's `flag` package semantics |
| `geo.rs` | ~225 | Country/city/ASN lookups with the Go fallback rules |
| `cache.rs` | ~170 | LRU response cache (FNV-1a keys) |
| `ua.rs` | ~115 | User-Agent parsing (`product/version/comment`) |
| `model.rs` | ~60 | The `Response` struct |

### Divergences from the Go original

- **No HTTP/2, no TLS** — nginx terminates both in the intended deployment.
- **No pprof** (`-P` exposes the cache debug endpoints only).
- **HTML bytes differ cosmetically**: Go's `html/template` re-serializes CSS
  (dropping `/* … */` comments), strips `<!-- … -->` comments, and escapes
  `"` as `&#34;` in pre blocks; this port preserves them. Rendered pages are
  identical.
- **Reverse DNS** is implemented with a small UDP DNS client (PTR queries,
  `/etc/resolv.conf` nameservers, 1.2 s timeout) instead of the system
  resolver, since `std` exposes no PTR lookup.

## Build & test

```sh
cargo test          # unit tests (one network test is #[ignore])
cargo clippy --all-targets
cargo build --release --target aarch64-unknown-linux-musl   # static binary
```

The release profile enables LTO and strips symbols; the static musl binary is
~600 KB (the Go binary is ~7 MB).

### Docker

```sh
docker build -f rust/Dockerfile .
docker run -p 8080:8080 echoip-rs -f /data/country.mmdb
```
