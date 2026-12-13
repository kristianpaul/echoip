//! The HTTP/1.1 server: request parsing, routing and the handlers,
//! mirroring the Go version's router table and handlers.

use std::io::{BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::cache::Cache;
use crate::geo::Geo;
use crate::json;
use crate::model::Response;
use crate::tmpl::{Data, TemplateSet, Value};
use crate::ua;

const JSON_MEDIA: &str = "application/json";
const TEXT_MEDIA: &str = "text/plain";

/// Request-size caps (DoS guards). The only body the server ever reads is
/// the `/debug/cache/resize` number, so 64 KiB of body headroom is ample;
/// header lines are capped like nginx's default `large_client_header_buffers`
/// line size.
const MAX_HEADER_LINE: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_BODY: usize = 64 * 1024;

/// Hard cap on concurrent connections (thread-per-connection model). Beyond
/// this, new connections are refused with 503 — a slow/idle connection
/// flood can no longer grow the process without bound.
const MAX_CONNECTIONS: usize = 256;

/// Idle connections must produce a full request within this window
/// (slow-loris guard); parsing then completes promptly.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Request {
    method: String,
    /// The request-target path exactly as sent. Route matching happens on
    /// this (like Go's router): encoded separators are not decoded away.
    raw_path: String,
    query: Vec<(String, String)>,
    /// Lower-cased header names with their values.
    headers: Vec<(String, String)>,
    host: String,
    body: Vec<u8>,
    pub remote_addr: String,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        let wanted = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == wanted)
            .map(|(_, v)| v.as_str())
    }
    pub fn query_get(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// An application error with an HTTP status (Go `appError`).
struct AppError {
    status: u16,
    message: String,
    as_json: bool,
}

impl AppError {
    fn bad_request(msg: String) -> Self {
        AppError {
            status: 400,
            message: msg,
            as_json: false,
        }
    }
    fn internal(msg: String) -> Self {
        AppError {
            status: 500,
            message: msg,
            as_json: false,
        }
    }
    fn not_found() -> Self {
        AppError {
            status: 404,
            message: String::new(),
            as_json: false,
        }
    }
    fn payload_too_large() -> Self {
        AppError {
            status: 413,
            message: "request body too large".into(),
            as_json: false,
        }
    }
    fn header_too_large() -> Self {
        AppError {
            status: 431,
            message: "request header too large".into(),
            as_json: false,
        }
    }
    /// Go's `AsJSON`: the consuming spelling is intentional.
    #[allow(clippy::wrong_self_convention)]
    fn as_json(mut self) -> Self {
        self.as_json = true;
        self
    }
    fn with_message(mut self, m: String) -> Self {
        self.message = m;
        self
    }
}

/// Server configuration and shared state (Go `http.Server`).
pub struct Server {
    pub ip_headers: Vec<String>,
    pub reverse_lookup: bool,
    pub port_lookup: bool,
    pub sponsor: bool,
    pub no_custom_ip: bool,
    pub profile: bool,
    cache: Arc<Cache>,
    geo: Arc<Geo>,
    templates: Option<TemplateSet>,
}

/// Read and parse one HTTP request (request line, headers, body).
fn parse_request(
    reader: &mut BufReader<&mut TcpStream>,
    peer: std::net::SocketAddr,
) -> Result<Request, AppError> {
    let mut line = String::new();
    if reader
        .read_line(&mut line)
        .map_err(|e| AppError::internal(format!("read: {e}")))?
        == 0
    {
        return Err(AppError::internal("connection closed".into()));
    }
    if line.len() > MAX_HEADER_LINE {
        return Err(AppError::header_too_large());
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    if method.is_empty() {
        return Err(AppError::bad_request("bad request line".into()));
    }

    // Split target into path + query.
    let (path_raw, query_raw) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        if headers.len() >= MAX_HEADERS {
            return Err(AppError::header_too_large());
        }
        let mut hline = String::new();
        if reader
            .read_line(&mut hline)
            .map_err(|e| AppError::internal(format!("read: {e}")))?
            == 0
        {
            return Err(AppError::internal("connection closed".into()));
        }
        if hline.len() > MAX_HEADER_LINE {
            return Err(AppError::header_too_large());
        }
        let hline = hline.trim_end();
        if hline.is_empty() {
            break;
        }
        if let Some((name, value)) = hline.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }

    let content_length = headers
        .iter()
        .find(|(k, _)| *k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY {
        return Err(AppError::payload_too_large());
    }
    let mut body = Vec::with_capacity(content_length);
    if content_length > 0 {
        // Read exactly content_length bytes.
        let mut buf = [0u8; 4096];
        while body.len() < content_length {
            let want = content_length - body.len();
            let n = reader
                .read(&mut buf[..want.min(4096)])
                .map_err(|e| AppError::internal(format!("read body: {e}")))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
    }

    Ok(Request {
        method: method.to_string(),
        raw_path: path_raw.to_string(),
        query: parse_query(query_raw.unwrap_or("")),
        host: headers
            .iter()
            .find(|(k, _)| *k == "host")
            .map(|(_, v)| v.clone())
            .unwrap_or_default(),
        headers,
        body,
        remote_addr: peer.to_string(),
    })
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

/// Percent-decode (UTF-8). Invalid sequences are replaced with U+FFFD.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() && is_hex(b[i + 1]) && is_hex(b[i + 2]) => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// The response sink: headers + body, flushed in one go at the end.
struct Out {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Out {
    fn new(status: u16) -> Self {
        Out {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
    fn header(&mut self, name: &str, value: impl Into<String>) {
        self.headers.push((name.to_string(), value.into()));
    }
    fn body(&mut self, text: impl AsRef<str>) {
        self.body.extend_from_slice(text.as_ref().as_bytes());
    }
    fn send(mut self, stream: &mut TcpStream) -> std::io::Result<()> {
        let mut buf = Vec::with_capacity(self.body.len() + 256);
        buf.extend_from_slice(
            format!(
                "HTTP/1.1 {} {}\r\n",
                self.status,
                reason_phrase(self.status)
            )
            .as_bytes(),
        );
        if self.status != 204 {
            // Content-Length for everything except 204 (no content).
            if !self
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            {
                self.header("Content-Length", self.body.len().to_string());
            }
            if !self
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                self.header("Content-Type", TEXT_MEDIA);
            }
        }
        for (k, v) in &self.headers {
            buf.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        buf.extend_from_slice(b"Date: ");
        buf.extend_from_slice(http_date_now().as_bytes());
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(b"Connection: close\r\n\r\n");
        buf.extend_from_slice(&self.body);
        use std::io::Write as _;
        stream.write_all(&buf)
    }
}

fn reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

/// Current time in RFC 1123 form (Go's net/http sets a Date header).
fn http_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Days since 1970-01-01 (a Monday) to a civil date.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let moy = (5 * doy + 2) / 153;
    let d = doy - (153 * moy + 2) / 5 + 1;
    let mon = if moy < 10 { moy + 3 } else { moy - 9 };
    let y = if mon <= 2 { y + 1 } else { y };
    let weekday = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][(days % 7) as usize];
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(mon - 1) as usize];
    format!("{weekday}, {d:02} {month} {y} {h:02}:{m:02}:{s:02} GMT")
}

impl Server {
    /// Mirrors Go's `NewServer` (nine arguments, like the original).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        template_dir: &str,
        ip_headers: Vec<String>,
        reverse_lookup: bool,
        port_lookup: bool,
        sponsor: bool,
        no_custom_ip: bool,
        profile: bool,
        cache_capacity: i64,
        geo: Arc<Geo>,
    ) -> Result<Server, String> {
        let mut templates = None;
        if !template_dir.is_empty() {
            let mut files = std::collections::HashMap::new();
            let entries = std::fs::read_dir(template_dir)
                .map_err(|e| format!("cannot read template dir {template_dir:?}: {e}"))?;
            for entry in entries {
                let entry = entry.map_err(|e| e.to_string())?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or("bad template file name")?;
                let src = std::fs::read_to_string(&path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                files.insert(name.to_string(), src);
            }
            if !files.is_empty() {
                templates = Some(TemplateSet::parse(&files)?);
            }
        }
        Ok(Server {
            ip_headers,
            reverse_lookup,
            port_lookup,
            sponsor,
            no_custom_ip,
            profile,
            cache: Arc::new(Cache::new(cache_capacity)),
            geo,
            templates,
        })
    }

    /// Build the lookup result for a request (Go `Server.newResponse`),
    /// using the cache.
    fn new_response(&self, req: &Request) -> Result<Response, AppError> {
        let ip = crate::ip::ip_from_request(&self.ip_headers, req, !self.no_custom_ip)
            .map_err(|e| AppError::bad_request(e).as_json())?;

        if let Some(cached) = self.cache.get(ip) {
            let mut r = cached;
            r.user_agent = user_agent_from_request(req);
            return Ok(r);
        }

        let mut r = Response::new(ip);
        let country = self.geo.country(ip);
        let city = self.geo.city(ip);
        let asn = self.geo.asn(ip);
        r.country = country.name;
        r.country_iso = country.iso;
        r.country_eu = country.is_eu;
        r.region_name = city.region_name;
        r.region_code = city.region_code;
        r.metro_code = city.metro_code;
        r.postal_code = city.postal_code;
        r.city = city.name;
        r.latitude = city.latitude;
        r.longitude = city.longitude;
        r.timezone = city.timezone;
        if asn.number > 0 {
            r.asn = format!("AS{}", asn.number);
        }
        r.asn_org = asn.organization;
        if self.reverse_lookup {
            r.hostname = crate::ip::reverse_lookup(ip).unwrap_or_default();
        }
        self.cache.set(ip, r.clone());
        r.user_agent = user_agent_from_request(req);
        Ok(r)
    }

    fn dispatch(&self, req: &Request, out: &mut Out) -> Option<AppError> {
        let r = &req;
        // Route table, in the same order as the Go router (first match wins).

        // Health
        if r.method == "GET" && r.raw_path == "/health" {
            out.header("Content-Type", JSON_MEDIA);
            out.body(r#"{"status":"OK"}"#);
            return None;
        }
        // HEAD /
        if r.method == "HEAD" && r.raw_path == "/" {
            out.status = 204;
            return None;
        }
        // JSON
        let accept_json = r.header("accept") == Some(JSON_MEDIA);
        if r.method == "GET" && r.raw_path == "/" && accept_json {
            return self.json_handler(r, out);
        }
        if r.method == "GET" && r.raw_path == "/json" {
            return self.json_handler(r, out);
        }
        // CLI
        let ua_raw = r.header("user-agent").unwrap_or("");
        if r.method == "GET" && r.raw_path == "/" && ua::is_cli(ua_raw) {
            return self.cli_handler(r, out);
        }
        if r.method == "GET" && r.raw_path == "/" && r.header("accept") == Some(TEXT_MEDIA) {
            return self.cli_handler(r, out);
        }
        if r.method == "GET" && r.raw_path == "/ip" {
            return self.cli_handler(r, out);
        }
        // Geo endpoints (only when country or city data is loaded)
        if !self.geo.is_empty() {
            if r.method == "GET" && r.raw_path == "/country" {
                return self.field_text(r, out, |resp| resp.country.clone());
            }
            if r.method == "GET" && r.raw_path == "/country-iso" {
                return self.field_text(r, out, |resp| resp.country_iso.clone());
            }
            if r.method == "GET" && r.raw_path == "/city" {
                return self.field_text(r, out, |resp| resp.city.clone());
            }
            if r.method == "GET" && r.raw_path == "/coordinates" {
                return self.field_text(r, out, |resp| {
                    format!("{:.6},{:.6}", resp.latitude, resp.longitude)
                });
            }
            if r.method == "GET" && r.raw_path == "/asn" {
                return self.field_text(r, out, |resp| resp.asn.clone());
            }
            if r.method == "GET" && r.raw_path == "/asn-org" {
                return self.field_text(r, out, |resp| resp.asn_org.clone());
            }
        }
        // Browser
        if r.method == "GET" && r.raw_path == "/" {
            if self.templates.is_some() {
                return self.default_handler(r, out);
            }
            // No templates: same as the CLI handler.
            return self.cli_handler(r, out);
        }
        // Port testing
        if self.port_lookup && r.method == "GET" && r.raw_path.starts_with("/port/") {
            return self.port_handler(r, out);
        }
        // Profiling / debug
        if self.profile {
            if r.method == "POST" && r.raw_path == "/debug/cache/resize" {
                return self.cache_resize(r, out);
            }
            if r.method == "GET" && r.raw_path == "/debug/cache/" {
                return self.cache_stats(out);
            }
        }

        // 404
        let mut err = AppError::not_found().with_message("404 page not found".into());
        if r.header("accept") == Some(JSON_MEDIA) {
            err = err.as_json();
        }
        Some(err)
    }

    fn field_text<F: FnOnce(&Response) -> String>(
        &self,
        req: &Request,
        out: &mut Out,
        get: F,
    ) -> Option<AppError> {
        match self.new_response(req) {
            Ok(resp) => {
                out.body(get(&resp));
                out.body("\n");
                None
            }
            Err(e) => Some(e.as_json()),
        }
    }

    fn cli_handler(&self, req: &Request, out: &mut Out) -> Option<AppError> {
        match crate::ip::ip_from_request(&self.ip_headers, req, !self.no_custom_ip) {
            Ok(ip) => {
                out.body(ip.to_string());
                out.body("\n");
                None
            }
            Err(e) => Some(AppError::bad_request(e).as_json()),
        }
    }

    fn json_handler(&self, req: &Request, out: &mut Out) -> Option<AppError> {
        match self.new_response(req) {
            Ok(resp) => {
                out.header("Content-Type", JSON_MEDIA);
                out.body(json::response_json(&resp));
                None
            }
            Err(e) => Some(e.as_json()),
        }
    }

    fn default_handler(&self, req: &Request, out: &mut Out) -> Option<AppError> {
        let resp = match self.new_response(req) {
            Ok(r) => r,
            Err(e) => return Some(e),
        };
        let set = match &self.templates {
            Some(s) => s,
            None => return Some(AppError::internal("no templates".into())),
        };
        let template_data = TemplateData {
            resp: &resp,
            host: req.host.clone(),
            box_lat_top: resp.latitude + 0.05,
            box_lat_bottom: resp.latitude - 0.05,
            box_lon_left: resp.longitude - 0.05,
            box_lon_right: resp.longitude + 0.05,
            json_text: json::response_json(&resp),
            port: self.port_lookup,
            sponsor: self.sponsor,
            explicit_lookup: !self.no_custom_ip && req.query_get("ip").is_some(),
            no_custom_ip: self.no_custom_ip,
        };
        out.header("Content-Type", "text/html; charset=utf-8");
        let mut html = String::new();
        if let Err(e) = set.render("index.html", &template_data, &mut html) {
            return Some(AppError::internal(e));
        }
        out.body(html);
        None
    }

    fn port_handler(&self, req: &Request, out: &mut Out) -> Option<AppError> {
        // Last path element is the port, taken from the raw (undecoded)
        // path so encoded separators cannot alter the route.
        let last = req.raw_path.rsplit('/').next().unwrap_or("");
        let port: u64 = match last.parse() {
            Ok(p) if (1..=65535).contains(&p) => p,
            _ => {
                return Some(AppError::bad_request(format!("invalid port: {last}")).as_json());
            }
        };
        let ip = match crate::ip::ip_from_request(&self.ip_headers, req, false) {
            Ok(ip) => ip,
            Err(e) => return Some(AppError::bad_request(e).as_json()),
        };
        // SSRF guard: the probe target may be attacker-influenced (trusted
        // headers / proxy chain), so only public addresses may be probed.
        if !crate::ip::is_global(ip) {
            return Some(
                AppError::bad_request(
                    "port probing is only available for public IP addresses".into(),
                )
                .as_json(),
            );
        }
        let status = crate::ip::probe_port(ip, port as u16);
        out.header("Content-Type", JSON_MEDIA);
        out.body(json::port_json(
            &ip.to_string(),
            port,
            status == crate::ip::PortStatus::Open,
            status.as_str(),
        ));
        None
    }

    fn cache_resize(&self, req: &Request, out: &mut Out) -> Option<AppError> {
        // Mirror Go's strconv.Atoi error text in the 400 response.
        let capacity: i64 = match std::str::from_utf8(&req.body)
            .ok()
            .and_then(|s| s.parse().ok())
        {
            Some(c) => c,
            None => {
                let body = std::str::from_utf8(&req.body).unwrap_or("");
                let e = format!("strconv.Atoi: parsing \"{body}\": invalid syntax");
                return Some(AppError::bad_request(e).as_json());
            }
        };
        if let Err(e) = self.cache.resize(capacity) {
            return Some(AppError::bad_request(e).as_json());
        }
        out.header("Content-Type", JSON_MEDIA);
        out.body(json::message_json(&format!(
            "Changed cache capacity to {capacity}."
        )));
        None
    }

    fn cache_stats(&self, out: &mut Out) -> Option<AppError> {
        let (size, capacity, evictions) = self.cache.stats();
        out.header("Content-Type", JSON_MEDIA);
        out.body(json::cache_json(size, capacity, evictions));
        None
    }
}

fn user_agent_from_request(req: &Request) -> Option<ua::UserAgent> {
    let raw = req.header("user-agent")?;
    if raw.is_empty() {
        None
    } else {
        Some(ua::parse(raw))
    }
}

/// Template data for the HTML page (Go's anonymous struct).
struct TemplateData<'a> {
    resp: &'a Response,
    host: String,
    box_lat_top: f64,
    box_lat_bottom: f64,
    box_lon_left: f64,
    box_lon_right: f64,
    json_text: String,
    port: bool,
    sponsor: bool,
    explicit_lookup: bool,
    no_custom_ip: bool,
}

impl Data for TemplateData<'_> {
    fn lookup(&self, field: &str) -> Option<Value> {
        let r = self.resp;
        Some(match field {
            "IP" => Value::Str(r.ip.to_string()),
            "IPDecimal" => Value::Decimal(r.ip_decimal),
            "Host" => Value::Str(self.host.clone()),
            "BoxLatTop" => Value::F64(self.box_lat_top),
            "BoxLatBottom" => Value::F64(self.box_lat_bottom),
            "BoxLonLeft" => Value::F64(self.box_lon_left),
            "BoxLonRight" => Value::F64(self.box_lon_right),
            "JSON" => Value::Str(self.json_text.clone()),
            "Port" => Value::Bool(self.port),
            "Sponsor" => Value::Bool(self.sponsor),
            "ExplicitLookup" => Value::Bool(self.explicit_lookup),
            "NoCustomIP" => Value::Bool(self.no_custom_ip),
            // Response fields
            "Country" => Value::Str(r.country.clone()),
            "CountryISO" => Value::Str(r.country_iso.clone()),
            "CountryEU" => Value::Bool(r.country_eu),
            "RegionName" => Value::Str(r.region_name.clone()),
            "RegionCode" => Value::Str(r.region_code.clone()),
            "MetroCode" => Value::Uint(r.metro_code as u64),
            "PostalCode" => Value::Str(r.postal_code.clone()),
            "City" => Value::Str(r.city.clone()),
            "Latitude" => Value::F64(r.latitude),
            "Longitude" => Value::F64(r.longitude),
            "Timezone" => Value::Str(r.timezone.clone()),
            "ASN" => Value::Str(r.asn.clone()),
            "ASNOrg" => Value::Str(r.asn_org.clone()),
            "Hostname" => Value::Str(r.hostname.clone()),
            _ => return None,
        })
    }
}

/// Bind the listening socket, normalizing Go-style listen addresses:
/// `":8080"` (and a bare `"8080"`) mean the dual-stack wildcard, which Go's
/// `net.Listen` accepts but Rust's `TcpListener::bind` does not.
fn bind_listen(addr: &str) -> std::io::Result<TcpListener> {
    let normalized = if addr.starts_with(':') || addr.parse::<u16>().is_ok() {
        format!("[::]:{}", addr.trim_start_matches(':'))
    } else {
        addr.to_string()
    };
    TcpListener::bind(&normalized)
}

/// Serve one connection: parse the request, dispatch, write the response.
fn handle_conn(mut stream: TcpStream, server: &Server) {
    // Idle connections must submit a full request within IDLE_TIMEOUT.
    stream.set_read_timeout(Some(IDLE_TIMEOUT)).ok();
    let peer = stream.peer_addr().unwrap_or_else(|_| {
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    });
    let mut reader = BufReader::new(&mut stream);
    let (req, mut out) = match parse_request(&mut reader, peer) {
        Ok(req) => {
            let out = Out::new(200);
            (req, out)
        }
        Err(e) => {
            let mut out = Out::new(e.status);
            out.body(&e.message);
            let _ = out.send(&mut stream);
            return;
        }
    };

    if let Some(err) = server.dispatch(&req, &mut out) {
        if err.status / 100 == 5 {
            eprintln!("echoip: {}", err.message);
        }
        let status = err.status;
        let mut body = err.message.clone();
        let ct = if err.as_json {
            out.header("Content-Type", JSON_MEDIA);
            body = json::error_json(status, &body);
            JSON_MEDIA
        } else {
            TEXT_MEDIA
        };
        if !body.is_empty() && !out.body.is_empty() {
            // A handler wrote a body before erroring — drop it.
            out.body.clear();
        }
        out.status = status;
        if out
            .headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("content-type"))
        {
            out.header("Content-Type", ct);
        }
        out.body(&body);
    }
    let _ = out.send(&mut stream);
}

/// Run the server on `addr` (Go `Server.ListenAndServe`).
pub fn serve(addr: &str, server: Server) -> Result<(), String> {
    let server = Arc::new(server);
    let active = Arc::new(AtomicUsize::new(0));
    let listener = bind_listen(addr).map_err(|e| format!("cannot bind {addr}: {e}"))?;
    eprintln!("echoip: listening on {addr}");
    use std::io::Write as _;
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                // Bounded worker pool: refuse (503) instead of spawning
                // unboundedly many threads under a connection flood.
                if active.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::Relaxed);
                    // Best-effort drain of the client's request so the close
                    // is graceful; otherwise unread bytes in the socket
                    // buffer make the kernel send RST and the 503 never
                    // arrives. Bounded so a flood cannot stall the accept
                    // loop.
                    stream
                        .set_read_timeout(Some(Duration::from_millis(100)))
                        .ok();
                    let mut reader = std::io::BufReader::new(&mut stream);
                    let mut sink = [0u8; 4096];
                    let _ = reader.by_ref().take(MAX_HEADER_LINE as u64).read(&mut sink);
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                let server = Arc::clone(&server);
                let active = Arc::clone(&active);
                std::thread::spawn(move || {
                    handle_conn(stream, &server);
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(e) => eprintln!("echoip: accept: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod listen_tests {
    use super::bind_listen;

    #[test]
    fn go_style_listen_addresses_bind() {
        // ":8080" and bare ports must bind like Go's net.Listen wildcard.
        let l1 = bind_listen(":18088").unwrap();
        assert_eq!(l1.local_addr().unwrap().port(), 18088);
        drop(l1);
        let l2 = bind_listen("18089").unwrap();
        assert_eq!(l2.local_addr().unwrap().port(), 18089);
    }

    #[test]
    fn explicit_addresses_pass_through() {
        let l = bind_listen("127.0.0.1:18091").unwrap();
        assert_eq!(l.local_addr().unwrap().to_string(), "127.0.0.1:18091");
    }
}
