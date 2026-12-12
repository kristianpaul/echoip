//! Hand-rolled JSON output, matching the Go version's
//! `json.MarshalIndent(v, "", "  ")` field order and `omitempty` rules.

use crate::model::Response;

/// Escape a string the way Go's encoding/json does (including the
/// HTML-safe escapes for `&`, `<` and `>`).
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '&' => out.push_str("\\u0026"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Format a float the way Go's JSON marshaler does: shortest round-trip
/// representation (Rust's `Display` for f64 does the same).
fn num(f: f64) -> String {
    format!("{f}")
}

/// The full lookup response as indented JSON.
///
/// Go field order: ip, ip_decimal, country, country_iso, country_eu,
/// region_name, region_code, metro_code, zip_code, city, latitude,
/// longitude, time_zone, asn, asn_org, hostname, user_agent.
/// Strings/numbers are omitted when empty/zero (`omitempty`); `country_eu`
/// and `ip`/`ip_decimal` are always present.
pub fn response_json(r: &Response) -> String {
    let mut s = String::from("{\n");
    let mut first = true;
    let mut field = |label: &str, value: String, omit: bool| {
        if omit {
            return;
        }
        if !first {
            s.push_str(",\n");
        }
        first = false;
        s.push_str(&format!("  \"{}\": {}", label, value));
    };

    field("ip", format!("\"{}\"", escape(&r.ip.to_string())), false);
    field("ip_decimal", r.ip_decimal.to_string(), false);
    field("country", format!("\"{}\"", escape(&r.country)), r.country.is_empty());
    field(
        "country_iso",
        format!("\"{}\"", escape(&r.country_iso)),
        r.country_iso.is_empty(),
    );
    field("country_eu", r.country_eu.to_string(), false);
    field(
        "region_name",
        format!("\"{}\"", escape(&r.region_name)),
        r.region_name.is_empty(),
    );
    field(
        "region_code",
        format!("\"{}\"", escape(&r.region_code)),
        r.region_code.is_empty(),
    );
    field(
        "metro_code",
        r.metro_code.to_string(),
        r.metro_code == 0,
    );
    field(
        "zip_code",
        format!("\"{}\"", escape(&r.postal_code)),
        r.postal_code.is_empty(),
    );
    field("city", format!("\"{}\"", escape(&r.city)), r.city.is_empty());
    field("latitude", num(r.latitude), r.latitude == 0.0);
    field("longitude", num(r.longitude), r.longitude == 0.0);
    field(
        "time_zone",
        format!("\"{}\"", escape(&r.timezone)),
        r.timezone.is_empty(),
    );
    field("asn", format!("\"{}\"", escape(&r.asn)), r.asn.is_empty());
    field(
        "asn_org",
        format!("\"{}\"", escape(&r.asn_org)),
        r.asn_org.is_empty(),
    );
    field(
        "hostname",
        format!("\"{}\"", escape(&r.hostname)),
        r.hostname.is_empty(),
    );

    if let Some(ua) = &r.user_agent {
        let mut ua_fields: Vec<String> = Vec::new();
        if !ua.product.is_empty() {
            ua_fields.push(format!(
                "    \"product\": \"{}\"",
                escape(&ua.product)
            ));
        }
        if !ua.version.is_empty() {
            ua_fields.push(format!(
                "    \"version\": \"{}\"",
                escape(&ua.version)
            ));
        }
        if !ua.comment.is_empty() {
            ua_fields.push(format!(
                "    \"comment\": \"{}\"",
                escape(&ua.comment)
            ));
        }
        if !ua.raw_value.is_empty() {
            ua_fields.push(format!(
                "    \"raw_value\": \"{}\"",
                escape(&ua.raw_value)
            ));
        }
        if !ua_fields.is_empty() {
            if !first {
                s.push_str(",\n");
            }
            first = false;
            s.push_str(&format!(
                "  \"user_agent\": {{\n{}\n  }}",
                ua_fields.join(",\n")
            ));
        }
    }

    if first {
        // Nothing emitted (cannot happen in practice: ip is always set).
        s.pop();
        s.push('}');
        return s;
    }
    s.push_str("\n}");
    s
}

/// Port probe result (Go `http.PortResponse`).
pub fn port_json(
    ip: &str,
    port: u64,
    reachable: bool,
    status: &str,
) -> String {
    format!(
        "{{\n  \"ip\": \"{}\",\n  \"port\": {},\n  \"reachable\": {},\n  \"status\": \"{}\"\n}}",
        escape(ip),
        port,
        reachable,
        escape(status)
    )
}

/// Error body (Go: `{"status": code, "error": message}`).
pub fn error_json(status: u16, message: &str) -> String {
    format!(
        "{{\n  \"status\": {},\n  \"error\": \"{}\"\n}}",
        status,
        escape(message)
    )
}

/// `/debug/cache/` stats.
pub fn cache_json(size: usize, capacity: i64, evictions: u64) -> String {
    format!(
        "{{\n  \"size\": {},\n  \"capacity\": {},\n  \"evictions\": {}\n}}",
        size, capacity, evictions
    )
}

/// `POST /debug/cache/resize` result.
pub fn message_json(message: &str) -> String {
    format!("{{\n  \"message\": \"{}\"\n}}", escape(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_html_and_controls() {
        assert_eq!(escape("a&b<c>d\"e"), "a\\u0026b\\u003cc\\u003ed\\\"e");
        assert_eq!(escape("x\ny\tz"), "x\\ny\\tz");
    }

    #[test]
    fn minimal_response_shape() {
        let r = Response::new("192.168.7.20".parse().unwrap());
        let j = response_json(&r);
        let dec = 192u128 * (1 << 24) + 168 * (1 << 16) + 7 * 256 + 20;
        let expected_start = format!(
            "{{\n  \"ip\": \"192.168.7.20\",\n  \"ip_decimal\": {dec},"
        );
        assert!(j.starts_with(&expected_start), "got: {j}");
        assert!(j.contains("\"country_eu\": false"));
        // Empty optional fields are omitted.
        assert!(!j.contains("country_iso"));
        assert!(!j.contains("asn"));
        assert!(!j.contains("user_agent"));
        assert!(j.ends_with("\n}"));
    }

    #[test]
    fn full_response_shape() {
        let mut r = Response::new("8.8.8.8".parse().unwrap());
        r.country = "United States".into();
        r.country_iso = "US".into();
        r.city = "Mountain View".into();
        r.latitude = 37.386;
        r.longitude = -122.0838;
        r.timezone = "America/Los_Angeles".into();
        r.asn = "AS15169".into();
        r.asn_org = "Google LLC".into();
        let j = response_json(&r);
        let expected = r#"{
  "ip": "8.8.8.8",
  "ip_decimal": 134744072,
  "country": "United States",
  "country_iso": "US",
  "country_eu": false,
  "city": "Mountain View",
  "latitude": 37.386,
  "longitude": -122.0838,
  "time_zone": "America/Los_Angeles",
  "asn": "AS15169",
  "asn_org": "Google LLC"
}"#;
        assert_eq!(j, expected);
    }

    #[test]
    fn port_response_shape() {
        assert_eq!(
            port_json("1.2.3.4", 80, false, "refused"),
            "{\n  \"ip\": \"1.2.3.4\",\n  \"port\": 80,\n  \"reachable\": false,\n  \"status\": \"refused\"\n}"
        );
    }
}
