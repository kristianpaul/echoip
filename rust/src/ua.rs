//! User-Agent sniffing, mirroring the `useragent` package of the Go version.

/// Parsed user agent parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAgent {
    pub product: String,
    pub version: String,
    pub comment: String,
    pub raw_value: String,
}

/// Parse a User-Agent header the same way as the Go `useragent.Parse`:
///
/// - split off a `/<rest>` part;
/// - if `<rest>` starts with a digit, its first space-separated word is the
///   version and the remainder is the comment;
/// - otherwise `<rest>` is the comment;
/// - with no `/` at all, the product is the first word and the comment is the
///   remainder.
pub fn parse(s: &str) -> UserAgent {
    let (product, version, comment) = match s.split_once('/') {
        Some((p, r)) if r.starts_with(|c: char| c.is_ascii_digit()) => {
            let (v, c) = r.split_once(' ').unwrap_or((r, ""));
            (p, v, c)
        }
        Some((p, r)) => (p, "", r),
        None => match s.split_once(' ') {
            Some((p, c)) => (p, "", c),
            None => (s, "", ""),
        },
    };

    UserAgent {
        product: product.to_string(),
        version: version.to_string(),
        comment: comment.to_string(),
        raw_value: s.to_string(),
    }
}

/// Products the Go router treats as CLI clients (they get the plain-text
/// `/` handler instead of the HTML page).
pub fn is_cli(ua: &str) -> bool {
    let product = parse(ua).product;
    matches!(
        product.as_str(),
        "curl"
            | "HTTPie"
            | "httpie-go"
            | "Wget"
            | "fetch libfetch"
            | "Go"
            | "Go-http-client"
            | "ddclient"
            | "Mikrotik"
            | "xh"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_ua() {
        let ua = parse("curl/8.14.1");
        assert_eq!(ua.product, "curl");
        assert_eq!(ua.version, "8.14.1");
        assert_eq!(ua.comment, "");
    }

    #[test]
    fn browser_ua() {
        let ua = parse(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36",
        );
        assert_eq!(ua.product, "Mozilla");
        assert_eq!(ua.version, "5.0");
        assert!(ua.comment.starts_with("(X11; Linux"));
    }

    #[test]
    fn bare_product() {
        let ua = parse("Wget");
        assert_eq!(ua.product, "Wget");
        assert_eq!(ua.version, "");
        assert_eq!(ua.comment, "");
    }

    #[test]
    fn no_slash_splits_on_space() {
        // No '/' at all: product is the first word, comment the remainder.
        let ua = parse("SomeAgent 1.0");
        assert_eq!(ua.product, "SomeAgent");
        assert_eq!(ua.version, "");
        assert_eq!(ua.comment, "1.0");
    }

    #[test]
    fn non_digit_rest_is_comment() {
        // "fetch libfetch/1.7" -> product "fetch libfetch" (split on first
        // '/'), rest "1.7" starts with a digit -> version. Mirrors Go.
        let ua = parse("fetch libfetch/1.7");
        assert_eq!(ua.product, "fetch libfetch");
        assert_eq!(ua.version, "1.7");
        assert!(is_cli("fetch libfetch/1.7"));
    }

    #[test]
    fn cli_detection() {
        assert!(is_cli("curl/8.0"));
        assert!(is_cli("Go-http-client/1.1"));
        assert!(!is_cli("Mozilla/5.0"));
        assert!(!is_cli(""));
    }
}
