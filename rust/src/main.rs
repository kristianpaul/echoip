//! echoip (Rust) — a simple service for looking up your IP address.
//!
//! A faithful port of the Go original (github.com/mpolden/echoip) using
//! only the Rust standard library: no external crates, no TLS (deploy
//! behind a TLS-terminating proxy, e.g. nginx).
//!
//! Flags (mirroring the Go `flag` definitions):
//!
//! ```text
//!   -C int       Size of response cache. Set to 0 to disable
//!   -H value     Header to trust for remote IP, if present (e.g. X-Real-IP)
//!   -P           Enables profiling handlers (/debug/cache[/resize])
//!   -a string    Path to GeoIP ASN database
//!   -c string    Path to GeoIP city database
//!   -f string    Path to GeoIP country database
//!   -l string    Listening address (default ":8080")
//!   -L           Disable custom IP lookup (?ip=)
//!   -p           Enable port lookup (/port/)
//!   -r           Perform reverse hostname lookups
//!   -s           Show sponsor logo
//!   -t string    Path to template dir (default "html")
//! ```

mod cache;
mod geo;
mod httpd;
mod ip;
mod ptr;
mod json;
mod mmdb;
mod model;
mod tmpl;
mod ua;

use std::sync::Arc;

struct Flags {
    country_db: String,
    city_db: String,
    asn_db: String,
    listen: String,
    reverse_lookup: bool,
    port_lookup: bool,
    no_custom_ip: bool,
    template_dir: String,
    cache_capacity: i64,
    profile: bool,
    sponsor: bool,
    ip_headers: Vec<String>,
}

fn usage() -> ! {
    eprintln!("Usage of echoip:
  -C int       Size of response cache. Set to 0 to disable
  -H value     Header to trust for remote IP, if present (e.g. X-Real-IP)
  -P           Enables profiling handlers
  -a string    Path to GeoIP ASN database
  -c string    Path to GeoIP city database
  -f string    Path to GeoIP country database
  -l string    Listening address (default \":8080\")
  -L           Disable custom IP lookup
  -p           Enable port lookup
  -r           Perform reverse hostname lookups
  -s           Show sponsor logo
  -t string    Path to template dir (default \"html\")");
    std::process::exit(2);
}

/// Parse CLI flags the way Go's flag package does: `-flag value`,
/// `-flag=value` (and the `--flag` spelling). Booleans take no value.
/// Returns the flags plus any positional (non-flag) arguments.
fn parse_flags(args: &[String]) -> Result<(Flags, Vec<String>), String> {
    let mut f = Flags {
        country_db: String::new(),
        city_db: String::new(),
        asn_db: String::new(),
        listen: ":8080".into(),
        reverse_lookup: false,
        port_lookup: false,
        no_custom_ip: false,
        template_dir: "html".into(),
        cache_capacity: 0,
        profile: false,
        sponsor: false,
        ip_headers: Vec::new(),
    };
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !arg.starts_with('-') {
            // Go's flag package: everything from the first non-flag
            // argument onward is positional (flag.Args()).
            positional = args[i..].to_vec();
            break;
        }
        let arg = arg.strip_prefix("--").unwrap_or(arg.strip_prefix('-').unwrap_or(arg));
        if arg.is_empty() {
            return Err("missing flag name".into());
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (arg, None),
        };
        match name {
            "C" | "H" | "a" | "c" | "f" | "l" | "t" => {
                let v = match inline {
                    Some(v) => v.to_string(),
                    None => {
                        i += 1;
                        args.get(i).ok_or(format!("flag needs an argument: -{name}"))?
                            .clone()
                    }
                };
                match name {
                    "C" => f.cache_capacity = v.parse().map_err(|e| format!("-C: {e}"))?,
                    "H" => f.ip_headers.push(v),
                    "a" => f.asn_db = v,
                    "c" => f.city_db = v,
                    "f" => f.country_db = v,
                    "l" => f.listen = v,
                    "t" => f.template_dir = v,
                    _ => unreachable!(),
                }
            }
            "P" | "L" | "p" | "r" | "s" => {
                if inline.is_some() {
                    return Err(format!("flag {name} takes no argument"));
                }
                match name {
                    "P" => f.profile = true,
                    "L" => f.no_custom_ip = true,
                    "p" => f.port_lookup = true,
                    "r" => f.reverse_lookup = true,
                    "s" => f.sponsor = true,
                    _ => unreachable!(),
                }
            }
            h => return Err(format!("flag provided but not defined: -{h}")),
        }
        i += 1;
    }
    Ok((f, positional))
}

fn main() {
    // Go's log.SetPrefix/flags.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (flags, positional) = match parse_flags(&args) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("echoip: {e}");
            usage();
        }
    };
    if !positional.is_empty() {
        usage();
    }

    let geo = match geo::Geo::open(&flags.country_db, &flags.city_db, &flags.asn_db) {
        Ok(g) => Arc::new(g),
        Err(e) => {
            eprintln!("echoip: {e}");
            std::process::exit(1);
        }
    };
    let server = match httpd::Server::new(
        &flags.template_dir,
        flags.ip_headers.clone(),
        flags.reverse_lookup,
        flags.port_lookup,
        flags.sponsor,
        flags.no_custom_ip,
        flags.profile,
        flags.cache_capacity,
        geo,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("echoip: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = httpd::serve(&flags.listen, server) {
        eprintln!("echoip: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &[&str]) -> Result<Flags, String> {
        parse_flags(&s.iter().map(|x| x.to_string()).collect::<Vec<_>>())
            .map(|(f, _)| f)
    }

    #[test]
    fn defaults() {
        let f = parse(&[]).unwrap();
        assert_eq!(f.listen, ":8080");
        assert_eq!(f.template_dir, "html");
        assert_eq!(f.cache_capacity, 0);
        assert!(!f.reverse_lookup && !f.port_lookup && !f.sponsor);
    }

    #[test]
    fn values_and_booleans() {
        let f = parse(&["-l", ":9090", "-C", "100", "-r", "-p", "-s", "-H", "x-real-ip", "-H=x-forwarded-for", "-f", "c.mmdb"]).unwrap();
        assert_eq!(f.listen, ":9090");
        assert_eq!(f.cache_capacity, 100);
        assert!(f.reverse_lookup && f.port_lookup && f.sponsor);
        assert_eq!(f.ip_headers, vec!["x-real-ip".to_string(), "x-forwarded-for".to_string()]);
        assert_eq!(f.country_db, "c.mmdb");
    }

    #[test]
    fn double_dash() {
        let f = parse(&["--l", ":1"]).unwrap();
        assert_eq!(f.listen, ":1");
    }

    #[test]
    fn errors() {
        assert!(parse(&["-C", "notanumber"]).is_err());
        assert!(parse(&["-x"]).is_err());
        assert!(parse(&["-H"]).is_err());
    }

    #[test]
    fn booleans_take_no_value() {
        // Go's flag package: "-r true" sets -r and leaves "true" as a
        // positional argument (caught by usage() in main).
        let (f, positional) =
            parse_flags(&["-r", "true"].iter().map(|x| x.to_string()).collect::<Vec<_>>())
                .unwrap();
        assert!(f.reverse_lookup);
        assert_eq!(positional, vec!["true".to_string()]);
    }
}
