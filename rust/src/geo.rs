//! GeoIP lookups on top of [`crate::mmdb`], mirroring the Go `iputil/geo`
//! package: Country/City/ASN extraction with the same fallback rules.

use std::net::IpAddr;

use crate::mmdb::{Mmdb, Val};

pub struct Country {
    pub name: String,
    pub iso: String,
    pub is_eu: bool,
}

pub struct City {
    pub name: String,
    pub latitude: f64,
    pub longitude: f64,
    pub postal_code: String,
    pub timezone: String,
    pub metro_code: u32,
    pub region_name: String,
    pub region_code: String,
}

pub struct Asn {
    pub number: u32,
    pub organization: String,
}

pub struct Geo {
    country: Option<Mmdb>,
    city: Option<Mmdb>,
    asn: Option<Mmdb>,
}

impl Geo {
    /// Open the (optional) databases. Any path may be empty, in which case
    /// that lookup is disabled. A bad file path is an error, matching the
    /// Go behaviour.
    pub fn open(country_db: &str, city_db: &str, asn_db: &str) -> Result<Self, String> {
        let open = |p: &str| -> Result<Option<Mmdb>, String> {
            if p.is_empty() {
                Ok(None)
            } else {
                Ok(Some(Mmdb::open(p)?))
            }
        };
        Ok(Geo {
            country: open(country_db)?,
            city: open(city_db)?,
            asn: open(asn_db)?,
        })
    }

    /// True when neither country nor city data is available (the Go router
    /// only registers the /country, /city, ... routes when this is false).
    pub fn is_empty(&self) -> bool {
        self.country.is_none() && self.city.is_none()
    }

    /// Country lookup with `registered_country` fallback (Go `Country`).
    pub fn country(&self, ip: IpAddr) -> Country {
        let mut out = Country {
            name: String::new(),
            iso: String::new(),
            is_eu: false,
        };
        let Some(db) = &self.country else {
            return out;
        };
        let Some(rec) = db.lookup(ip).ok().flatten() else {
            return out;
        };
        let country = rec.get("country");
        let registered = rec.get("registered_country");
        // Go checks `country` first, then falls back to registered_country.
        out.name = en_name(country);
        if out.name.is_empty() {
            out.name = en_name(registered);
        }
        out.iso = iso_code(country);
        if out.iso.is_empty() {
            out.iso = iso_code(registered);
        }
        // Go checks in_european_union on `country` only.
        out.is_eu = country
            .and_then(|c| c.get("in_european_union"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        out
    }

    /// City lookup (Go `City`), including the US-only metro code rule.
    pub fn city(&self, ip: IpAddr) -> City {
        let mut out = City {
            name: String::new(),
            latitude: 0.0,
            longitude: 0.0,
            postal_code: String::new(),
            timezone: String::new(),
            metro_code: 0,
            region_name: String::new(),
            region_code: String::new(),
        };
        let Some(db) = &self.city else {
            return out;
        };
        let Some(rec) = db.lookup(ip).ok().flatten() else {
            return out;
        };

        out.name = rec
            .get("city")
            .and_then(|c| c.get("names"))
            .and_then(|n| n.get("en"))
            .and_then(|e| e.as_str())
            .unwrap_or("")
            .to_string();

        if let Some(Val::Array(subs)) = rec.get("subdivisions") {
            if let Some(first) = subs.first() {
                out.region_name = first
                    .get("names")
                    .and_then(|n| n.get("en"))
                    .and_then(|e| e.as_str())
                    .unwrap_or("")
                    .to_string();
                out.region_code = first
                    .get("iso_code")
                    .and_then(|i| i.as_str())
                    .unwrap_or("")
                    .to_string();
            }
        }

        if let Some(loc) = rec.get("location") {
            out.latitude = loc.get("latitude").and_then(|v| v.as_f64()).unwrap_or(0.0);
            out.longitude = loc.get("longitude").and_then(|v| v.as_f64()).unwrap_or(0.0);
            out.timezone = loc
                .get("time_zone")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();
            let metro = loc.get("metro_code").and_then(|m| m.as_u64()).unwrap_or(0) as u32;
            // Metro code is US-only (same rule as the Go version).
            let us = rec
                .get("country")
                .and_then(|c| c.get("iso_code"))
                .and_then(|i| i.as_str())
                .unwrap_or("");
            if metro > 0 && us == "US" {
                out.metro_code = metro;
            }
        }

        out.postal_code = rec
            .get("postal")
            .and_then(|p| p.get("code"))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        out
    }

    /// ASN lookup (Go `ASN`).
    pub fn asn(&self, ip: IpAddr) -> Asn {
        let mut out = Asn {
            number: 0,
            organization: String::new(),
        };
        let Some(db) = &self.asn else {
            return out;
        };
        let Some(rec) = db.lookup(ip).ok().flatten() else {
            return out;
        };
        out.number = rec
            .get("autonomous_system_number")
            .and_then(|n| n.as_u64())
            .unwrap_or(0) as u32;
        out.organization = rec
            .get("autonomous_system_organization")
            .and_then(|o| o.as_str())
            .unwrap_or("")
            .to_string();
        out
    }
}

/// The `"en"` name of a place map (`names.en`), or empty.
fn en_name(v: Option<&Val>) -> String {
    v.and_then(|v| v.get("names"))
        .and_then(|n| n.get("en"))
        .and_then(|e| e.as_str())
        .unwrap_or("")
        .to_string()
}

/// The `iso_code` of a place map, or empty.
fn iso_code(v: Option<&Val>) -> String {
    v.and_then(|v| v.get("iso_code"))
        .and_then(|i| i.as_str())
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_disabled() {
        let g = Geo::open("", "", "").unwrap();
        assert!(g.is_empty());
        let c = g.country("1.2.3.4".parse().unwrap());
        assert!(c.name.is_empty() && c.iso.is_empty() && !c.is_eu);
    }

    #[test]
    fn bad_path_is_error() {
        assert!(Geo::open("/nonexistent.mmdb", "", "").is_err());
    }
}

