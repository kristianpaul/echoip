//! The lookup result, mirroring the Go `http.Response` struct.

use std::net::IpAddr;

use crate::ua::UserAgent;

/// Everything we know about an IP address for one transaction.
///
/// Field names map to the Go JSON tags (note `zip_code` for the postal code
/// and the `time_zone` spelling).
#[derive(Debug, Clone)]
pub struct Response {
    pub ip: IpAddr,
    pub ip_decimal: u128,
    pub country: String,
    pub country_iso: String,
    pub country_eu: bool,
    pub region_name: String,
    pub region_code: String,
    pub metro_code: u32,
    pub postal_code: String, // Go JSON key: "zip_code"
    pub city: String,
    pub latitude: f64,
    pub longitude: f64,
    pub timezone: String,
    pub asn: String, // "AS1234" (empty when unknown)
    pub asn_org: String,
    pub hostname: String,
    pub user_agent: Option<UserAgent>,
}

impl Response {
    pub fn new(ip: IpAddr) -> Self {
        Response {
            ip,
            ip_decimal: crate::ip::to_decimal(ip),
            country: String::new(),
            country_iso: String::new(),
            country_eu: false,
            region_name: String::new(),
            region_code: String::new(),
            metro_code: 0,
            postal_code: String::new(),
            city: String::new(),
            latitude: 0.0,
            longitude: 0.0,
            timezone: String::new(),
            asn: String::new(),
            asn_org: String::new(),
            hostname: String::new(),
            user_agent: None,
        }
    }
}

#[cfg(test)]
impl Response {
    pub fn default_test() -> Self {
        Response::new("1.1.1.1".parse().unwrap())
    }
}
