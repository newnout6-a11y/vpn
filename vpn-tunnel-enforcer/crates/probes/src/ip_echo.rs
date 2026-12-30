//! Answers of the public "what is my IP" services (Cloudflare trace, ipify, icanhazip, myip): one
//! parser for the public-IP reads (`public_ip`) and the SOCKS egress probe (`egress`).
use std::net::IpAddr;

/// Extract one address, not the first address in a portal page, error or script.
/// Range and family checks for measurements are applied by [`public_echo`].
pub fn parse_provider_body(body: &str) -> Option<IpAddr> {
    let text = body.trim();
    if text.starts_with('"') {
        return serde_json::from_str::<IpAddr>(text).ok();
    }
    if text.starts_with('{') {
        // A map value would silently keep the last duplicate "ip". Ignore
        // additional metadata, but never an explicit provider error.
        #[derive(serde::Deserialize)]
        struct Echo {
            #[serde(alias = "query")]
            ip: IpAddr,
            error: Option<serde_json::Value>,
            success: Option<bool>,
            status: Option<String>,
        }
        let echo = serde_json::from_str::<Echo>(text).ok()?;
        return (echo.error.is_none_or(|e| e == false)
            && echo.success != Some(false)
            && echo.status.is_none_or(|s| s == "success" || s == "ok"))
        .then_some(echo.ip);
    }
    if !text.contains('=') {
        return text.parse().ok();
    }
    let mut address = None;
    for line in text.lines() {
        let (name, value) = line.split_once('=')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        if name.eq_ignore_ascii_case("error")
            || (name.eq_ignore_ascii_case("success") && value != "true")
            || (name.eq_ignore_ascii_case("status") && !matches!(value, "success" | "ok"))
        {
            return None;
        }
        if name == "ip" {
            if address.is_some() {
                return None;
            }
            address = Some(value.trim().parse().ok()?);
        }
    }
    address
}

/// Common acceptance boundary for independent measurements (not a LAN address,
/// loopback, multicast, a documentation range or a mapped private address).
pub(crate) fn public_echo(body: &str) -> Option<IpAddr> {
    let ip = vpnte_core::net::unmap(parse_provider_body(body)?);
    vpnte_core::net::is_public_ip(ip).then_some(ip)
}
