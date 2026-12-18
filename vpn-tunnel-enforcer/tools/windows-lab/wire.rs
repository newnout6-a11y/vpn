//! Deliberately not the readiness address. This is data for the non-forwarding
//! fixture; only the isolated guest's *tunnel* client may dial this destination.
use std::net::{Ipv4Addr, SocketAddrV4};

pub const ORIGIN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 17), 18080);

pub fn request(marker: &str) -> String {
    format!("GET /vpn-lab-{marker} HTTP/1.1\r\nHost: {ORIGIN}\r\nConnection: close\r\n\r\n")
}

pub fn reply(marker: &str) -> String {
    let body = format!("confirmed:{marker}");
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}
