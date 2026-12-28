//! Standalone loopback-only SOCKS-shaped *sink*, not a proxy. No outbound
//! sockets, DNS lookups, configurable destinations, or arbitrary HTTP requests.
//! A separate executable keeps the current local upstream's process rule from
//! inadvertently classifying the traffic generator as the upstream itself.
mod wire;

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use wire::{ORIGIN, reply, request};

fn exchange(mut s: TcpStream, marker: &str) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "not the lab exchange");
    let mut greeting = [0; 2];
    s.read_exact(&mut greeting)?;
    if greeting[0] != 5 || !(1..=8).contains(&greeting[1]) {
        return Err(invalid());
    }
    let mut methods = [0; 8];
    let offered = &mut methods[..usize::from(greeting[1])];
    s.read_exact(offered)?;
    if !offered.contains(&0) {
        return Err(invalid());
    }
    s.write_all(&[5, 0])?;
    let mut connect = [0; 10];
    s.read_exact(&mut connect)?;
    if connect[..4] != [5, 1, 0, 1]
        || connect[4..8] != ORIGIN.ip().octets()
        || connect[8..] != ORIGIN.port().to_be_bytes()
    {
        return Err(invalid());
    }
    s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
    let expected = request(marker);
    let mut received = vec![0; expected.len()];
    s.read_exact(&mut received)?;
    if received != expected.as_bytes() {
        return Err(invalid());
    }
    s.write_all(reply(marker).as_bytes())
}

fn serve(listener: TcpListener, marker: &str, deadline: Instant) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((s, addr)) if addr.ip().is_loopback() => {
                s.set_nonblocking(false)?;
                // The application also makes empty readiness connections.
                if exchange(s, marker).is_ok() {
                    return Ok(());
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn main() -> io::Result<()> {
    let marker = std::env::args()
        .nth(1)
        .filter(|m| m.len() == 16 && m.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    println!("LISTEN {}", socket.local_addr()?.port());
    io::stdout().flush()?;
    serve(socket, &marker, Instant::now() + Duration::from_secs(100))?;
    println!("SERVED {marker}");
    io::stdout().flush()?;
    // Keep ownership of the helper process until the controller's stop or
    // disappearance. No more requests are served; the listener is closed.
    let _ = io::stdin().read(&mut [0])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    const MARKER: &str = "0123456789abcdef";

    fn open(addr: SocketAddr) -> TcpStream {
        assert!(addr.ip().is_loopback());
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut answer = [0; 2];
        s.read_exact(&mut answer).unwrap();
        assert_eq!(answer, [5, 0]);
        s
    }

    fn send_origin(s: &mut TcpStream, ip: Ipv4Addr) {
        s.write_all(&[5, 1, 0, 1]).unwrap();
        s.write_all(&ip.octets()).unwrap();
        s.write_all(&ORIGIN.port().to_be_bytes()).unwrap();
    }

    fn request_at(addr: SocketAddr, marker: &str) -> io::Result<String> {
        let mut s = open(addr);
        send_origin(&mut s, *ORIGIN.ip());
        let mut status = [0; 10];
        s.read_exact(&mut status)?;
        assert_eq!(status[..4], [5, 0, 0, 1]);
        s.write_all(request(marker).as_bytes())?;
        let mut body = String::new();
        s.read_to_string(&mut body)?;
        Ok(body)
    }

    #[test]
    fn loopback_confirmation_only_after_the_right_marker() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let task = std::thread::spawn(move || {
            serve(listener, MARKER, Instant::now() + Duration::from_secs(12))
        });
        drop(TcpStream::connect(addr).unwrap()); // readiness only
        let mut wrong = open(addr);
        send_origin(&mut wrong, Ipv4Addr::LOCALHOST);
        assert!(matches!(wrong.read(&mut [0]), Ok(0) | Err(_)));
        assert_ne!(
            request_at(addr, "aaaaaaaaaaaaaaaa").ok(),
            Some(reply(MARKER))
        );
        assert_eq!(request_at(addr, MARKER).unwrap(), reply(MARKER));
        task.join().unwrap().unwrap();
    }

    #[test]
    fn empty_readiness_is_not_a_witness() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        drop(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        let err = serve(
            listener,
            MARKER,
            Instant::now() + Duration::from_millis(100),
        )
        .expect_err("no application data");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
