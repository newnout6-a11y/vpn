//! Fixed synthetic HTTP origin, shared by the test client and relay-side witness.
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

pub const ORIGIN: &str = "192.0.2.17:18080";
pub const TIMEOUT: Duration = Duration::from_secs(5);

pub fn verify_marker(marker: &str) -> io::Result<()> {
    if (1..=48).contains(&marker.len())
        && marker
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Ok(());
    }
    Err(io::Error::other("invalid lab marker"))
}

fn configure(stream: &TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))
}

fn reply(marker: &str) -> String {
    let body = format!("confirmed:{marker}");
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

pub fn serve_one(mut stream: TcpStream) -> io::Result<()> {
    configure(&stream)?;
    let mut head = Vec::new();
    for byte in BufReader::new(&mut stream).take(2048).bytes() {
        head.push(byte?);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let marker = std::str::from_utf8(&head)
        .ok()
        .and_then(|h| h.strip_prefix("GET /vpn-lab-"))
        .filter(|h| h.ends_with("\r\n\r\n"))
        .and_then(|h| h.split_once(" HTTP/1.1\r\n"))
        .map(|(marker, _)| marker)
        .ok_or_else(|| io::Error::other("unexpected request"))?;
    verify_marker(marker)?;
    stream.write_all(reply(marker).as_bytes())?;
    println!("ORIGIN accepted {marker}");
    Ok(())
}

pub fn http_origin() -> io::Result<()> {
    let server = TcpListener::bind(ORIGIN)?;
    println!("ORIGIN ready {ORIGIN}");
    for stream in server.incoming() {
        serve_one(stream?)?;
    }
    Ok(())
}

pub fn exchange(mut stream: TcpStream, marker: &str) -> io::Result<()> {
    verify_marker(marker)?;
    stream.set_nonblocking(false)?;
    configure(&stream)?;
    write!(
        stream,
        "GET /vpn-lab-{marker} HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n"
    )?;
    let mut got = Vec::new();
    stream.take(2048).read_to_end(&mut got)?;
    if got.is_empty() {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    if got != reply(marker).as_bytes() {
        return Err(io::Error::other("unexpected HTTP response"));
    }
    println!("CLIENT confirmed {marker}");
    Ok(())
}

pub fn request(target: SocketAddr, marker: &str) -> io::Result<()> {
    if !target.ip().is_loopback() && target != ORIGIN.parse().expect("lab socket") {
        return Err(io::Error::other("not the synthetic origin"));
    }
    let stream = TcpStream::connect_timeout(&target, TIMEOUT)?;
    exchange(stream, marker)
}

/// A wrong HTTP response, an invalid request or an unexpected success must
/// not masquerade as an outage. Only accept transport failures here.
pub fn unavailable(marker: &str) -> io::Result<()> {
    use io::ErrorKind;
    verify_marker(marker)?;
    match request(ORIGIN.parse().expect("lab socket"), marker) {
        Ok(()) => Err(io::Error::other("unexpected access to the origin")),
        Err(e) => match e.kind() {
            ErrorKind::TimedOut
            | ErrorKind::WouldBlock
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof => {
                println!("TRANSPORT {marker} {:?}", e.kind());
                Ok(())
            }
            _ => Err(e),
        },
    }
}

/// Ordinary non-DNS UDP also takes the encrypted peer transport.
const ECHO: &str = "192.0.2.17:18081";

pub fn udp_origin() -> io::Result<()> {
    let socket = std::net::UdpSocket::bind(ECHO)?;
    println!("UDP ready {ECHO}");
    let mut buffer = [0; 128];
    loop {
        let (n, from) = socket.recv_from(&mut buffer)?;
        let marker = std::str::from_utf8(&buffer[..n]).map_err(io::Error::other)?;
        verify_marker(marker)?;
        socket.send_to(format!("confirmed:{marker}").as_bytes(), from)?;
        println!("UDP accepted {marker}");
    }
}

pub fn udp_request(marker: &str) -> io::Result<()> {
    verify_marker(marker)?;
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    socket.connect(ECHO)?;
    socket.send(marker.as_bytes())?;
    let mut buffer = [0; 128];
    let n = socket.recv(&mut buffer)?;
    if &buffer[..n] != format!("confirmed:{marker}").as_bytes() {
        return Err(io::Error::other("unexpected UDP response"));
    }
    println!("CLIENT udp-confirmed {marker}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_confirms_a_distinct_marker() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve_one(stream)
        });
        request(addr, "loopback-test").unwrap();
        server.join().unwrap().unwrap();
        assert!(verify_marker("bad/path").is_err());
    }
}
