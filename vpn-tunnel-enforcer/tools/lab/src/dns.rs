//! Narrow DNS fixture: one IN A question for <marker>.test, answer TEST-NET-1.
//! No recursion or lookup of any kind.
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};

use vpnte_winnet::adapters::TUN_RESOLVER_V4;

use crate::witness::{TIMEOUT, verify_marker};

pub const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
const ANSWER: [u8; 4] = [192, 0, 2, 17];

fn question(marker: &str) -> io::Result<Vec<u8>> {
    verify_marker(marker)?;
    let mut bytes = vec![marker.len() as u8];
    bytes.extend(marker.as_bytes());
    bytes.extend(b"\x04test\x00\x00\x01\x00\x01");
    Ok(bytes)
}

fn answer(query: &[u8]) -> io::Result<Vec<u8>> {
    let bad = || io::Error::other("expected a single lab A question");
    if query.len() < 13 || query[2] & 0x80 != 0 || query[4..6] != [0, 1] {
        return Err(bad());
    }
    let marker = query.get(13..13 + usize::from(query[12])).ok_or_else(bad)?;
    let marker = std::str::from_utf8(marker).map_err(|_| bad())?;
    let q = question(marker)?;
    if !query[12..].starts_with(&q) {
        return Err(bad());
    }
    let mut response = query[..2].to_vec();
    response.extend([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    response.extend(q);
    response.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4]);
    response.extend(ANSWER);
    println!("DNS answered {marker}.test");
    Ok(response)
}

fn serve(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    loop {
        let mut size = [0; 2];
        stream.read_exact(&mut size)?;
        let size = usize::from(u16::from_be_bytes(size));
        if size > 4096 {
            return Err(io::Error::other("oversized lab DNS request"));
        }
        let mut query = vec![0; size];
        stream.read_exact(&mut query)?;
        let reply = answer(&query)?;
        stream.write_all(&(reply.len() as u16).to_be_bytes())?;
        stream.write_all(&reply)?;
    }
}

pub fn server() -> io::Result<()> {
    let listener = TcpListener::bind((SERVER, 53))?;
    println!("DNS ready {SERVER}:53");
    for stream in listener.incoming() {
        let socket = stream?;
        std::thread::spawn(|| {
            let _ = serve(socket);
        });
    }
    Ok(())
}

pub fn query(marker: &str) -> io::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    socket.connect(SocketAddr::from((TUN_RESOLVER_V4, 53)))?;
    let mut request = vec![0x4c, 0x41, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let q = question(marker)?;
    request.extend(&q);
    socket.send(&request)?;
    let mut buf = [0; 4096];
    let n = socket.recv(&mut buf)?;
    let reply = &buf[..n];
    // sing-box may rewrite TTL, compression and flags. Require one positive A
    // response to our exact question from the connected resolver endpoint.
    if n < 12 + q.len() + 16
        || reply[..2] != request[..2]
        || reply[2] & 0x82 != 0x80
        || reply[3] & 15 != 0
        || reply[4..8] != [0, 1, 0, 1]
        || !reply[12..].starts_with(&q)
    {
        return Err(io::Error::other("bad DNS response"));
    }
    let records = &reply[12 + q.len()..];
    let name = &q[..q.len() - 4];
    let a = records
        .strip_prefix(&[0xc0, 12])
        .or_else(|| records.strip_prefix(name))
        .ok_or_else(|| io::Error::other("wrong DNS owner"))?;
    if a.len() < 14 || a[..4] != [0, 1, 0, 1] || a[8..10] != [0, 4] || a[10..14] != ANSWER {
        return Err(io::Error::other("wrong A answer"));
    }
    println!("CLIENT resolved {marker}.test via {TUN_RESOLVER_V4} to 192.0.2.17");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_synthetic_question_is_accepted() {
        let mut q = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(question("nothing-external").unwrap());
        for len in 0..q.len() {
            assert!(answer(&q[..len]).is_err());
        }
        assert!(answer(&q).unwrap().ends_with(&ANSWER));
        q[5] = 2;
        assert!(answer(&q).is_err());
        q[5] = 1;
        *q.last_mut().unwrap() = 2;
        assert!(answer(&q).is_err());
    }
}
