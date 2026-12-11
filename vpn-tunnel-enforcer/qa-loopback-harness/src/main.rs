#![allow(dead_code, unused_imports)]
#[path="../../crates/core/src/net/mod.rs"] mod net;
#[path="../../crates/core/src/socks5/mod.rs"] mod socks5;
use std::{net::SocketAddr,time::{Instant,Duration}};
use tokio::io::{AsyncReadExt,AsyncWriteExt};
use vpnte_base::types::{Creds,ProxyKind};
use tokio_util::sync::CancellationToken;
fn loop_addr(n:u16)->SocketAddr {([127,0,0,1],n).into()}
#[tokio::main(flavor="current_thread")]
async fn main(){
 let p:Vec<u16>=std::env::args().skip(1).map(|s|s.parse().unwrap()).collect();
 assert_eq!(p.len(),5);
 let dur=Duration::from_secs(2); let addr=|n|net::HostPort::try_from(loop_addr(n)).unwrap();
 let origin=addr(p[0]); let proxy=addr(p[1]); let creds=Creds{user:"fixture".into(),pass:"x%41:y".into()};
 let direct=net::client_for(&net::Route::Direct,dur).unwrap();
 let body=direct.get(format!("http://{origin}/direct")).send().await.unwrap().error_for_status().unwrap().text().await.unwrap();assert_eq!(body,"dot-loop-/direct");println!("PASS direct path; ignoring inherited unreachable system proxy");
 let status=direct.get(format!("http://{origin}/redirect")).send().await.unwrap().status().as_u16();assert_eq!(status,302);println!("PASS local redirect not followed");
 let proxy_route=net::Route::proxy(ProxyKind::Socks5,&proxy,Some(&creds));
 let c=net::client_for(&proxy_route,dur).unwrap();
 assert!(!proxy_route.label().contains("fixture"));let body=c.get(format!("http://{origin}/reqwest")).send().await.unwrap().error_for_status().unwrap().text().await.unwrap();assert_eq!(body,"dot-loop-/reqwest");println!("PASS app HTTP via explicit authenticated SOCKS5 with literal percent password");
 let mut s=socks5::connect(loop_addr(p[1]),Some(&creds),&origin,dur).await.unwrap();
 s.write_all(b"GET /raw HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await.unwrap();let mut reply=String::new();s.read_to_string(&mut reply).await.unwrap();assert!(reply.ends_with("dot-loop-/raw"));println!("PASS project SOCKS CONNECT authenticates, forwards payload and receives distinct origin witness");
 let bad=Creds{user:"fixture".into(),pass:"not-it".into()};assert_eq!(socks5::connect(loop_addr(p[1]),Some(&bad),&origin,dur).await.unwrap_err(),socks5::SocksError::AuthRejected);println!("PASS wrong credentials fail before reaching origin");
 let noauth=socks5::connect(loop_addr(p[1]),None,&origin,dur).await.unwrap_err();assert_eq!(noauth,socks5::SocksError::AuthRequired);println!("PASS missing credentials fail before origin");
 let rejected=socks5::connect(loop_addr(p[2]),None,&origin,dur).await.unwrap_err();assert_eq!(rejected,socks5::SocksError::UpstreamRejected(5));println!("PASS peer refusal remains an explicit error");
 let clock=Instant::now();let t=socks5::connect(loop_addr(p[3]),None,&origin,Duration::from_millis(120)).await.unwrap_err();assert_eq!(t,socks5::SocksError::Timeout);assert!(clock.elapsed()<dur);println!("PASS silent peer timeout in {}ms",clock.elapsed().as_millis());
 let token=CancellationToken::new();let cancel=token.clone();tokio::spawn(async move{tokio::time::sleep(Duration::from_millis(40)).await;cancel.cancel()});let clock=Instant::now();assert_eq!(socks5::wait_ready(p[3],Some(&creds),dur,&token).await,Err(socks5::SocksError::Cancelled));assert!(clock.elapsed()<dur);println!("PASS readiness cancellation in {}ms",clock.elapsed().as_millis());
 let gated=net::client_for(&net::Route::proxy(ProxyKind::Socks5,&addr(p[4]),None),Duration::from_millis(250)).unwrap();assert!(gated.get(format!("http://{origin}/unexpected-direct-fallback")).send().await.is_err());println!("PASS configured broken proxy does not route directly");
 let again=c.get(format!("http://{origin}/after-fault")).send().await.unwrap().text().await.unwrap();assert_eq!(again,"dot-loop-/after-fault");println!("PASS healthy route works after timeout/refusal");
}
