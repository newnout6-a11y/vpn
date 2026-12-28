use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

/// A loopback echo service answering `answer` (status, body) after `delay`; `None` accepts
/// and never answers (a stuck service, a lost reply). Counts its connections.
async fn service(answer: Option<(u16, &str)>, delay: Duration) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let answer = answer.map(|(status, body)| (status, Arc::<str>::from(body)));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let Some((status, body)) = answer else {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    return;
                };
                tokio::time::sleep(delay).await;
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}/"), hits)
}

fn budget(total_ms: u64, hedge_ms: u64) -> Budget {
    Budget {
        total: Duration::from_millis(total_ms),
        hedge: Duration::from_millis(hedge_ms),
        settle: None,
    }
}

async fn ask_all(urls: &[&str], b: Budget) -> AppResult<IpAddr> {
    echo(&Route::Direct, urls, b, None, &CancellationToken::new()).await
}

fn failure(err: &AppError) -> Option<EchoFailure> {
    err.source.as_ref()?.downcast_ref::<EchoFailure>().copied()
}

/// Lab F-3 (p-live2): a first answer slower than the hedge is kept, not cut and dialled
/// again; the next service joined meanwhile and changes nothing.
#[tokio::test]
async fn a_slow_first_answer_is_kept() {
    let (slow, _) = service(Some((200, "203.0.113.5\n")), Duration::from_millis(700)).await;
    let (stuck, joined) = service(None, Duration::ZERO).await;
    let started = Instant::now();
    let ip = ask_all(&[&slow, &stuck], budget(5_000, 200)).await.unwrap();
    assert_eq!(ip, "203.0.113.5".parse::<IpAddr>().unwrap());
    assert!(started.elapsed() >= Duration::from_millis(700));
    assert_eq!(joined.load(Ordering::SeqCst), 1, "the hedge joined once");
}

/// A stuck first service is passed at the hedge: the second one answers.
#[tokio::test]
async fn a_stuck_service_is_passed_at_the_hedge() {
    let (stuck, _) = service(None, Duration::ZERO).await;
    let (fast, _) = service(Some((200, "198.51.100.7")), Duration::ZERO).await;
    let started = Instant::now();
    let ip = ask_all(&[&stuck, &fast], budget(5_000, 300)).await.unwrap();
    assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// Nothing within the whole budget is "no reply", with one request per service.
#[tokio::test]
async fn silence_for_the_whole_budget_is_no_reply() {
    let (a, hits_a) = service(None, Duration::ZERO).await;
    let (b, hits_b) = service(None, Duration::ZERO).await;
    let started = Instant::now();
    let err = ask_all(&[&a, &b], budget(800, 200)).await.unwrap_err();
    assert_eq!(err.user_msg().key, "tunnel.runtime.egressUnknown");
    assert_eq!(failure(&err), Some(EchoFailure::NoReply));
    assert!(started.elapsed() >= Duration::from_millis(800));
    let hits = hits_a.load(Ordering::SeqCst) + hits_b.load(Ordering::SeqCst);
    assert_eq!(hits, 2);
}

/// A route a provider's balancer picks for: its first `dead` connections land on a member
/// that never answers (the observatory has not judged it yet), later ones are answered.
async fn balanced(dead: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut n = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            n += 1;
            let live = n > dead;
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                if !live {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    return;
                }
                let reply = "HTTP/1.1 200 X
content-length: 11
connection: close

192.0.2.44
";
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    format!("http://127.0.0.1:{port}/")
}

/// Lab live-7 F1: both requests before the balancer settled went to a dead member; one more
/// at the settle point goes to a live one and proves the exit. Without a settle point the
/// same route stays silent.
#[tokio::test]
async fn a_balanced_route_is_asked_again_once_it_settled() {
    let route = balanced(2).await;
    let settled = Budget {
        settle: Some(Duration::from_millis(600)),
        ..budget(3_000, 200)
    };
    let started = Instant::now();
    let ip = ask_all(&[&route, &route], settled).await.unwrap();
    assert_eq!(ip, "192.0.2.44".parse::<IpAddr>().unwrap());
    assert!(started.elapsed() >= Duration::from_millis(600));
    let route = balanced(2).await;
    let err = ask_all(&[&route, &route], budget(1_200, 200))
        .await
        .unwrap_err();
    assert_eq!(failure(&err), Some(EchoFailure::NoReply));
}

/// A balanced route's budget leaves one full request after the settle point.
#[test]
fn a_balanced_budget_outlasts_its_settle_point() {
    assert_eq!(via_budget(None), EGRESS_VIA);
    let late = via_budget(Some(Duration::from_millis(10_500)));
    assert_eq!(late.total, Duration::from_millis(10_500) + AFTER_SETTLE);
    let early = via_budget(Some(Duration::from_millis(5_500)));
    assert_eq!(early.total, EGRESS_VIA.total);
}

/// Lab L11-3: a switch's echo through the core to a balanced slot that has not settled asks
/// one service, and again at the settle point, never before it: the first pick was silent,
/// the second request (no more) is answered once the balancer judged its members.
#[tokio::test]
async fn a_core_echo_asks_an_unsettled_balancer_again_at_its_settle_point() {
    let route = balanced(1).await;
    let (services, settled) = core_budget(ms(200), Some(ms(600)));
    assert_eq!(services, 1);
    let after = ms(600) + AFTER_SETTLE;
    assert_eq!((settled.hedge, settled.total), (after, after));
    let urls: [&str; 2] = [&route, &route];
    let started = Instant::now();
    let ip = ask_all(&urls[..services], settled).await.unwrap();
    assert_eq!(ip, "192.0.2.44".parse::<IpAddr>().unwrap());
    assert!(started.elapsed() >= ms(600));
    // Settled (or no balancer): both services within `limit` each, as before.
    let (services, plain) = core_budget(ms(2_000), Some(Duration::ZERO));
    assert_eq!((services, plain), (ECHO_URLS.len(), budget(4_000, 2_000)));
    assert_eq!(
        core_budget(ms(2_000), None),
        (ECHO_URLS.len(), budget(4_000, 2_000))
    );
}

/// A failed first request of an unsettled balanced slot starts nothing before the settle
/// point: two requests in all.
#[tokio::test]
async fn an_unsettled_core_echo_makes_two_requests_at_most() {
    let (refused, hits) = service(Some((200, "not an address")), Duration::ZERO).await;
    let (services, settled) = core_budget(ms(100), Some(ms(300)));
    let urls: [&str; 2] = [&refused, &refused];
    let err = ask_all(&urls[..services], settled).await.unwrap_err();
    assert_eq!(failure(&err), Some(EchoFailure::NoAddress));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Answers without an address end the proof at once, as "no address" (the route carries
/// traffic).
#[tokio::test]
async fn answers_without_an_address_end_it_at_once() {
    let (err500, _) = service(Some((500, "oops")), Duration::ZERO).await;
    let (page, _) = service(Some((200, "<html>not an address</html>")), Duration::ZERO).await;
    let started = Instant::now();
    let err = ask_all(&[&err500, &page], budget(10_000, 5_000))
        .await
        .unwrap_err();
    assert_eq!(failure(&err), Some(EchoFailure::NoAddress));
    assert!(started.elapsed() < Duration::from_secs(5), "not the hedge");
}

/// An echo service may pad a valid address. Do not spend the proof
/// budget buffering arbitrary pages, or mistake a large reply for silence.
#[tokio::test]
async fn a_large_echo_is_an_answer_but_not_an_exit_address() {
    let padded = format!("{:<4097}", "198.51.100.8");
    let (large, hits) = service(Some((200, &padded)), Duration::ZERO).await;
    let err = ask_all(&[&large], budget(5_000, 2_500)).await.unwrap_err();
    assert_eq!(failure(&err), Some(EchoFailure::NoAddress));
    let (normal, ok) = service(Some((200, "203.0.113.8\n")), Duration::ZERO).await;
    let ip = ask_all(&[&large, &normal], budget(5_000, 2_500))
        .await
        .unwrap();
    assert_eq!(ip, IpAddr::from([203, 0, 113, 8]));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(ok.load(Ordering::SeqCst), 1);
    let (edge, _) = service(Some((200, &padded[..4096])), Duration::ZERO).await;
    let ip = ask_all(&[&edge], budget(5_000, 2_500)).await.unwrap();
    assert_eq!(ip, IpAddr::from([198, 51, 100, 8]));
}

/// A gate that takes `wait` before it admits, or refuses (the budget's "retry in N s").
struct SlowGate {
    wait: Duration,
    refuse: bool,
}

#[async_trait]
impl HandshakeGate for SlowGate {
    async fn admit(&self, _server: &Profile, _cancel: &CancellationToken) -> AppResult<()> {
        tokio::time::sleep(self.wait).await;
        if self.refuse {
            let msg = Msg::new("probes.discipline.deferred");
            return Err(AppError::msg(ErrorKind::Conflict, msg));
        }
        Ok(())
    }
    fn wait_now(&self, _server: &Profile) -> Duration {
        self.wait
    }
}

/// Review live2-a1: a handshake slot that comes later than the whole proof budget is no
/// silent server: the request goes out once admitted and its answer counts; a refused slot
/// is the budget's own answer, never `egressUnknown` (so never exitSilent or a quiet window).
#[tokio::test]
async fn a_budget_wait_is_not_a_silent_server() {
    let (url, hits) = service(Some((200, "198.51.100.9")), Duration::ZERO).await;
    let link = "trojan://fake-pass@203.0.113.30:443?sni=gate.example.net#Gate";
    let server = vpnte_profiles::uri::parse_uri(link).expect("fake key parses");
    let token = CancellationToken::new();
    let slow = SlowGate {
        wait: Duration::from_millis(400),
        refuse: false,
    };
    let admit = Some((&slow as &dyn HandshakeGate, &server));
    let ip = echo(&Route::Direct, &[&url], budget(200, 100), admit, &token).await;
    assert_eq!(ip.unwrap(), IpAddr::from([198, 51, 100, 9]));
    let refused = SlowGate {
        wait: Duration::from_millis(50),
        refuse: true,
    };
    let admit = Some((&refused as &dyn HandshakeGate, &server));
    let err = echo(&Route::Direct, &[&url], budget(200, 100), admit, &token)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Conflict);
    assert_eq!(failure(&err), None);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "a refused slot dials nothing"
    );
}
