//! AT-06-003: actual application sampler, rule document, history service and
//! /connections clients. No system adapter, credential or external host.
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use uuid::Uuid;
use vpnte_engine::routing::domain::{DomainAction, DomainPattern};
use vpnte_engine::routing::hits::rule_set_digest;
use vpnte_forensics::connections::{ClashSnapshot, parse_snapshot};
use vpnte_forensics::domains::DomainsDoc;
use vpnte_tunnel::api::{ProxyEndpoint, SessionEndpoints};

use super::*;
use crate::api_settings::test_support::TempDir;

const WAIT: Duration = Duration::from_secs(8);
const MATCHED: &str = r#"{"downloadTotal":300,"uploadTotal":70,"connections":[
    {"id":"first-private","rule":"test-private","metadata":{"host":"www.fixture.test"},"download":30,"chains":["proxy-out"]},
    {"id":"first-private","rule":"test-private","metadata":{"host":"www.fixture.test"},"download":30,"chains":["proxy-out"]},
    {"id":"direct-private","rule":"test-private","metadata":{"host":"fixture.test"},"chains":["direct-out"]},
    {"id":"final-private","rule":"final","metadata":{"host":"fixture.test"},"chains":["proxy-out"]}
]}"#;

fn setup(dir: &TempDir) -> (Arc<Store<RulesDoc>>, Uuid, RuleSetProof) {
    let store = Arc::new(Store::<RulesDoc>::open(&dir.0));
    let id = store
        .update(|d| {
            d.add_domain_rule(
                DomainPattern::parse("fixture.test").unwrap(),
                DomainAction::Vpn,
            )
        })
        .unwrap()
        .unwrap();
    let proof = RuleSetProof(store.read(|d| rule_set_digest(&d.domain_rules)).unwrap());
    (store, id, proof)
}

fn live(port: u16, proof: RuleSetProof) -> TunStatus {
    TunStatus {
        running: true,
        started_at: Some(1000),
        domain_rules: Some(proof),
        session: Some(SessionEndpoints {
            clash_port: port,
            clash_secret: "00112233445566778899aabbccddeeff".into(),
            direct: ProxyEndpoint {
                port: 1,
                user: String::new(),
                pass: String::new(),
            },
            probe: None,
            tun_luid: None,
            tun_alias: None,
            proxy_port: None,
            logs: Vec::new(),
        }),
        ..TunStatus::default()
    }
}

fn matched() -> ClashSnapshot {
    parse_snapshot(MATCHED.as_bytes()).unwrap()
}

#[test]
fn meter_only_resets_the_counter_that_fell_and_does_not_wrap() {
    let mut m = Meter::new(1_000);
    m.tick(1_000, Some((5_000, 200)), String::new());
    let partial = m.tick(2_000, Some((100, 210)), String::new());
    assert_eq!((partial.session_down, partial.session_up), (5_100, 210));
    assert_eq!((partial.down_bps, partial.up_bps), (0.0, 10.0));
    let next = m.tick(3_000, Some((120, 3)), String::new());
    assert_eq!((next.session_down, next.session_up), (5_120, 213));
    assert_eq!((next.down_bps, next.up_bps), (20.0, 0.0));
    m.new_run();
    m.tick(i64::MIN, Some((1, 1)), String::new());
    let high = m.tick(i64::MAX, Some((u64::MAX, u64::MAX)), String::new());
    assert_eq!((high.session_down, high.session_up), (u64::MAX, u64::MAX));
    assert!(high.down_bps.is_finite() && high.up_bps.is_finite());
    m.new_run();
    let later = m.tick(1, Some((99, 33)), String::new());
    assert_eq!((later.session_down, later.session_up), (u64::MAX, u64::MAX));
}

#[test]
fn same_controller_switch_does_not_bill_the_old_logical_session_again() {
    let proof = RuleSetProof([3; 32]);
    let status = live(5000, proof);
    let active = Sampling {
        last: Some((Run::current(&status).unwrap(), (500, 100))),
        ..Sampling::default()
    };
    let mut same = active.seed(2_000, &status);
    same.tick(2_000, None, String::new());
    let first = same.tick(3_000, Some((525, 110)), String::new());
    assert_eq!((first.session_down, first.session_up), (25, 10));
    assert_eq!((first.down_bps, first.up_bps), (0.0, 0.0));
    let mut other = active.seed(2_000, &live(5001, proof));
    let fresh = other.tick(2_000, Some((525, 110)), String::new());
    assert_eq!((fresh.session_down, fresh.session_up), (525, 110));
}

#[tokio::test]
async fn proof_gates_rule_hits_and_edited_rules_do_not_inherit_pending_hits() {
    let dir = TempDir::new("hits-stale");
    let (store, id, proof) = setup(&dir);
    let hits = RuleHits::new(store.clone());
    let (tx, rx) = watch::channel(live(20, proof));
    let current = Run::current(&tx.borrow()).unwrap();
    let mut missing = current.clone();
    missing.proof = None;
    assert!(hits.hook(missing, rx.clone()).is_none());
    let mut other = current.clone();
    other.proof = Some(RuleSetProof([0; 32]));
    assert!(hits.hook(other, rx.clone()).is_none());
    let hook = hits.hook(current.clone(), rx.clone()).unwrap();
    tx.send_modify(|s| s.running = false);
    hook(&matched());
    tx.send_replace(live(21, proof));
    hook(&matched());
    assert!(!hits.pending());
    tx.send_replace(live(20, proof));
    hook(&matched());
    assert!(hits.pending());
    store
        .update(|d| d.domain_rules[0].action = DomainAction::Direct)
        .unwrap();
    hits.flush().await.unwrap();
    assert_eq!(store.read(|d| d.hit_count(id)), 0);
    assert!(!hits.pending());
    assert!(hits.hook(current, rx).is_none());
}

#[tokio::test]
async fn failed_hit_write_is_retried_exactly_once_and_keeps_raw_flows_out_of_rules() {
    let dir = TempDir::new("hits-retry");
    let (store, id, proof) = setup(&dir);
    let hits = RuleHits::new(store.clone());
    let (tx, rx) = watch::channel(live(22, proof));
    let hook = hits.hook(Run::current(&tx.borrow()).unwrap(), rx).unwrap();
    hook(&matched());
    hook(&matched());
    let saved = dir.0.join("saved.rules");
    std::fs::rename(store.path(), &saved).unwrap();
    std::fs::create_dir(store.path()).unwrap();
    hits.flush()
        .await
        .expect_err("ordinary document cannot replace a directory");
    assert!(hits.pending());
    assert_eq!(store.read(|d| d.hit_count(id)), 0);
    std::fs::remove_dir(store.path()).unwrap();
    std::fs::rename(&saved, store.path()).unwrap();
    let (a, b) = tokio::join!(hits.flush(), hits.flush());
    a.unwrap();
    b.unwrap();
    assert!(!hits.pending());
    assert_eq!(Store::<RulesDoc>::open(&dir.0).read(|d| d.hit_count(id)), 1);
    let text = std::fs::read_to_string(store.path()).unwrap();
    for needle in ["-private", "www.fixture.test", "0011223344556677"] {
        assert!(!text.contains(needle));
    }
    hook(&ClashSnapshot::default());
    hook(&matched());
    hits.flush().await.unwrap();
    assert_eq!(store.read(|d| d.hit_count(id)), 2);
}

struct Fixture {
    port: u16,
    release: CancellationToken,
    observed: watch::Receiver<usize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.release.cancel();
        self.task.abort();
    }
}

async fn fixture(body: &'static str) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let release = CancellationToken::new();
    let hold = release.clone();
    let (tx, observed) = watch::channel(0);
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            let wait = hold.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut size = 0;
                while size < buf.len() && !buf[..size].ends_with(b"\r\n\r\n") {
                    let Ok(n) = stream.read(&mut buf[size..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    size += n;
                }
                let head = String::from_utf8_lossy(&buf[..size]).to_ascii_lowercase();
                if !head.starts_with("get /connections ")
                    || !head.contains("authorization: bearer 00112233445566778899aabbccddeeff\r\n")
                {
                    return;
                }
                tx.send_modify(|n| *n += 1);
                wait.cancelled().await;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    Fixture {
        port,
        release,
        observed,
        task,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_sampler_replaces_a_stalled_controller_without_replaying_old_totals_or_hits() {
    let dir = TempDir::new("hits-sampler");
    let (store, id, proof) = setup(&dir);
    let hits = RuleHits::new(store.clone());
    let history = Arc::new(HistoryService::open(
        Arc::new(Store::<DomainsDoc>::open(&dir.0)),
        None,
    ));
    let mut old=fixture(r#"{"downloadTotal":9000,"uploadTotal":8000,"connections":[{"id":"old","rule":"old","metadata":{"host":"old.fixture.test"},"chains":["proxy-out"]}]}"#).await;
    let mut fresh = fixture(MATCHED).await;
    fresh.release.cancel();
    let (status, rx) = watch::channel(live(old.port, proof));
    let (out, mut stats) = watch::channel(TrafficStats::empty("", 0));
    let active = Arc::new(Mutex::new(Sampling::default()));
    let cancel = CancellationToken::new();
    active.lock().begin(cancel.clone());
    let handle = tokio::spawn(sample(
        out,
        rx,
        history.clone(),
        hits.clone(),
        active.clone(),
        cancel.clone(),
    ));
    timeout(WAIT, old.observed.wait_for(|count| *count >= 2))
        .await
        .unwrap()
        .unwrap();
    status.send_replace(live(fresh.port, proof));
    timeout(WAIT, fresh.observed.wait_for(|count| *count >= 2))
        .await
        .unwrap()
        .unwrap();
    timeout(
        WAIT,
        stats.wait_for(|s| s.session_down == 300 && s.session_up == 70),
    )
    .await
    .unwrap()
    .unwrap();
    old.release.cancel();
    timeout(WAIT, async {
        while !hits.pending() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Wait for another full history poll: repeated ids still count once.
    timeout(WAIT, fresh.observed.wait_for(|count| *count >= 5))
        .await
        .unwrap()
        .unwrap();
    cancel.cancel();
    active.lock().pause(&history);
    timeout(WAIT, handle).await.unwrap().unwrap();
    flush_domains(history.clone(), hits.clone()).await;
    assert_eq!(stats.borrow().session_down, 300);
    assert_eq!(store.read(|d| d.hit_count(id)), 1);
    assert!(
        history
            .list()
            .iter()
            .all(|d| d.domain != "old.fixture.test")
    );
    assert!(
        history
            .list()
            .iter()
            .any(|d| d.domain == "www.fixture.test")
    );
}
