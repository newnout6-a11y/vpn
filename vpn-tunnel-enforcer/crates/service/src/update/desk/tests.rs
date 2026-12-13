use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sha2::{Digest, Sha256};
use vpnte_update::download::{DownloadError, Verified, open_held};
use vpnte_update::feed::{Feed, verify};
use vpnte_update::net::Via;
use vpnte_update::policy::{SINGBOX, XRAY, bundled_version};
use vpnte_update::store::EngineStore;

use super::*;
use crate::update::testkit::{FolderChecks, TempDir, TestKey, engine, feed, service_entry};

const OWN: Version = Version(2, 0, 0);
const NEXT: Version = Version(2, 0, 1);
/// The engines' app range: this build and the next release alike.
const SERIES: &str = ">=2.0.0 <3.0.0";

/// The feed and the files, from memory (what a mirror would serve, signed or not), checked
/// against the size and SHA-256 asked for, as the real download does. A download whose URL
/// holds `pause` waits until the test lets it go; a cancelled one ends at once, as the real one.
#[derive(Default)]
struct Memory {
    feed: Mutex<Option<(Vec<u8>, String)>>,
    files: Mutex<HashMap<String, Vec<u8>>>,
    reads: AtomicUsize,
    /// Downloads that were not cancelled.
    downloads: AtomicUsize,
    pause: Mutex<Option<&'static str>>,
    reached: Notify,
    release: Notify,
}

#[async_trait]
impl Source for Memory {
    async fn feed(&self, keys: &[PublicKey], max_seq: u64) -> Result<Fetched, FetchError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let (bytes, sig) = self.feed.lock().clone().ok_or(FetchError::Unreachable)?;
        let feed = verify(&bytes, &sig, keys).map_err(FetchError::Refused)?;
        if feed.seq < max_seq {
            return Err(FetchError::Older);
        }
        let source = vpnte_update::fetch::Source {
            host: "memory".into(),
            via: Via::Direct,
        };
        let stale = false;
        Ok(Fetched {
            feed,
            bytes,
            sig,
            source,
            stale,
        })
    }

    async fn download(
        &self,
        wanted: &Wanted<'_>,
        dir: &Path,
        cancel: &CancellationToken,
    ) -> Result<Verified, DownloadError> {
        let url = wanted.urls.first().cloned().unwrap_or_default();
        let paused = *self.pause.lock();
        if paused.is_some_and(|p| url.contains(p)) {
            self.reached.notify_one();
            tokio::select! {
                () = cancel.cancelled() => {}
                () = self.release.notified() => {}
            }
        }
        if cancel.is_cancelled() {
            return Err(DownloadError::Cancelled);
        }
        self.downloads.fetch_add(1, Ordering::SeqCst);
        let body = self.files.lock().get(&url).cloned();
        let body = body.ok_or(DownloadError::Unreachable)?;
        if body.len() as u64 != wanted.size || hex::encode(Sha256::digest(&body)) != wanted.sha256 {
            return Err(DownloadError::Mismatch);
        }
        std::fs::create_dir_all(dir)?;
        let path = dir.join(wanted.name);
        std::fs::write(&path, body)?;
        let file = open_held(&path)?;
        Ok(Verified { path, file })
    }
}

struct Setup {
    _dir: TempDir,
    key: TestKey,
    memory: Arc<Memory>,
    updates: Arc<Updates>,
    status: watch::Sender<TunStatus>,
    events: broadcast::Sender<TunnelEvent>,
    holds: watch::Sender<bool>,
    always: Arc<AtomicBool>,
    restarted: Arc<AtomicBool>,
    files: SwapFiles,
    engines: Arc<ServiceEngines>,
    in_flight: InFlight,
}

fn setup(with_keys: bool) -> Setup {
    setup_probing(with_keys, |_| Ok(()))
}

/// `probe`: whether a staged exe starts here.
fn setup_probing(with_keys: bool, probe: fn(&Path) -> std::io::Result<()>) -> Setup {
    let dir = TempDir::new("desk");
    let install = dir.path().join("install");
    std::fs::create_dir_all(install.join("update")).expect("install");
    std::fs::write(install.join("vpnte-service.exe"), b"running exe").expect("exe");
    let key = TestKey::new();
    let keys = if with_keys { key.keys() } else { &[] };
    let store = EngineStore::with_keys(install.join("engines"), install.clone(), keys);
    let engines = ServiceEngines::with(&install, store, Arc::new(FolderChecks), |_| None);
    let engines = Arc::new(engines);
    let memory = Arc::new(Memory::default());
    let status = watch::Sender::new(TunStatus::default());
    let holds = watch::Sender::new(false);
    let events = broadcast::Sender::new(16);
    let always = Arc::new(AtomicBool::new(false));
    let restarted = Arc::new(AtomicBool::new(false));
    let (blocks, flag) = (always.clone(), restarted.clone());
    let files = SwapFiles::unvetted(&install.join("vpnte-service.exe"));
    let in_flight = InFlight::default();
    let updates = Updates::new(UpdatesDeps {
        own: OWN,
        keys,
        source: memory.clone(),
        engines: engines.clone(),
        files: files.clone(),
        record: dir.path().join("update.json"),
        status: status.subscribe(),
        events: events.subscribe(),
        holds: holds.subscribe(),
        always: Arc::new(move || blocks.load(Ordering::SeqCst)),
        in_flight: in_flight.clone(),
        probe,
        restart: Arc::new(move || flag.store(true, Ordering::SeqCst)),
        stop: CancellationToken::new(),
    });
    Setup {
        _dir: dir,
        key,
        memory,
        updates,
        status,
        events,
        holds,
        always,
        restarted,
        files,
        engines,
        in_flight,
    }
}

/// The judge of an asker whose session it never is (or always is).
fn own(mine: bool) -> OwnSession {
    Arc::new(move || mine)
}

impl Setup {
    /// Publishes `feed` signed with the test key, `exe` at its service entry's URL and the
    /// archives of its engines.
    fn publish(&self, feed: &Feed, exe: &[u8]) {
        let bytes = serde_json::to_vec(feed).expect("json");
        *self.memory.feed.lock() = Some((bytes.clone(), self.key.sign(&bytes)));
        let mut files = self.memory.files.lock();
        if let Some(entry) = &feed.service {
            files.insert(entry.urls[0].clone(), exe.to_vec());
        }
        for e in &feed.engines {
            files.insert(e.archive.url.clone(), engine(&e.id, e.version, SERIES).1);
        }
    }

    /// A release feed: the service entry `service` and the bundled engines meant for `app`.
    fn release(&self, seq: u64, service: Option<(Version, &[u8])>, app: &str) -> Feed {
        let mut feed = feed(seq, service.map(|(v, exe)| service_entry(v, exe)));
        for id in [SINGBOX, XRAY] {
            let version = bundled_version(id).expect("bundled");
            feed.engines.push(engine(id, version, app).0);
        }
        feed
    }

    /// The next release (2.0.1, engines of this series) published with `exe` as its service.
    fn publish_next(&self, seq: u64, exe: &[u8]) {
        self.publish(&self.release(seq, Some((NEXT, exe)), SERIES), exe);
    }

    async fn ask(&self, ask: UpdateAsk, mine: bool) -> ServiceUpdateWire {
        self.updates.answer(ask, own(mine)).await
    }

    fn exe(&self) -> Vec<u8> {
        std::fs::read(&self.files.exe).expect("exe")
    }

    fn restarted(&self) -> bool {
        self.restarted.load(Ordering::SeqCst)
    }

    /// A TUN session runs (or no longer does).
    fn tunnel(&self, on: bool) {
        self.status.send_modify(|st| {
            st.running = on;
            st.capture = on.then_some(CaptureKind::Tun);
        });
    }

    /// The state once the check a `Take` started has ended (within 5 s).
    async fn settled(&self) -> ServiceUpdateWire {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let state = self.ask(UpdateAsk::State, false).await;
            if state.phase != UpdatePhase::Working || Instant::now() > deadline {
                return state;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits up to 2 s for `done`.
    async fn until(&self, done: impl Fn(&Self) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !done(self) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        done(self)
    }
}

fn take(version: Version) -> UpdateAsk {
    UpdateAsk::Take {
        version: version.to_string(),
    }
}

fn phase(state: &ServiceUpdateWire) -> (UpdatePhase, Option<&str>) {
    (state.phase, state.target.as_deref())
}

/// A→B is live and counted, and the app can already ask for C.
fn on_trial() -> Setup {
    let s = setup(true);
    let staged = s.files.staged(OWN);
    std::fs::write(&staged, b"trial exe").unwrap();
    swap::swap_in(&s.files, &staged, Version(1, 9, 9), OWN).unwrap();
    assert_eq!(
        swap::at_start(&s.files, OWN).unwrap(),
        swap::AtStart::Trial(1)
    );
    s.updates.begin_trial(1);
    s
}

#[tokio::test(start_paused = true)]
async fn another_ask_waits_for_the_running_trial_and_rechecks_the_session() {
    let s = on_trial();
    s.publish_next(9, b"next exe");
    for version in [Version(2, 0, 2), NEXT, NEXT] {
        assert_eq!(
            s.ask(take(version), false).await.phase,
            UpdatePhase::Working
        );
    }
    tokio::task::yield_now().await;
    let tick = Duration::from_secs(1);
    tokio::time::advance(swap::TRIAL_RUN - tick).await;
    tokio::task::yield_now().await;
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
    assert_eq!(s.exe(), b"trial exe");
    assert_eq!(swap::marker(&s.files).unwrap().to, OWN);
    s.tunnel(true);
    tokio::time::advance(tick).await;
    assert_eq!(
        phase(&s.settled().await),
        (UpdatePhase::Waiting, Some("2.0.1"))
    );
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1);
    assert_eq!(s.exe(), b"trial exe");
    assert!(swap::marker(&s.files).is_none());
    assert!(!s.restarted());
}

#[tokio::test(start_paused = true)]
async fn a_rollback_during_the_trial_drops_the_deferred_ask() {
    let s = on_trial();
    assert_eq!(s.ask(take(NEXT), false).await.phase, UpdatePhase::Working);
    assert_eq!(s.ask(take(OWN), false).await.phase, UpdatePhase::Idle);
    tokio::time::sleep(swap::TRIAL_RUN + Duration::from_secs(1)).await;
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
    assert!(swap::marker(&s.files).is_none());
    assert_eq!(s.exe(), b"trial exe");
    assert!(!s.restarted());
}

#[tokio::test(start_paused = true)]
async fn stopping_during_the_trial_keeps_the_receipt_and_drops_the_ask() {
    let s = on_trial();
    s.ask(take(NEXT), false).await;
    s.updates.deps.stop.cancel();
    tokio::time::sleep(swap::TRIAL_RUN + Duration::from_secs(1)).await;
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
    assert_eq!(swap::marker(&s.files).unwrap().starts, 1);
    assert_eq!(s.exe(), b"trial exe");
    assert!(!s.restarted());
}

#[tokio::test(start_paused = true)]
async fn failure_to_settle_never_starts_the_deferred_request() {
    let s = on_trial();
    s.ask(take(NEXT), false).await;
    // A different start now owns this marker, so the old timer must let go.
    assert_eq!(
        swap::at_start(&s.files, OWN).unwrap(),
        swap::AtStart::Trial(2)
    );
    tokio::time::sleep(swap::TRIAL_RUN + Duration::from_secs(1)).await;
    assert_eq!(
        s.ask(UpdateAsk::State, false).await.phase,
        UpdatePhase::Failed
    );
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
    assert_eq!(swap::marker(&s.files).unwrap().starts, 2);
    assert!(!s.restarted());
}

/// Point 5: the app's `Take` of the next release, with no session in the way: the answer comes
/// at once (a check runs), the release's engines go in first, then the service stages the
/// listed exe, swaps it in and restarts after a grace for the answers.
#[tokio::test]
async fn a_take_swaps_the_release_in_and_restarts() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    let passed_over = s.files.staging.join("vpnte-service-2.0.0.exe");
    std::fs::write(&passed_over, b"an older staged exe").expect("stale");
    let first = s.ask(take(NEXT), false).await;
    assert_eq!(
        (first.version.as_str(), first.phase),
        ("2.0.0", UpdatePhase::Working)
    );
    let answer = s.settled().await;
    assert_eq!(phase(&answer), (UpdatePhase::Restarting, Some("2.0.1")));
    assert!(answer.checked_at.is_some());
    for id in [SINGBOX, XRAY] {
        assert_eq!(s.engines.current(id), bundled_version(id), "{id} first");
    }
    assert!(!passed_over.exists(), "only the staged release stays");
    assert_eq!(s.exe(), b"next exe");
    assert_eq!(
        swap::marker(&s.files).map(|m| (m.from, m.to)),
        Some((OWN, NEXT))
    );
    assert!(!s.restarted(), "the answers go out first");
    tokio::time::sleep(ANSWER_GRACE + Duration::from_millis(300)).await;
    assert!(s.restarted());
}

/// D-S10: another user's session runs: the release is staged, not swapped; it goes in once the
/// session ended and its filters are gone.
#[tokio::test]
async fn another_users_session_waits_for_idle() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    s.holds.send_replace(true);
    let watcher = tokio::spawn(s.updates.clone().run());
    s.ask(take(NEXT), false).await;
    let answer = s.settled().await;
    assert_eq!(phase(&answer), (UpdatePhase::Waiting, Some("2.0.1")));
    assert_eq!(s.exe(), b"running exe");
    s.tunnel(false);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(s.exe(), b"running exe", "the filters are still held");
    s.holds.send_replace(false);
    tokio::time::timeout(Duration::from_secs(2), watcher)
        .await
        .expect("swapped")
        .expect("task");
    assert_eq!(s.exe(), b"next exe");
}

/// svcupd-a1: another user's session crashed (or paused) and its kill switch still blocks: the
/// runtime reads idle, the held filters do not. A Take never restarts over that block.
#[tokio::test]
async fn held_filters_of_another_session_keep_the_service() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    s.holds.send_replace(true);
    s.ask(take(NEXT), false).await;
    assert_eq!(
        phase(&s.settled().await),
        (UpdatePhase::Waiting, Some("2.0.1"))
    );
    // The engine crashed: the status reads idle, the block is held.
    s.tunnel(false);
    s.ask(take(NEXT), false).await;
    assert_eq!(
        phase(&s.settled().await),
        (UpdatePhase::Waiting, Some("2.0.1"))
    );
    tokio::time::sleep(ANSWER_GRACE + Duration::from_millis(200)).await;
    assert_eq!(s.exe(), b"running exe");
    assert!(!s.restarted());
    // The asker's own held session may go: its app runs the installer next anyway.
    s.ask(take(NEXT), true).await;
    assert!(s.until(|s| s.exe() == b"next exe").await);
}

/// svcupd-a2: the ask is judged again right before the swap. A session another user starts
/// while the release downloads keeps the service; the release waits for idle.
#[tokio::test]
async fn a_session_that_starts_during_the_download_keeps_the_service() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    *s.memory.pause.lock() = Some("vpnte-service-");
    s.ask(take(NEXT), false).await;
    tokio::time::timeout(Duration::from_secs(5), s.memory.reached.notified())
        .await
        .expect("downloading");
    s.tunnel(true);
    s.memory.release.notify_one();
    assert_eq!(
        phase(&s.settled().await),
        (UpdatePhase::Waiting, Some("2.0.1"))
    );
    tokio::time::sleep(ANSWER_GRACE + Duration::from_millis(200)).await;
    assert_eq!(s.exe(), b"running exe");
    assert!(!s.restarted());
}

/// svcupd-a11: after the swap the restart waits while a start that came in meanwhile is in
/// flight or its session runs; the new exe is in place and goes in once it ended.
#[tokio::test]
async fn a_start_within_the_grace_keeps_the_service_until_it_ends() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    let _runs = tokio::spawn(s.updates.clone().run());
    tokio::time::sleep(Duration::from_millis(20)).await;
    s.ask(take(NEXT), false).await;
    assert_eq!(phase(&s.settled().await).0, UpdatePhase::Restarting);
    s.events
        .send(TunnelEvent::StartBegan { generation: 1 })
        .expect("sent");
    tokio::time::sleep(ANSWER_GRACE + Duration::from_millis(300)).await;
    assert!(!s.restarted(), "a start is in flight");
    s.tunnel(true);
    s.events
        .send(TunnelEvent::StartFinished {
            generation: 1,
            ok: true,
        })
        .expect("sent");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!s.restarted(), "its session runs");
    s.tunnel(false);
    assert!(s.until(Setup::restarted).await, "restarted once it ended");
}

/// svcupd-a12: a recent check stands in for a second ask; it settles from what is staged, so a
/// release that waited for another user's session goes in once that session ended, also when
/// the session ended while the second ask was being answered.
#[tokio::test]
async fn a_stand_in_check_lets_the_staged_release_go_in() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    let _runs = tokio::spawn(s.updates.clone().run());
    s.ask(take(NEXT), false).await;
    assert_eq!(phase(&s.settled().await).0, UpdatePhase::Waiting);
    let job = s.updates.job.lock().await;
    s.ask(take(NEXT), false).await;
    s.tunnel(false);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(s.exe(), b"running exe", "the second ask's check is pending");
    drop(job);
    assert!(s.until(|s| s.exe() == b"next exe").await);
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1, "one feed read");
}

/// Bytes that are not the listed ones never go in, an older or equal release is never taken,
/// and a feed under another key is refused: the exe stays and nothing restarts. A check that
/// could not do its part never reads as "up to date" (svcupd-a10).
#[tokio::test]
async fn only_a_verified_newer_release_is_taken() {
    let tampered = setup(true);
    let mut listed = tampered.release(9, Some((NEXT, b"next exe")), SERIES);
    tampered.publish(&listed, b"tampered");
    tampered.ask(take(NEXT), false).await;
    assert_eq!(tampered.settled().await.phase, UpdatePhase::Failed);
    let no_engine = setup(true);
    listed.engines[0].archive.sha256 = "00".repeat(32);
    no_engine.publish(&listed, b"next exe");
    no_engine.ask(take(NEXT), false).await;
    assert_eq!(no_engine.settled().await.phase, UpdatePhase::Failed);
    let same = setup(true);
    same.publish(&same.release(10, Some((OWN, b"same")), SERIES), b"same");
    assert_eq!(
        same.ask(take(OWN), false).await.phase,
        UpdatePhase::Idle,
        "nothing to do"
    );
    assert_eq!(same.memory.reads.load(Ordering::SeqCst), 0);
    let foreign = setup(true);
    let bytes =
        serde_json::to_vec(&foreign.release(11, Some((NEXT, b"next exe")), SERIES)).expect("json");
    *foreign.memory.feed.lock() = Some((bytes.clone(), TestKey::new().sign(&bytes)));
    foreign.ask(take(NEXT), false).await;
    assert_eq!(foreign.settled().await.phase, UpdatePhase::Failed);
    // Asked again within a minute: the failed check stands in, reported as it ended.
    foreign.ask(take(NEXT), false).await;
    assert_eq!(foreign.settled().await.phase, UpdatePhase::Failed);
    assert_eq!(foreign.memory.reads.load(Ordering::SeqCst), 1);
    tokio::time::sleep(ANSWER_GRACE + Duration::from_millis(300)).await;
    for s in [&tampered, &no_engine, &same, &foreign] {
        assert_eq!(s.exe(), b"running exe");
        assert!(!s.restarted());
    }
}

/// Many asks at once read the feed once; a feed older than the one accepted is never used and
/// is no "up to date" either (svcupd-a10).
#[tokio::test]
async fn asks_share_one_check_and_an_older_feed_is_not_taken() {
    let s = setup(true);
    s.publish(&s.release(20, None, SERIES), b"");
    for _ in 0..5 {
        s.ask(take(NEXT), false).await;
    }
    assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1);
    s.publish_next(19, b"next exe");
    *s.updates.checked.lock() = None;
    assert!(!s.updates.clone().check(NEXT).await);
    assert_eq!(s.settled().await.phase, UpdatePhase::Failed);
    assert_eq!(s.exe(), b"running exe");
}

/// A result younger than RECENT may still have outlived its signed listing,
/// e.g. after a wall-clock correction. The mock mirrors verify the old signed
/// fixture but retain the fresh flag recorded at the time it was accepted.
async fn recheck_expired_listing(previous: Version) {
    let s = setup(true);
    s.tunnel(true);
    let earlier = (previous != NEXT).then_some((NEXT, b"previous exe".as_slice()));
    let mut listing = s.release(8, earlier, SERIES);
    listing.issued = "2001-02-03T00:00:00Z".to_owned();
    s.publish(&listing, b"previous exe");
    let old = s.memory.feed(s.updates.deps.keys, 0).await.unwrap();
    s.updates
        .record
        .lock()
        .accept(&s.updates.deps.record, listing.seq)
        .unwrap();
    *s.updates.checked.lock() = Some(Checked {
        at: Instant::now(),
        version: previous,
        ok: true,
        read: Read::Feed(Arc::new(old)),
    });
    s.publish_next(9, b"fresh exe");
    s.ask(take(NEXT), false).await;
    let answer = s.settled().await;
    assert_eq!(
        s.memory.reads.load(Ordering::SeqCst),
        2,
        "the explicit Take must reread the expired listing"
    );
    assert_eq!(phase(&answer), (UpdatePhase::Waiting, Some("2.0.1")));
    assert_eq!(
        crate::update::accepted_seq(&s.updates.deps.record).unwrap(),
        9
    );
    assert_eq!(std::fs::read(s.files.staged(NEXT)).unwrap(), b"fresh exe");
    assert_eq!(s.exe(), b"running exe");
    assert!(!s.restarted());
}

#[tokio::test]
async fn a_repeat_take_cannot_reuse_an_expired_success() {
    recheck_expired_listing(NEXT).await;
}

#[tokio::test]
async fn a_different_take_cannot_reuse_an_expired_listing() {
    recheck_expired_listing(Version(2, 0, 2)).await;
}

/// A damaged update receipt cannot be a fresh installation. Recover immediately
/// on the next explicit ask, without changing the running tunnel or rebooting.
#[tokio::test]
async fn a_damaged_feed_receipt_is_retried_only_after_storage_recovers() {
    let s = setup(true);
    let record = &s.updates.deps.record;
    s.tunnel(true);
    s.publish_next(12, b"next exe");
    std::fs::write(record, b"{").unwrap();
    s.ask(take(NEXT), false).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Failed);
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read(record).unwrap(), b"{");
    assert!(s.updates.deps.status.borrow().running);
    std::fs::write(record, br#"{"maxSeq":11}"#).unwrap();
    s.ask(take(NEXT), false).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Waiting);
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1);
    assert_eq!(crate::update::accepted_seq(record).unwrap(), 12);
    assert_eq!(s.exe(), b"running exe");
    assert!(!s.restarted());
}

#[tokio::test]
async fn a_failed_feed_receipt_commit_neither_downloads_nor_latches_the_failure() {
    let s = setup(true);
    let record = &s.updates.deps.record;
    let blocker = record.with_extension("json.tmp");
    std::fs::create_dir(&blocker).unwrap();
    std::fs::write(record, br#"{"maxSeq":7}"#).unwrap();
    s.tunnel(true);
    s.publish_next(10, b"next exe");
    s.ask(take(NEXT), false).await;
    let failed = s.settled().await;
    assert_eq!(failed.phase, UpdatePhase::Failed);
    assert_eq!(failed.checked_at, None);
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1);
    assert_eq!(s.memory.downloads.load(Ordering::SeqCst), 0);
    assert_eq!(crate::update::accepted_seq(record).unwrap(), 7);
    assert!(!s.files.staged(NEXT).exists());
    std::fs::remove_dir(&blocker).unwrap();
    s.ask(take(NEXT), false).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Waiting);
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 2);
    assert_eq!(crate::update::accepted_seq(record).unwrap(), 10);
    assert_eq!(s.exe(), b"running exe");
}

#[tokio::test]
async fn a_staged_upgrade_needs_the_receipt_at_swap_time() {
    let s = setup(true);
    let record = &s.updates.deps.record;
    s.tunnel(true);
    s.publish_next(16, b"next exe");
    s.ask(take(NEXT), false).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Waiting);
    assert!(s.updates.ready().unwrap().is_some());
    let receipt = std::fs::read(record).unwrap();
    for invalid in [b"{}".as_slice(), br#"{"maxSeq":15}"#, br#"{"maxSeq":17}"#] {
        std::fs::write(record, invalid).unwrap();
        assert!(s.updates.ready().is_err());
        assert!(!s.updates.swap_now(None));
        assert_eq!(s.updates.phase(), UpdatePhase::Failed);
        assert_eq!(std::fs::read(record).unwrap(), invalid);
        assert!(s.files.staged(NEXT).exists(), "no premature cleanup");
        assert_eq!(s.exe(), b"running exe");
    }
    std::fs::write(record, receipt).unwrap();
    assert!(s.updates.ready().unwrap().is_some());
    assert!(!s.restarted());
}

/// svcupd-a3: a release staged from a feed the owner has since replaced by one that no longer
/// offers it is dropped, and never goes in.
#[tokio::test]
async fn a_withdrawn_release_never_goes_in() {
    let s = setup(true);
    s.publish_next(10, b"next exe");
    s.tunnel(true);
    s.ask(take(NEXT), false).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Waiting);
    s.publish(&s.release(11, None, SERIES), b"");
    *s.updates.checked.lock() = None;
    assert!(s.updates.clone().check(NEXT).await);
    assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
    assert!(!s.files.staged(NEXT).exists(), "dropped");
    s.tunnel(false);
    assert!(!s.updates.take_if_asked());
    assert_eq!(s.exe(), b"running exe");
}

/// Without update keys the service never reads a feed and says so.
#[tokio::test]
async fn without_keys_nothing_is_checked() {
    let s = setup(false);
    s.publish_next(9, b"next exe");
    let answer = s.ask(take(NEXT), false).await;
    assert_eq!(answer.phase, UpdatePhase::Off);
    s.updates.clone().run().await;
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
}

/// svcupd-b4: the service has no schedule of its own: a day and more after its start it has read
/// no feed and downloaded nothing (the user's update switches decide when the app asks).
#[tokio::test(start_paused = true)]
async fn nothing_is_checked_unless_an_app_asks() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    let _runs = tokio::spawn(s.updates.clone().run());
    tokio::time::sleep(Duration::from_secs(26 * 3600)).await;
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
    assert_eq!(s.exe(), b"running exe");
}

/// svcupd-a7: a rollback asks for an older release (ignored: its installer brings that service),
/// and a release the feed does not list as its service is not taken either: the installer of
/// the asked version would otherwise replace what the service took.
#[tokio::test]
async fn only_the_asked_release_is_taken() {
    let s = setup(true);
    s.publish(
        &s.release(9, Some((Version(2, 0, 2), b"later")), SERIES),
        b"later",
    );
    assert_eq!(
        s.ask(take(Version(1, 9, 0)), true).await.phase,
        UpdatePhase::Idle
    );
    assert_eq!(
        s.memory.reads.load(Ordering::SeqCst),
        0,
        "a rollback asks nothing"
    );
    s.ask(take(NEXT), true).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
    assert!(!s.files.staged(Version(2, 0, 2)).exists());
    assert_eq!(s.exe(), b"running exe");
}

/// svcupd-a6: the engines of a release for another minor series are not this build's to judge;
/// its installer brings it (nothing installed, nothing staged).
#[tokio::test]
async fn a_release_of_another_series_goes_through_its_installer() {
    let s = setup(true);
    let minor = Version(9, 1, 0);
    s.publish(
        &s.release(9, Some((minor, b"minor exe")), ">=9.1.0 <9.2.0"),
        b"minor exe",
    );
    s.ask(take(minor), true).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
    assert!(!s.files.staged(minor).exists());
    assert_eq!(s.engines.current(SINGBOX), None, "nothing installed");
    assert_eq!(s.exe(), b"running exe");
}

/// svcupd-b7: while the kill switch blocks the machine with no tunnel ("Always" without a
/// session, or a held block after a drop) the service makes no request past its own permit; with
/// a TUN session running it asks through it.
#[tokio::test]
async fn a_blocking_kill_switch_without_a_tunnel_keeps_the_service_quiet() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.always.store(true, Ordering::SeqCst);
    s.ask(take(NEXT), true).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
    let held = setup(true);
    held.publish_next(9, b"next exe");
    held.holds.send_replace(true);
    held.ask(take(NEXT), true).await;
    assert_eq!(held.settled().await.phase, UpdatePhase::Idle);
    for quiet in [&s, &held] {
        assert_eq!(quiet.memory.reads.load(Ordering::SeqCst), 0);
    }
    let tunnel = setup(true);
    tunnel.publish_next(9, b"next exe");
    tunnel.always.store(true, Ordering::SeqCst);
    tunnel.status.send_modify(|st| {
        st.running = true;
        st.capture = Some(CaptureKind::Tun);
    });
    tunnel.ask(take(NEXT), true).await;
    tunnel.settled().await;
    assert_eq!(tunnel.memory.reads.load(Ordering::SeqCst), 1);
}

/// svcupd-b3: a `Take` whose version does not parse is dropped before anything logs it.
#[tokio::test]
async fn a_take_without_a_valid_version_is_ignored() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    let forged = UpdateAsk::Take {
        version: format!("2.0.1\n{}", "x".repeat(16_000)),
    };
    assert_eq!(s.ask(forged, true).await.phase, UpdatePhase::Idle);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
}

/// svcupd-a9: a staged exe that does not start on this Windows is never swapped in, and never
/// taken again (its installer is the way).
#[tokio::test]
async fn a_release_that_does_not_start_here_is_never_taken() {
    let s = setup_probing(true, |_| Err(std::io::ErrorKind::NotFound.into()));
    s.publish_next(9, b"next exe");
    s.ask(take(NEXT), true).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Failed);
    assert!(swap::failed_before(&s.files, NEXT));
    *s.updates.checked.lock() = None;
    s.ask(take(NEXT), true).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
    assert_eq!(s.exe(), b"running exe");
    assert!(!s.restarted());
}

/// svcfix-a1: the staged release's engines are judged again right before the swap. Once Tunnel
/// mode no longer runs the engines the release was staged with (here: its record names other
/// versions, as after the engine trial went back from them), the release is dropped, not
/// swapped in.
#[tokio::test]
async fn a_release_whose_engines_went_back_is_never_swapped_in() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    let watcher = tokio::spawn(s.updates.clone().run());
    s.ask(take(NEXT), false).await;
    assert_eq!(phase(&s.settled().await).0, UpdatePhase::Waiting);
    let staged_with = [SINGBOX, XRAY].map(|id| {
        let v = bundled_version(id).expect("bundled");
        (id.to_owned(), Version(v.0, v.1, v.2 + 1))
    });
    let entry = service_entry(NEXT, b"next exe");
    swap::passed(&s.files, &entry, BTreeMap::from(staged_with)).expect("record");
    s.tunnel(false);
    assert!(s.until(|s| !s.files.staged(NEXT).exists()).await, "dropped");
    assert_eq!(
        s.ask(UpdateAsk::State, false).await.phase,
        UpdatePhase::Idle
    );
    assert_eq!(s.exe(), b"running exe");
    assert!(!s.restarted());
    watcher.abort();
}

/// svcfix-a2: a rollback's ask (the running version or older) of the user who asked for the
/// release drops it, so it never goes in by itself once the other session ended.
#[tokio::test]
async fn a_rollback_drops_the_staged_release() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    let _runs = tokio::spawn(s.updates.clone().run());
    s.ask(take(NEXT), false).await;
    assert_eq!(phase(&s.settled().await).0, UpdatePhase::Waiting);
    assert_eq!(s.ask(take(OWN), false).await.phase, UpdatePhase::Idle);
    assert!(!s.files.staged(NEXT).exists());
    s.tunnel(false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(s.exe(), b"running exe");
    // A rollback that comes while a check downloads drops what that check stages.
    *s.memory.pause.lock() = Some("vpnte-service-");
    s.tunnel(true);
    s.ask(take(NEXT), false).await;
    tokio::time::timeout(Duration::from_secs(5), s.memory.reached.notified())
        .await
        .expect("downloading");
    s.ask(take(OWN), false).await;
    s.memory.release.notify_one();
    assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
    assert!(!s.files.staged(NEXT).exists());
}

/// svcfix-a3 / b1: the tunnel drops mid-check and the kill switch keeps its block: the request
/// in flight ends at once and no other one starts (they would pass the block through the
/// service's own permit). The same when the session ends under "Always".
#[tokio::test]
async fn a_block_that_begins_mid_check_ends_its_requests() {
    for always in [false, true] {
        let s = setup(true);
        s.publish_next(9, b"next exe");
        s.always.store(always, Ordering::SeqCst);
        s.tunnel(true);
        *s.memory.pause.lock() = Some("vpnte-service-");
        s.ask(take(NEXT), true).await;
        tokio::time::timeout(Duration::from_secs(5), s.memory.reached.notified())
            .await
            .expect("downloading");
        let before = s.memory.downloads.load(Ordering::SeqCst);
        s.tunnel(false);
        s.holds.send_replace(!always);
        assert_eq!(
            s.settled().await.phase,
            UpdatePhase::Failed,
            "always: {always}"
        );
        assert_eq!(s.memory.downloads.load(Ordering::SeqCst), before);
        assert!(!s.files.staged(NEXT).exists());
        assert_eq!(s.exe(), b"running exe");
    }
}

/// svcfix-a4: a host call in flight (a start the host accepted, still applying its kill-switch
/// settings) holds the restart after a swap, and so does the moment after it ended; then the
/// service restarts.
#[tokio::test]
async fn a_start_the_host_accepted_holds_the_restart() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.ask(take(NEXT), false).await;
    assert_eq!(phase(&s.settled().await).0, UpdatePhase::Restarting);
    let call = s.in_flight.enter();
    tokio::time::sleep(ANSWER_GRACE + Duration::from_millis(300)).await;
    assert!(!s.restarted(), "a start is in flight");
    drop(call);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!s.restarted(), "its next step may follow");
    assert!(
        s.until(Setup::restarted).await,
        "restarted once all was quiet"
    );
}

/// svcfix-b2: a flood of asks for many releases leaves no backlog: one feed read (the feed it
/// read stands in for every other release), and the asked release still goes in from that feed.
#[tokio::test]
async fn a_flood_of_asks_reads_the_feed_once() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    for patch in 5..200 {
        s.ask(take(Version(3, 0, patch)), false).await;
    }
    assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
    assert!(!s.updates.queue.lock().running, "no check left behind");
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1);
    s.ask(take(NEXT), false).await;
    assert_eq!(
        phase(&s.settled().await),
        (UpdatePhase::Waiting, Some("2.0.1"))
    );
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1, "the feed it read");
}

/// svcfix-b3: another user's stale ask (an older release than the one staged) reads the feed
/// again but keeps the staged release the feed still lists; it goes in once idle, also after the
/// owner published a newer feed that lists the same exe.
#[tokio::test]
async fn a_stale_ask_keeps_the_staged_release() {
    let s = setup(true);
    let later = Version(2, 0, 2);
    let feed = |seq| s.release(seq, Some((later, b"later exe")), SERIES);
    s.publish(&feed(9), b"later exe");
    s.tunnel(true);
    let watcher = tokio::spawn(s.updates.clone().run());
    s.ask(take(later), false).await;
    assert_eq!(
        phase(&s.settled().await),
        (UpdatePhase::Waiting, Some("2.0.2"))
    );
    s.publish(&feed(10), b"later exe");
    *s.updates.checked.lock() = None;
    s.ask(take(NEXT), false).await;
    assert_eq!(
        phase(&s.settled().await),
        (UpdatePhase::Waiting, Some("2.0.2"))
    );
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 2);
    s.tunnel(false);
    tokio::time::timeout(Duration::from_secs(2), watcher)
        .await
        .expect("swapped")
        .expect("task");
    assert_eq!(s.exe(), b"later exe");
}

/// fixr3-a1: the stop came while a staged exe was being probed: the exe arrived, its feed and
/// the record of its probe did not. A check for another release drops it instead of writing the
/// newest feed next to it, and the next check of its release downloads and probes it again.
#[tokio::test]
async fn an_exe_whose_probe_never_finished_is_probed_again() {
    static PROBES: AtomicUsize = AtomicUsize::new(0);
    fn counted(_: &Path) -> std::io::Result<()> {
        PROBES.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    let s = setup_probing(true, counted);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    s.ask(take(NEXT), false).await;
    assert_eq!(phase(&s.settled().await).0, UpdatePhase::Waiting);
    swap::drop_staged(&s.files);
    std::fs::write(s.files.staged(NEXT), b"next exe").expect("left by the stop");
    *s.updates.checked.lock() = None;
    s.ask(take(Version(2, 0, 5)), false).await;
    assert_eq!(phase(&s.settled().await), (UpdatePhase::Idle, None));
    assert!(!s.files.staged(NEXT).exists(), "dropped, never re-keyed");
    assert!(!s.files.staging.join(FEED_FILE).exists());
    s.ask(take(NEXT), false).await;
    assert_eq!(
        phase(&s.settled().await),
        (UpdatePhase::Waiting, Some("2.0.1"))
    );
    assert_eq!(PROBES.load(Ordering::SeqCst), 2, "probed again first");
}

/// fixr3-a2: an engine-only feed (`xtask feed --base`: the same service, a newer sing-box) keeps
/// the staged release, judged by the engines it was staged with: a check for another release
/// and its own re-check whose new engine does not arrive leave it waiting; once the engine
/// arrives the release is judged with it, not downloaded again; it goes in once idle.
#[tokio::test]
async fn an_engine_only_feed_keeps_the_staged_release() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    let watcher = tokio::spawn(s.updates.clone().run());
    s.ask(take(NEXT), false).await;
    let waiting = (UpdatePhase::Waiting, Some("2.0.1"));
    assert_eq!(phase(&s.settled().await), waiting);
    let mut bumped = s.release(10, Some((NEXT, b"next exe")), SERIES);
    let v = bundled_version(SINGBOX).expect("bundled");
    let newer = Version(v.0, v.1, v.2 + 1);
    bumped.engines[0] = engine(SINGBOX, newer, SERIES).0;
    s.publish(&bumped, b"next exe");
    let archive = bumped.engines[0].archive.url.clone();
    let zipped = s.memory.files.lock().remove(&archive).expect("archive");
    for asked in [Version(2, 0, 5), NEXT] {
        *s.updates.checked.lock() = None;
        s.ask(take(asked), false).await;
        assert_eq!(phase(&s.settled().await), waiting, "asked {asked}");
    }
    s.memory.files.lock().insert(archive, zipped);
    let downloads = s.memory.downloads.load(Ordering::SeqCst);
    *s.updates.checked.lock() = None;
    s.ask(take(NEXT), false).await;
    assert_eq!(phase(&s.settled().await), waiting);
    assert_eq!(s.engines.current(SINGBOX), Some(newer));
    let fetched = s.memory.downloads.load(Ordering::SeqCst) - downloads;
    assert_eq!(fetched, 1, "the engine only");
    s.tunnel(false);
    tokio::time::timeout(Duration::from_secs(2), watcher)
        .await
        .expect("swapped")
        .expect("task");
    assert_eq!(s.exe(), b"next exe");
}

/// fixr3-a3: a rollback ask told apart from the user who asked for the staged release (here the
/// user of the session it waits for asks for the running version or older: a stale app, or a
/// forged ask) drops nothing; the asker's own rollback still does (svcfix-a2).
#[tokio::test]
async fn another_users_rollback_keeps_the_staged_release() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    s.ask(take(NEXT), false).await;
    let waiting = (UpdatePhase::Waiting, Some("2.0.1"));
    assert_eq!(phase(&s.settled().await), waiting);
    for stale in [OWN, Version(0, 0, 1)] {
        assert_eq!(phase(&s.ask(take(stale), true).await), waiting);
    }
    assert!(s.files.staged(NEXT).exists());
    assert_eq!(s.ask(take(OWN), false).await.phase, UpdatePhase::Idle);
    assert!(!s.files.staged(NEXT).exists(), "the asker's own rollback");
}

/// fixr3-b2: while the feed cannot be read, a flood of asks for ever other releases (each one
/// checked on its own worker turn) reads it once: the failed read stands in for every other
/// release within a minute.
#[tokio::test]
async fn a_flood_of_asks_while_the_feed_cannot_be_read_reads_it_once() {
    let s = setup(true);
    for patch in 5..100 {
        for version in [Version(3, 0, patch), Version(3, 0, 4)] {
            s.ask(take(version), false).await;
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(s.settled().await.phase, UpdatePhase::Failed);
    assert!(!s.updates.queue.lock().running, "no check left behind");
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1);
}

/// A policy-enforced skip is not a successful feed read. An explicit retry
/// after ordinary connectivity returns must check even the same release.
#[tokio::test]
async fn same_release_is_rechecked_after_a_temporary_block() {
    for always in [false, true] {
        let s = setup(true);
        s.publish_next(9, b"next exe");
        s.always.store(always, Ordering::SeqCst);
        s.holds.send_replace(!always);
        for _ in 0..2 {
            s.ask(take(NEXT), false).await;
            assert_eq!(s.settled().await.phase, UpdatePhase::Idle);
        }
        assert_eq!(s.memory.reads.load(Ordering::SeqCst), 0);
        s.holds.send_replace(false);
        s.tunnel(true);
        s.ask(take(NEXT), false).await;
        assert_eq!(s.settled().await.phase, UpdatePhase::Waiting);
        assert_eq!(s.memory.reads.load(Ordering::SeqCst), 1);
        assert_eq!(s.exe(), b"running exe");
    }
}

/// A cancelled download is different from a genuine failed mirror check.
/// Reusing the last failure for a minute must not hide an ordinary retry.
#[tokio::test]
async fn same_release_is_rechecked_after_a_policy_interrupted_download() {
    let s = setup(true);
    s.publish_next(9, b"next exe");
    s.tunnel(true);
    *s.memory.pause.lock() = Some("vpnte-service-");
    s.ask(take(NEXT), false).await;
    tokio::time::timeout(Duration::from_secs(5), s.memory.reached.notified())
        .await
        .expect("downloading");
    s.holds.send_replace(true);
    s.tunnel(false);
    assert_eq!(s.settled().await.phase, UpdatePhase::Failed);
    assert!(!s.files.staged(NEXT).exists());
    *s.memory.pause.lock() = None;
    s.tunnel(true);
    s.holds.send_replace(false);
    s.ask(take(NEXT), false).await;
    assert_eq!(s.settled().await.phase, UpdatePhase::Waiting);
    assert_eq!(s.memory.reads.load(Ordering::SeqCst), 2);
    assert_eq!(s.exe(), b"running exe");
}
