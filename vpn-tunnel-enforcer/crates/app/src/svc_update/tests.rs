use std::path::PathBuf;

use serde_json::json;
use vpnte_tunnel::api::{ProxyEndpoint, SessionEndpoints, TunStatus};
use vpnte_update::feed::Feed;
use vpnte_update::net::Via;
use vpnte_update::store::EngineStore;
use vpnte_update::version::Version;

use super::doc::{Found, LastCheck, UpdatesDoc};
use super::view::{app_offer, engine_offers, rollback};
use super::ways::ways;

/// A feed with app `app` (severity, `warn_below`) and sing-box `engine`.
fn feed(app: &str, severity: &str, warn_below: Option<&str>, engine: &str) -> Feed {
    serde_json::from_value(json!({
        "schema": 1, "seq": 3, "issued": "2026-11-12T10:00:00Z",
        "app": {
            "stable": { "version": app, "severity": severity, "notes": { "ru": "Что нового" },
                "file": { "name": "VPN-Tunnel-Enforcer-Setup.exe", "size": 10, "sha256": "00",
                          "urls": ["https://example.invalid/setup.exe"] },
                "rollback_to": "2.0.0",
                "rollback_file": { "name": "old.exe", "size": 10, "sha256": "00",
                                   "urls": ["https://example.invalid/old.exe"] } },
            "beta": null, "warn_below": warn_below },
        "engines": [{ "id": "sing-box", "version": engine, "app": ">=2.0.0 <2.1.0",
            "tested_on": "2026-11-12",
            "archive": { "url": "https://example.invalid/sb.zip", "size": 1, "sha256": "00" },
            "files": [] }]
    }))
    .unwrap()
}

const RUNNING: Version = Version(2, 0, 0);

/// «Пропустить» hides a normal release; a security release or a build below `warn_below` stays
/// visible and loses «Пропустить» (never forced: «Позже» is the UI's).
#[test]
fn skipping_respects_security_and_warn_below() {
    let mut doc = UpdatesDoc::default();
    assert!(
        doc.auto_check && !doc.download_ahead,
        "defaults: check on, ahead off"
    );
    let normal = feed("2.0.1", "normal", None, "1.14.5");
    let offer = app_offer(&normal, &doc, RUNNING).unwrap();
    assert!(offer.can_skip && !offer.security);
    doc.skipped.push("2.0.1".into());
    assert!(app_offer(&normal, &doc, RUNNING).is_none());
    let security = feed("2.0.1", "security", None, "1.14.5");
    let offer = app_offer(&security, &doc, RUNNING).unwrap();
    assert!(offer.security && !offer.can_skip);
    let below = feed("2.0.1", "normal", Some("2.0.1"), "1.14.5");
    assert!(!app_offer(&below, &doc, RUNNING).unwrap().can_skip);
    assert!(app_offer(&normal, &UpdatesDoc::default(), Version(2, 0, 1)).is_none());
}

/// The rollback offer exists only on the newest release with a listed rollback installer.
#[test]
fn rollback_only_from_the_newest_release() {
    let f = feed("2.0.1", "normal", None, "1.14.5");
    assert_eq!(rollback(&f, Version(2, 0, 1)), Some(Version(2, 0, 0)));
    assert_eq!(rollback(&f, RUNNING), None);
}

/// Engine offers: a tested version newer than the bundled one inside this build's range (the
/// bundled version is read from the manifest: an engine bump keeps this valid).
#[test]
fn engine_offers_follow_the_compiled_range() {
    let none = PathBuf::from(r"C:\nonexistent-vpnte-updates");
    let store = EngineStore::new(none.join("engines"), none.join("resources"));
    let bundled = vpnte_update::policy::bundled_version("sing-box").unwrap();
    let next = Version(bundled.0, bundled.1, bundled.2 + 1).to_string();
    let offers = engine_offers(&feed("2.0.1", "normal", None, &next), &store, RUNNING);
    assert_eq!(offers.len(), 1);
    assert_eq!(
        (offers[0].from.clone(), offers[0].to.clone()),
        (bundled.to_string(), next.clone())
    );
    let older = Version(bundled.0, bundled.1, bundled.2.saturating_sub(1)).to_string();
    for outside in ["1.15.0".to_owned(), bundled.to_string(), older] {
        let f = feed("2.0.1", "normal", None, &outside);
        assert!(engine_offers(&f, &store, RUNNING).is_empty(), "{outside}");
    }
    let f = feed("2.0.1", "normal", None, &next);
    assert!(
        engine_offers(&f, &store, Version(2, 1, 0)).is_empty(),
        "outside the entry's app range"
    );
}

/// research §4.6: the session's authenticated probe inbound first, then mixed-direct-in; no
/// session = the plain direct route.
#[test]
fn ways_go_through_the_session_first() {
    let idle = TunStatus::default();
    let direct = ways(&idle);
    assert_eq!(direct.len(), 1);
    assert_eq!(direct[0].via, Via::Direct);
    assert_eq!(direct[0].route.label(), "direct");
    let endpoint = |port| ProxyEndpoint {
        port,
        user: "u".into(),
        pass: "p".into(),
    };
    let running = TunStatus {
        running: true,
        session: Some(SessionEndpoints {
            clash_port: 1,
            clash_secret: "s".into(),
            direct: endpoint(20001),
            probe: Some(endpoint(20002)),
            tun_luid: None,
            tun_alias: None,
            proxy_port: None,
            logs: Vec::new(),
        }),
        ..TunStatus::default()
    };
    let got = ways(&running);
    assert_eq!(
        got.iter().map(|w| w.via).collect::<Vec<_>>(),
        [Via::Session, Via::Direct]
    );
    assert_eq!(got[0].route.label(), "socks5h://127.0.0.1:20002");
    assert_eq!(got[1].route.label(), "socks5h://127.0.0.1:20001");
}

/// p-tails-a: the update channel writes its events to the journal: an update that did not
/// finish (found at start), an offered app version once (a security release has its notice
/// instead), an engine switch with the line on where it reaches, a release the helper service
/// took (not its first answer ever, not a missing one; also across runs).
#[tokio::test]
async fn update_events_reach_the_journal() {
    use vpnte_base::Msg;
    use vpnte_service::proto::{ServiceUpdateWire, UpdatePhase};
    use vpnte_update::pending::{self, Pending};

    use super::{Signed, Updates, local_root};
    use crate::api_settings::test_support::{FakeTunnel, TempDir, backend};
    use crate::svc_journal::Journal;

    let tmp = TempDir::new("updates-journal");
    let backend = backend(&tmp, FakeTunnel::new(false));
    let updates_dir = vpnte_update::dirs::updates_dir(&local_root(&backend.dirs.root));
    std::fs::create_dir_all(&updates_dir).unwrap();
    let pending = Pending {
        from: RUNNING,
        to: Version(9, 9, 9),
        at: 0,
        installer: updates_dir.join("setup.exe"),
    };
    pending::write(&updates_dir, &pending).unwrap();
    let updates = Updates::start(backend.clone());
    let journal = Journal::open(&backend.dirs.root);
    let events = |key: &str| -> Vec<Vec<String>> {
        let records = journal.records();
        let found = records.iter().filter(|r| r.title.key == key);
        found
            .map(|r| r.title.args.iter().map(|(_, v)| v.clone()).collect())
            .collect()
    };
    assert_eq!(events("app.journal.update.notFinished"), [["9.9.9"]]);

    let held = |severity: &str, version: &str| Signed {
        feed: feed(version, severity, None, "1.14.5"),
        bytes: Vec::new(),
        sig: String::new(),
    };
    updates.inner.lock().feed = Some(held("normal", "2.0.1"));
    updates.tell_offer();
    updates.tell_offer();
    assert_eq!(events("app.journal.update.offered"), [["2.0.1"]]);
    updates.inner.lock().feed = Some(held("security", "2.0.2"));
    updates.tell_offer();
    assert_eq!(events("app.journal.update.offered").len(), 1);
    assert_eq!(
        updates.doc.read(|d| d.offered.clone()).as_deref(),
        Some("2.0.2")
    );

    updates.engine_switched("sing-box", Msg::new("app.update.engineInstalled"));
    let switched = journal.records().pop().unwrap();
    assert_eq!(switched.title.key, "app.journal.update.engine");
    assert!(switched.body.is_some(), "where the switch reaches");

    let wire = |version: &str| ServiceUpdateWire {
        version: version.into(),
        phase: UpdatePhase::Idle,
        target: None,
        checked_at: None,
    };
    updates.show_service(Some(wire("2.0.0")));
    updates.show_service(None);
    updates.show_service(Some(wire("2.0.0")));
    updates.show_service(Some(wire("2.0.1")));
    assert_eq!(events("app.journal.update.service"), [["2.0.1"]]);
    // The next run: a release the service took while the app was closed is told at its answer.
    let next = Updates::start(backend.clone());
    next.show_service(Some(wire("2.0.2")));
    next.show_service(Some(wire("2.0.2")));
    assert_eq!(events("app.journal.update.service"), [["2.0.1"], ["2.0.2"]]);
    // Its trial failed: back to the version before, said as such.
    next.show_service(Some(wire("2.0.1")));
    assert_eq!(events("app.journal.update.serviceBack"), [["2.0.1"]]);
}

/// svcfix-b5: «актуальна» comes only from a check this very build ran: one another app version
/// ran (before a rollback or an update) or one that did not say confirms nothing, and a document
/// from before still reads.
#[test]
fn only_this_builds_check_confirms_the_service() {
    let running = Version(2, 0, 0);
    let check = |result, app| LastCheck {
        at: 0,
        host: None,
        via: None,
        result,
        app,
    };
    assert!(check(Found::UpToDate, Some(running)).confirms(running));
    assert!(!check(Found::UpToDate, Some(Version(2, 0, 1))).confirms(running));
    assert!(!check(Found::UpToDate, None).confirms(running));
    assert!(!check(Found::Newer, Some(running)).confirms(running));
    let before = json!({"at": 1, "host": null, "via": null, "result": "upToDate"});
    let before: LastCheck = serde_json::from_value(before).expect("an older document");
    assert_eq!(before.app, None);
}

/// Neither an absent copy nor one behind our own high-water mark can support
/// an "up to date" result when the mirrors serve only older versions.
#[test]
fn older_mirrors_need_a_current_local_feed() {
    use super::{Inner, Signed};

    let here = PathBuf::from(r"C:\nonexistent-vpnte-updates");
    let store = EngineStore::new(here.join("engines"), here.join("resources"));
    let held = || Signed {
        feed: feed("2.0.1", "normal", None, "1.14.5"),
        bytes: vec![],
        sig: String::new(),
    };
    for cache in [None, Some(held())] {
        let inner = Inner::from_cache(cache, None, 4);
        assert!(inner.feed.is_none());
        assert_eq!(inner.seq_floor(4), 4);
        assert_eq!(inner.found_in_held(&store), Found::Failed);
    }
    let mut current = held();
    current.feed.issued = "2001-02-03T00:00:00Z".into();
    for recorded in [0, 3] {
        let inner = Inner::from_cache(Some(current.clone()), None, recorded);
        assert_eq!(inner.seq_floor(recorded), 3);
        assert_eq!(inner.found_in_held(&store), Found::Stale);
    }
}

/// The same receipt cannot turn a failed rollback into a different upgrade.
#[test]
fn retry_uses_only_the_failed_version_still_listed_in_the_feed() {
    use super::{Inner, Signed};
    use vpnte_update::pending::Outcome;

    let newer = Version(2, 0, 1);
    let failed = |to| Outcome::Failed {
        to,
        installer: PathBuf::from("not-the-installer.exe"),
    };
    let held = |version| Signed {
        feed: feed(version, "normal", None, "1.14.5"),
        bytes: vec![],
        sig: String::new(),
    };
    let mut inner = Inner::from_cache(Some(held("2.0.1")), Some(failed(newer)), 3);
    let (file, to) = inner.retry_target(RUNNING).unwrap();
    assert_eq!(to, newer);
    assert_eq!(file.name, "VPN-Tunnel-Enforcer-Setup.exe");
    inner.outcome = Some(failed(RUNNING));
    let (file, to) = inner.retry_target(newer).unwrap();
    assert_eq!(to, RUNNING);
    assert_eq!(file.name, "old.exe");

    inner.feed = Some(held("2.0.2"));
    assert!(inner.retry_target(newer).is_none());
    inner.outcome = Some(failed(newer));
    assert!(inner.retry_target(RUNNING).is_none());
    inner.feed = None;
    assert!(inner.retry_target(RUNNING).is_none());
    assert_eq!(inner.outcome, Some(failed(newer)));
    inner.feed = Some(held("2.0.1"));
    inner.outcome = None;
    assert!(inner.retry_target(RUNNING).is_none());
}
