//! Tests of the refresh: intervals, the due rule, reconcile (servers §7 #1-#3, #6, #7, #15a-b,
//! S-22) and the orchestration over a loopback panel (#4, #8-#10, #15, sweep). Fake keys only.
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use vpnte_base::ErrorKind;
use vpnte_base::types::{ClientDevice, Owner, UnixMs, now_ms};
use vpnte_core::net::Route;
use vpnte_core::ops::OperationRegistry;
use vpnte_core::secret::Secret;
use vpnte_profiles::model::{Profile, Source};

use super::*;
use crate::model::tests::{TempDir, UUID_A, UUID_B, UUID_C, vless};
use crate::model::{
    ArchiveReason, Archived, GroupKind, GroupStatus, HealthRecord, Origin, ProfileId,
    ServerReaction, ServerRow, ServerVerdict, VerdictRecord,
};

const MIN: UnixMs = 60_000;
const NOW: UnixMs = 1_800_000_000_000;

fn sub_group(id: &str, url: &str) -> ServerGroup {
    let mut group = ServerGroup::manual(GroupId::from(id), 0);
    group.kind = GroupKind::Subscription {
        url: Secret::new(url),
        device: ClientDevice::Pc,
    };
    group
}

fn row(group: &ServerGroup, profile: &Profile, origin: Origin) -> ServerRow {
    ServerRow::new(
        profile,
        group.id.clone(),
        origin,
        ClientDevice::Pc,
        NOW - 60 * MIN,
    )
    .unwrap()
}

/// The same key as read from a JSON / Clash feed: no per-line link.
fn no_line(mut profile: Profile) -> Profile {
    profile.source = Source::Json;
    profile
}

fn ids(rows: &[ServerRow]) -> Vec<&str> {
    rows.iter().map(|r| r.id.as_str()).collect()
}

/// Servers §7 #11 (S-06): override minutes, provider hours, default 30 min.
#[test]
fn refresh_interval_follows_override_then_provider() {
    let mut g = sub_group("g", "https://sub.example.com/feed");
    let secs = Duration::from_secs;
    assert_eq!(refresh_interval(&g), secs(30 * 60));
    for (hours, want) in [
        (1, 3600),
        (12, 12 * 3600),
        (24, 24 * 3600),
        (5000, 24 * 3600),
    ] {
        g.info.refresh_hours = Some(hours);
        assert_eq!(refresh_interval(&g), secs(want), "{hours} h");
    }
    g.info.refresh_hours = Some(0);
    assert_eq!(refresh_interval(&g), secs(30 * 60));
    g.info.refresh_hours = Some(12);
    g.refresh_override_min = Some(15);
    assert_eq!(refresh_interval(&g), secs(15 * 60));
    g.refresh_override_min = Some(1);
    assert_eq!(refresh_interval(&g), secs(60));
}

/// Servers §7 #12 and S-41: due by last attempt / import; never manual or unusable URLs.
#[test]
fn due_rule() {
    let mut g = sub_group("g", "https://sub.example.com/feed");
    g.imported_at = UnixMs::MIN;
    assert!(is_due(&g, NOW));
    g.imported_at = NOW - 30 * MIN;
    assert!(is_due(&g, NOW));
    g.fetch.last_attempt_at = Some(NOW - MIN);
    assert!(!is_due(&g, NOW));
    g.fetch.last_attempt_at = None;
    g.fetch.last_success_at = Some(NOW - 29 * MIN);
    assert!(!is_due(&g, NOW));
    g.fetch.last_success_at = Some(NOW + 365 * 24 * 60 * MIN);
    assert!(
        is_due(&g, NOW),
        "a stamp from a wrong clock does not stop refreshes"
    );
    let manual = ServerGroup::manual(GroupId::from("m"), 0);
    assert!(!is_due(&manual, NOW));
    let mut redacted = sub_group("r", "REDACTED");
    redacted.kind = GroupKind::Subscription {
        url: Secret::new("REDACTED"),
        device: ClientDevice::Pc,
    };
    assert!(!is_due(&redacted, NOW));
    let mut locked = sub_group("l", "https://sub.example.com/feed");
    locked.kind = GroupKind::Subscription {
        url: Secret::from_stored("dpapi:v1:AAAA".into()),
        device: ClientDevice::Pc,
    };
    assert!(!is_due(&locked, NOW));
}

/// AT-04-007, servers §7 #1 / #3: the same servers keep their ids, by line or (feed without lines)
/// by name.
#[test]
fn same_answer_keeps_ids_and_adds_nothing() {
    let g = sub_group("g", "https://sub.example.com/feed");
    let de = vless("DE", "de.feodorn.com", 443, UUID_A);
    let nl = vless("NL", "nl.feodorn.com", 443, UUID_B);
    let mut rows = vec![row(&g, &de, Origin::Feed), row(&g, &nl, Origin::Feed)];
    let before: Vec<String> = ids(&rows).into_iter().map(str::to_owned).collect();
    for fresh in [
        vec![de.clone(), nl.clone()],
        vec![no_line(de.clone()), no_line(nl.clone())],
    ] {
        let report = reconcile(&g, &mut rows, fresh, true, NOW).unwrap();
        assert_eq!(
            (report.added.len(), report.updated, report.archived),
            (0, 2, 0)
        );
        assert_eq!(ids(&rows), before);
        assert!(
            rows.iter()
                .all(|r| r.last_seen_at == Some(NOW) && r.missing_since.is_none())
        );
    }
}

/// AT-04-007 / AT-04-010, servers §7 #2 (S-01 corrected): a missing key is marked, archived after
/// 15 min of complete
/// answers, and restored when it comes back; a partial answer never touches missing keys.
#[test]
fn missing_keys_wait_out_the_grace_then_archive_and_return() {
    let g = sub_group("g", "https://sub.example.com/feed");
    let de = vless("DE", "de.feodorn.com", 443, UUID_A);
    let nl = vless("NL", "nl.feodorn.com", 443, UUID_B);
    let fr = vless("FR", "fr.feodorn.com", 443, UUID_C);
    let mut rows = vec![row(&g, &de, Origin::Feed), row(&g, &nl, Origin::Feed)];
    let (de_id, nl_id) = (rows[0].id.clone(), rows[1].id.clone());

    let r = reconcile(&g, &mut rows, vec![de.clone()], false, NOW).unwrap();
    assert!(r.partial && r.pending_absent == 0 && rows[1].missing_since.is_none());

    let r = reconcile(&g, &mut rows, vec![de.clone(), fr.clone()], true, NOW).unwrap();
    assert_eq!(
        (r.added.len(), r.updated, r.pending_absent, r.archived),
        (1, 1, 1, 0)
    );
    assert_eq!(rows[0].id, de_id);
    assert_eq!(rows[1].missing_since, Some(NOW));
    assert_eq!(rows.len(), 3);

    let r = reconcile(
        &g,
        &mut rows,
        vec![de.clone(), fr.clone()],
        true,
        NOW + 5 * MIN,
    )
    .unwrap();
    assert_eq!((r.pending_absent, r.archived), (1, 0));
    let later = NOW + 15 * MIN;
    let r = reconcile(&g, &mut rows, vec![de.clone(), fr.clone()], true, later).unwrap();
    assert_eq!((r.archived, r.added.len()), (1, 0));
    let archived = Archived {
        at: later,
        reason: ArchiveReason::Provider,
    };
    assert_eq!(rows[1].archived, Some(archived));
    // Archived rows stay archived on further answers without them.
    let r = reconcile(
        &g,
        &mut rows,
        vec![de.clone(), fr.clone()],
        true,
        later + MIN,
    )
    .unwrap();
    assert_eq!((r.archived, r.pending_absent), (0, 0));

    let r = reconcile(&g, &mut rows, vec![de, nl, fr], true, later + 2 * MIN).unwrap();
    assert_eq!((r.restored, r.updated, r.added.len()), (1, 2, 0));
    let nl_row = rows.iter().find(|r| r.id == nl_id).unwrap();
    assert!(nl_row.archived.is_none() && nl_row.missing_since.is_none());
    assert_eq!(rows.len(), 3);
}

/// Servers §7 #6 / #7 (S-02, S-03): a line appears for a row read without one (name pass); a
/// remark change keeps the row (identity pass) and always takes the fresh name.
#[test]
fn remark_and_line_changes_keep_the_row() {
    let g = sub_group("g", "https://sub.example.com/feed");
    let stored = no_line(vless("DE Node", "de.example", 443, UUID_A));
    let mut rows = vec![row(&g, &stored, Origin::Feed)];
    let fresh = vless("DE%20Node", "de.example", 443, UUID_A);
    let r = reconcile(&g, &mut rows, vec![fresh.clone()], true, NOW).unwrap();
    assert_eq!((r.added.len(), r.updated, r.archived), (0, 1, 0));
    assert_eq!(rows[0].profile().unwrap().source, fresh.source);

    let proxy = vless("proxy", "srv.example", 443, UUID_B);
    let mut rows = vec![row(&g, &proxy, Origin::Feed)];
    let id = rows[0].id.clone();
    let mut renamed = no_line(proxy);
    renamed.name = "🇩🇪 Дарвин ВПН".into();
    let r = reconcile(&g, &mut rows, vec![renamed], true, NOW).unwrap();
    assert_eq!((r.added.len(), r.updated), (0, 1));
    assert_eq!(
        (rows[0].id.clone(), rows[0].name.as_str()),
        (id, "🇩🇪 Дарвин ВПН")
    );
    assert_eq!(rows[0].claimed_country().map(|c| c.as_str()), Some("DE"));
}

/// Servers §7 #15a: locations behind one bridge share host, port and UUID; only unambiguous
/// keys pair, so the selection is never re-pointed to another location.
#[test]
fn ambiguous_keys_never_pair() {
    let g = sub_group("g", "https://sub.example.com/feed");
    let a = vless("DE", "bridge.example", 443, UUID_A);
    let b = vless("NL", "bridge.example", 443, UUID_A);
    let mut rows = vec![row(&g, &a, Origin::Feed), row(&g, &b, Origin::Feed)];
    let (a_id, b_id) = (rows[0].id.clone(), rows[1].id.clone());
    let r = reconcile(&g, &mut rows, vec![b.clone()], true, NOW).unwrap();
    assert_eq!((r.updated, r.added.len(), r.pending_absent), (1, 0, 1));
    assert_eq!(rows[1].id, b_id);
    assert_eq!(rows[1].missing_since, None);
    assert_eq!(
        (rows[0].id.clone(), rows[0].missing_since),
        (a_id, Some(NOW))
    );
    assert_eq!(rows[0].name, "DE", "A was not re-pointed to NL");

    let mut rows = vec![row(&g, &a, Origin::Feed), row(&g, &b, Origin::Feed)];
    let fresh = vec![
        no_line(vless("DE-10GB", "bridge.example", 443, UUID_A)),
        no_line(vless("NL-10GB", "bridge.example", 443, UUID_A)),
    ];
    let r = reconcile(&g, &mut rows, fresh, true, NOW).unwrap();
    assert_eq!((r.updated, r.added.len(), r.pending_absent), (0, 2, 2));
    assert_eq!(rows.len(), 4);
}

/// Servers §7 #15b: a JSON feed (no lines) with the same three servers keeps every id, in any
/// order, without cross-pairing.
#[test]
fn json_feed_rows_pair_by_name() {
    let g = sub_group("g", "https://sub.example.com/feed");
    let keys = [
        ("A", "a.example", UUID_A),
        ("B", "b.example", UUID_B),
        ("C", "c.example", UUID_C),
    ]
    .map(|(n, h, u)| no_line(vless(n, h, 443, u)));
    let mut rows: Vec<ServerRow> = keys.iter().map(|k| row(&g, k, Origin::Feed)).collect();
    let before: Vec<(String, ProfileId)> = rows
        .iter()
        .map(|r| (r.name.clone(), r.id.clone()))
        .collect();
    let fresh = vec![keys[2].clone(), keys[0].clone(), keys[1].clone()];
    let r = reconcile(&g, &mut rows, fresh, true, NOW).unwrap();
    assert_eq!((r.updated, r.added.len()), (3, 0));
    let after: Vec<(String, ProfileId)> = rows
        .iter()
        .map(|r| (r.name.clone(), r.id.clone()))
        .collect();
    assert_eq!(after, before);
}

/// S-22 / S-34: manual rows of a subscription group and other groups' rows are never touched;
/// a row the user removed stays removed while its key is refreshed.
#[test]
fn manual_rows_and_user_archive_are_respected() {
    let g = sub_group("g", "https://sub.example.com/feed");
    let other = sub_group("o", "https://other.example.com/feed");
    let feed = vless("DE", "de.example", 443, UUID_A);
    let pasted = vless("Mine", "mine.example", 443, UUID_B);
    let mut rows = vec![
        row(&g, &feed, Origin::Feed),
        row(&g, &pasted, Origin::Manual),
        row(&other, &pasted, Origin::Feed),
    ];
    rows[0].archived = Some(Archived {
        at: NOW - MIN,
        reason: ArchiveReason::User,
    });
    let mut fresh = feed.clone();
    fresh.port = 8443;
    let r = reconcile(&g, &mut rows, vec![no_line(fresh)], true, NOW).unwrap();
    assert_eq!(
        (r.updated, r.restored, r.added.len(), r.pending_absent),
        (1, 0, 0, 0)
    );
    assert!(rows[0].archived_for(ArchiveReason::User));
    assert_eq!(
        rows[0].port, 8443,
        "the removed row's key is still refreshed"
    );
    assert!(rows[1].missing_since.is_none() && rows[1].archived.is_none());
    assert!(rows[2].missing_since.is_none() && rows[2].last_seen_at.is_none());
}

/// A key the user holds in the group as a manual row (here: a provider-archived key pasted back)
/// is not added again when the provider lists it once more; another group's copy does not count.
#[test]
fn listed_again_key_held_as_manual_row_is_not_duplicated() {
    let g = sub_group("g", "https://sub.example.com/feed");
    let other = sub_group("o", "https://other.example.com/feed");
    let back = vless("DE", "de.example", 443, UUID_A);
    let elsewhere = vless("NL", "nl.example", 443, UUID_B);
    let mut rows = vec![
        row(&g, &back, Origin::Manual),
        row(&other, &elsewhere, Origin::Manual),
    ];
    let r = reconcile(&g, &mut rows, vec![back, elsewhere], true, NOW).unwrap();
    assert_eq!((r.added.len(), r.updated), (1, 0));
    assert_eq!(rows.len(), 3);
    assert_eq!(
        (rows[2].group_id.as_str(), rows[2].name.as_str()),
        ("g", "NL")
    );
}

/// Servers §3.3: health (and the classifier verdict beside it) is cleared when host, port or
/// credential changed; a row whose key cannot be decrypted here is matched by its plain copies
/// and gets the fresh key.
#[test]
fn health_follows_the_endpoint_and_locked_rows_heal() {
    let g = sub_group("g", "https://sub.example.com/feed");
    let health = HealthRecord {
        online: true,
        at: NOW - MIN,
        rtt_ms: Some(40),
        reason: None,
        egress_ip: None,
    };
    let verdict = VerdictRecord {
        verdict: ServerVerdict::IpBanned,
        reaction: ServerReaction::SwitchServer,
        at: NOW - MIN,
    };
    let de = vless("DE", "de.example", 443, UUID_A);
    let nl = vless("NL", "nl.example", 443, UUID_B);
    let mut rows = vec![row(&g, &de, Origin::Feed), row(&g, &nl, Origin::Feed)];
    for row in &mut rows {
        row.health = Some(health);
        row.verdict = Some(verdict);
    }
    let rotated = vless("DE", "de.example", 443, UUID_C);
    let mut remark = no_line(nl.clone());
    remark.name = "NL fast".into();
    let r = reconcile(&g, &mut rows, vec![rotated, remark], true, NOW).unwrap();
    assert_eq!((r.updated, r.added.len()), (2, 0));
    assert_eq!(
        (rows[0].health, rows[0].verdict),
        (None, None),
        "new credential: the old verdicts are void"
    );
    assert_eq!(
        (rows[1].health, rows[1].verdict),
        (Some(health), Some(verdict))
    );

    let mut locked = vec![row(&g, &de, Origin::Feed)];
    locked[0].profile = Secret::from_stored("dpapi:v1:AAAA".into());
    assert!(locked[0].is_locked());
    let r = reconcile(&g, &mut locked, vec![de.clone()], true, NOW).unwrap();
    assert_eq!((r.updated, r.added.len()), (1, 0));
    assert!(!locked[0].is_locked());
    assert_eq!(locked[0].profile().unwrap(), de);
}

#[test]
fn a_host_move_drops_country_evidence_even_when_the_row_id_survives() {
    use crate::model::{CountrySource, VerifiedCountry};
    use vpnte_profiles::countries::Iso2;
    let g = sub_group("g", "https://sub.example.com/feed");
    let old = vless("DE", "old.example", 443, UUID_A);
    let rotated = vless("DE", "old.example", 443, UUID_B);
    let moved = vless("DE", "new.example", 443, UUID_B);
    for source in [
        CountrySource::EntryIp,
        CountrySource::HealthTrace,
        CountrySource::ExitIp,
    ] {
        let mut rows = vec![row(&g, &old, Origin::Feed)];
        let id = rows[0].id.clone();
        let country = VerifiedCountry {
            iso2: Iso2::new("SE").unwrap(),
            at: NOW - MIN,
            ip: None,
            source,
        };
        rows[0].country = Some(country);
        reconcile(&g, &mut rows, vec![old.clone()], true, NOW).unwrap();
        assert_eq!(rows[0].country, Some(country));
        reconcile(&g, &mut rows, vec![rotated.clone()], true, NOW).unwrap();
        assert_eq!(rows[0].country.is_some(), source == CountrySource::EntryIp);
        rows[0].country = Some(country);
        let report = reconcile(&g, &mut rows, vec![moved.clone()], true, NOW).unwrap();
        assert_eq!(report.updated, 1);
        assert_eq!(rows[0].id, id);
        assert!(rows[0].country.is_none());
    }
}

// --- orchestration over a loopback panel ---

use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use parking_lot::Mutex;

use crate::subscription::tests::{KEY_A, KEY_B, Server, fetcher, reply};

pub(super) struct Env {
    _dir: TempDir,
    pub(super) servers: Arc<Servers>,
    pub(super) ctx: RefreshCtx,
}

pub(super) fn env() -> Env {
    let dir = TempDir::new();
    let servers = Arc::new(Servers::open(&dir.0));
    let ctx = RefreshCtx::new(
        Arc::new(fetcher(vec![Route::Direct])),
        OperationRegistry::new(),
    );
    Env {
        _dir: dir,
        servers,
        ctx,
    }
}

impl Env {
    async fn paste(&self, input: &str, device: ClientDevice) -> AppResult<AddOutcome> {
        let cancel = CancellationToken::new();
        self.servers
            .add_from_input(&self.ctx, input, None, device, cancel)
            .await
    }

    pub(super) async fn refresh(&self, id: &GroupId, owner: Owner) -> AppResult<RefreshReport> {
        self.servers
            .refresh_group(&self.ctx, id, owner, CancellationToken::new())
            .await
    }

    /// Imports `url` and returns the new group.
    pub(super) async fn import(&self, url: &Url) -> GroupId {
        match self.paste(url.as_str(), ClientDevice::Pc).await.unwrap() {
            AddOutcome::Added { report, .. } => report.group,
            other => panic!("expected a new group, got {other:?}"),
        }
    }

    pub(super) fn group(&self, id: &GroupId) -> ServerGroup {
        self.servers.read(|doc| doc.group(id).cloned()).unwrap()
    }

    pub(super) fn rows(&self) -> Vec<ServerRow> {
        self.servers.read(|doc| doc.profiles.clone())
    }
}

#[tokio::test]
async fn manual_paste_imports_known_socks_aliases_not_generic_web_addresses() {
    let e = env();
    let input = "SoCkS5://one.example:1080#One Server\nsecond: (socks5h://two.example:1080#Two).\nhttps://sub.example:443/feed";
    let AddOutcome::Added {
        report, skipped, ..
    } = e.paste(input, ClientDevice::Pc).await.unwrap()
    else {
        panic!("manual keys should not trigger a subscription fetch")
    };
    assert!(e.group(&report.group).is_manual());
    assert_eq!((report.added.len(), skipped.len()), (2, 0));
    let rows = e.rows();
    assert_eq!(
        rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["One Server", "Two"]
    );
    for row in rows {
        let expected =
            vpnte_profiles::uri::parse_uri(&format!("socks://{}:1080", row.server)).unwrap();
        assert_eq!(row.identity(), Some(expected.identity()));
    }
}

#[tokio::test]
async fn http_proxy_shares_reimport_as_manual_servers_not_feed_requests() {
    use vpnte_profiles::export::{Shared, export_proxy_line, export_share, export_uri};

    let panel = Server::start(move |_| reply("500 Unexpected", &[], b"not a feed")).await;
    for (scheme, params) in [("http", ""), ("https", "?sni=proxy.example&alpn=h2")] {
        let line = format!("{scheme}://user:p%40ss%3Aword@{}{params}#Own", panel.addr);
        let original = vpnte_profiles::uri::parse_uri(&line).unwrap();
        assert_eq!(export_uri(&original).as_deref(), Some(line.as_str()));
        assert!(export_proxy_line(&original).unwrap().starts_with(scheme));
        let shared = export_share(&original).unwrap();
        let single = shared.text();
        assert!(crate::subscription::canonical_source(&single).is_none());
        let Shared::Json(doc) = shared else {
            panic!("proxy share is not a document")
        };
        let bulk = serde_json::json!([KEY_A, doc]).to_string();
        for (text, count) in [(single, 1), (bulk, 2)] {
            let e = env();
            let AddOutcome::Added {
                report, skipped, ..
            } = e.paste(&text, ClientDevice::Pc).await.unwrap()
            else {
                panic!("proxy share is not a refresh")
            };
            assert!(e.group(&report.group).is_manual());
            assert_eq!((report.added.len(), skipped.len()), (count, 0));
            let row = e
                .rows()
                .into_iter()
                .find(|row| row.identity() == Some(original.identity()))
                .unwrap();
            let imported = row.profile().unwrap();
            assert_eq!(imported.kind, original.kind);
            assert_eq!(imported.name, original.name);
            assert_eq!(imported.tls, original.tls);
        }
    }
    assert!(panel.seen().is_empty());
}

#[tokio::test]
async fn clipped_json_preserves_an_overdue_feed_row_until_a_complete_answer() {
    let e = env();
    let other = serde_json::json!({
        "type":"trojan", "server":"other.example", "server_port":443, "password":"p"
    });
    let body = Arc::new(Mutex::new(format!("{KEY_A}\n{other}")));
    let answer = body.clone();
    let panel = Server::start(move |_| reply("200 OK", &[], answer.lock().as_bytes())).await;
    let group = e.import(&panel.url("/feed")).await;
    let unseen = e
        .rows()
        .into_iter()
        .find(|r| r.server == "other.example")
        .unwrap()
        .id;
    let overdue = now_ms() - 20 * MIN;
    e.servers
        .update(|doc| {
            doc.row_mut(&unseen).unwrap().missing_since = Some(overdue);
            Ok(())
        })
        .unwrap();
    let filler = "{}\n".repeat(vpnte_profiles::text::MAX_JSON_SPANS + 1);
    let clipped = format!("{KEY_A}\n{filler}{other}");
    // A provider can still send a complete HTTP 200 envelope around
    // truncated data, including inside the string of a JSON wrapper.
    let tail = format!("{KEY_A}\n{{\"outbounds\":[{{\"server\":\"other.example\"");
    for value in [
        clipped.clone(),
        serde_json::json!({"data": clipped}).to_string(),
        tail.clone(),
        serde_json::json!({"data": tail}).to_string(),
        format!("{KEY_A}\n{{\"outbounds\":[,]}}"),
        format!("{KEY_A}\n[\n{{\"server\":\"other.example\"}}"),
    ] {
        *body.lock() = value;
        let report = e.refresh(&group, Owner::Manual).await.unwrap();
        assert!(report.partial);
        assert_eq!((report.pending_absent, report.archived), (0, 0));
        let saved = e.servers.get(&unseen).unwrap();
        assert_eq!(saved.missing_since, Some(overdue));
        assert!(saved.archived.is_none());
    }
    *body.lock() = KEY_A.to_owned();
    let complete = e.refresh(&group, Owner::Manual).await.unwrap();
    assert!(!complete.partial);
    assert_eq!(
        complete.archived, 1,
        "a genuinely removed row still expires"
    );
}

#[tokio::test]
async fn damaged_text_does_not_retire_an_overdue_feed_row() {
    let e = env();
    let body = Arc::new(Mutex::new(format!("{KEY_A}\n{KEY_B}").into_bytes()));
    let answer = body.clone();
    let panel = Server::start(move |_| reply("200 OK", &[], &answer.lock())).await;
    let group = e.import(&panel.url("/feed")).await;
    let overdue = now_ms() - MISSING_GRACE_MS - 1;
    let unseen = e.rows()[1].id.clone();
    e.servers
        .update(|doc| {
            doc.row_mut(&unseen).unwrap().missing_since = Some(overdue);
            Ok(())
        })
        .unwrap();
    let line = format!("{KEY_A}\n");
    let mut utf16 = vec![0xff, 0xfe];
    utf16.extend(line.encode_utf16().flat_map(u16::to_le_bytes));
    let before = e.rows();
    for bytes in [
        [utf16.as_slice(), b"v"].concat(),
        [utf16.as_slice(), &0xd812u16.to_le_bytes()].concat(),
        [line.as_bytes(), &[0xe2, 0x82]].concat(),
    ] {
        let report = crate::parse::parse_body(&bytes).unwrap();
        assert!(report.profiles.is_empty());
        assert!(matches!(
            report.skipped[0].reason,
            vpnte_profiles::model::SkipReason::Invalid { .. }
        ));
        *body.lock() = bytes;
        // Even a "partial" successful update could silently overwrite a password or change
        // provider controls. Retry as an unreadable answer and leave the full list alone.
        assert!(e.refresh(&group, Owner::Manual).await.is_err());
        assert_eq!(e.rows(), before);
        assert_eq!(
            e.group(&group).fetch.last_outcome,
            Some(FetchOutcome::Unparseable(crate::model::BodyKind::Other))
        );
    }
    *body.lock() = utf16;
    let complete = e.refresh(&group, Owner::Manual).await.unwrap();
    assert!(!complete.partial);
    assert_eq!(complete.archived, 1);
}

#[tokio::test]
async fn malformed_typed_siblings_do_not_mark_absent_servers() {
    use serde_json::json;
    let e = env();
    let node = |addr: &str| json!({"type":"socks","server":addr,"server_port":1080});
    let feed =
        |node2: serde_json::Value| json!({"outbounds":[node("one.example"), node2]}).to_string();
    let body = Arc::new(Mutex::new(feed(node("two.example"))));
    let answer = body.clone();
    let panel = Server::start(move |_| reply("200 OK", &[], answer.lock().as_bytes())).await;
    let group = e.import(&panel.url("/feed")).await;
    assert_eq!(e.rows().len(), 2);
    for bad in [
        json!({"type":"socks","server_port":1080}),
        json!({"type":"future","server":"two.example","server_port":1080}),
        json!({"protocol":"socks","settings":null}),
        serde_json::Value::Null,
    ] {
        *body.lock() = feed(bad);
        let report = e.refresh(&group, Owner::Manual).await.unwrap();
        assert_eq!(
            (report.updated, report.partial, report.pending_absent),
            (1, true, 0)
        );
        assert!(e.rows().iter().all(|row| row.missing_since.is_none()));
    }
    *body.lock() = feed(json!({"type":"direct"}));
    let complete = e.refresh(&group, Owner::Manual).await.unwrap();
    assert_eq!((complete.partial, complete.pending_absent), (false, 1));
}

#[tokio::test]
async fn malformed_xray_siblings_do_not_mark_absent_servers() {
    let e = env();
    let node = |addr: &str| serde_json::json!({"address":addr,"port":1080});
    let feed = |node2: serde_json::Value| {
        serde_json::json!({
            "protocol":"socks", "settings":{"servers":[node("one.example"), node2]}
        })
        .to_string()
    };
    let body = Arc::new(Mutex::new(feed(node("two.example"))));
    let answer = body.clone();
    let panel = Server::start(move |_| reply("200 OK", &[], answer.lock().as_bytes())).await;
    let group = e.import(&panel.url("/feed")).await;
    assert_eq!(e.rows().len(), 2);
    for bad in [serde_json::Value::Null, serde_json::json!({"port":1080})] {
        *body.lock() = feed(bad);
        let report = e.refresh(&group, Owner::Manual).await.unwrap();
        assert_eq!(
            (report.updated, report.partial, report.pending_absent),
            (1, true, 0)
        );
        assert!(e.rows().iter().all(|row| row.missing_since.is_none()));
    }
}

#[tokio::test]
async fn mixed_json_refresh_keeps_the_link_beside_a_direct_outbound() {
    let e = env();
    let direct = serde_json::json!({
        "type":"trojan", "server":"other.example", "server_port":443, "password":"p"
    });
    let body = Arc::new(Mutex::new(format!("{KEY_A}\n{direct}")));
    let answer = body.clone();
    let panel = Server::start(move |_| reply("200 OK", &[], answer.lock().as_bytes())).await;
    let group = e.import(&panel.url("/feed")).await;
    let ids_before: Vec<_> = e.rows().into_iter().map(|r| r.id).collect();
    *body.lock() = serde_json::json!([direct, KEY_A]).to_string();
    let report = e.refresh(&group, Owner::Manual).await.unwrap();
    assert_eq!(
        (report.updated, report.pending_absent, report.partial),
        (2, 0, false)
    );
    let rows = e.rows();
    assert!(
        rows.iter()
            .all(|row| row.missing_since.is_none() && row.archived.is_none())
    );
    assert_eq!(
        ids_before,
        rows.into_iter().map(|r| r.id).collect::<Vec<_>>()
    );
    *body.lock() = serde_json::json!([direct, "vless://broken"]).to_string();
    let broken = e.refresh(&group, Owner::Manual).await.unwrap();
    assert_eq!(
        (broken.updated, broken.pending_absent, broken.partial),
        (1, 0, true)
    );
}

#[tokio::test]
async fn ping_cannot_follow_a_row_to_a_new_endpoint() {
    let e = env();
    let key = Arc::new(Mutex::new(KEY_A.to_owned()));
    let current = key.clone();
    let panel = Server::start(move |_| reply("200 OK", &[], current.lock().as_bytes())).await;
    let group = e.import(&panel.url("/feed")).await;
    let id = e.rows()[0].id.clone();
    let rtt = || e.servers.view().servers[0].ping.map(|p| p.rtt_ms);
    for (old, new) in [("a.example", "moved.example"), (":443", ":8443")] {
        let before = e.servers.get(&id).unwrap().identity().unwrap();
        assert!(e.servers.record_ping_if_current(&id, before, Some(41)));
        assert_eq!(rtt(), Some(Some(41)));
        let next = key.lock().replace(old, new);
        *key.lock() = next;
        assert_eq!(e.refresh(&group, Owner::Manual).await.unwrap().updated, 1);
        assert_eq!(e.rows()[0].id, id);
        assert_eq!(rtt(), None);
        let after = e.servers.get(&id).unwrap().identity().unwrap();
        assert!(e.servers.record_ping_if_current(&id, after, Some(17)));
        let mut events = e.servers.subscribe();
        assert!(!e.servers.record_ping_if_current(&id, before, None));
        assert!(events.try_recv().is_err());
        assert_eq!(rtt(), Some(Some(17)));
    }
    let now = e.servers.get(&id).unwrap().identity().unwrap();
    e.servers.remove(&id).unwrap();
    assert!(!e.servers.record_ping_if_current(&id, now, Some(1)));
    assert_eq!(rtt(), None);
    e.servers.purge(&id).unwrap();
    assert!(!e.servers.record_ping_if_current(&id, now, Some(1)));
}

/// A panel serving `KEY_A` + `KEY_B`; `mode` picks the answer: 200 the list, 201 the list titled
/// `ALL VPN`, 0 an empty body, anything else that status.
async fn panel(mode: Arc<Mutex<u16>>) -> Server {
    Server::start(move |_| {
        let list = format!("{KEY_A}\n{KEY_B}\n");
        match *mode.lock() {
            200 => reply("200 OK", &[], list.as_bytes()),
            201 => reply(
                "200 OK",
                &[("profile-title", "base64:QUxMIFZQTg==")],
                list.as_bytes(),
            ),
            0 => reply("200 OK", &[], b""),
            code => reply(&format!("{code} Status"), &[], b""),
        }
    })
    .await
}

#[tokio::test]
async fn first_import_has_one_durable_snapshot_or_none() {
    let panel = panel(Arc::new(Mutex::new(200))).await;
    let url = panel.url("/new");
    let e = env();
    let mut events = e.servers.subscribe();
    // The destination is temporarily not a regular file. A complete answer cannot
    // leave even an in-memory group behind if its atomic rename fails.
    let path = e._dir.0.join("profiles.json");
    std::fs::create_dir(&path).unwrap();
    let err = e.paste(url.as_str(), ClientDevice::Pc).await.unwrap_err();
    assert_eq!(err.user_msg().key, "core.store.writeFailed");
    assert!(events.try_recv().is_err());
    e.servers.read(|doc| {
        assert!(doc.groups.is_empty() && doc.profiles.is_empty());
        assert!(doc.fetch_notes.is_empty() && doc.linked.is_empty());
        assert!(doc.active_profile_id.is_none());
    });
    std::fs::remove_dir(&path).unwrap();
    let group = e.import(&url).await;
    assert_eq!(events.try_recv().unwrap(), ServersEvent::Changed);
    assert_eq!(
        events.try_recv().unwrap(),
        ServersEvent::ActiveChanged(Some(e.rows()[0].id.clone()))
    );
    assert!(events.try_recv().is_err(), "no follow-up metadata writes");
    Servers::open(&e._dir.0).read(|doc| {
        let note = doc.fetch_note(&group).unwrap();
        assert!(note.agent.is_some());
        assert_eq!(note.route.as_deref(), Some("direct"));
        assert_eq!(doc.profiles.len(), 2);
        assert_eq!(doc.active_profile_id.as_ref(), Some(&doc.profiles[0].id));
    });
}

/// AT-04-012: custom User-Agent values stay in sealed headers, never in the
/// profile file's plain fetch notes or an import's debug representation.
#[tokio::test]
async fn user_agent_overrides_are_not_public_family_labels() {
    let panel = Server::start(|_| reply("200 OK", &[], KEY_A.as_bytes())).await;
    let e = env();
    let mut options = AddOptions::new(None, ClientDevice::Pc);
    let marker = "custom-private-value";
    options.headers.push(("User-Agent".into(), marker.into()));
    assert!(!format!("{options:?}").contains(marker));
    let added = e
        .servers
        .add_from_input_with(
            &e.ctx,
            panel.url("/feed").as_str(),
            options,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let AddOutcome::Added { report, .. } = added else {
        panic!("expected import")
    };
    e.refresh(&report.group, Owner::Manual).await.unwrap();
    assert_eq!(panel.seen().len(), 2);
    assert!(
        panel
            .seen()
            .iter()
            .all(|s| s.header("user-agent") == Some(marker))
    );
    e.servers.read(|doc| {
        assert_eq!(
            doc.fetch_note(&report.group).unwrap().agent.as_deref(),
            Some("custom")
        );
    });
    let persisted = std::fs::read_to_string(e._dir.0.join("profiles.json")).unwrap();
    assert!(!persisted.contains(marker));
}

#[tokio::test]
async fn clipped_and_nested_provider_lists_never_age_unread_keys() {
    use vpnte_profiles::clash::MAX_PROVIDERS;
    let mode = Arc::new(AtomicUsize::new(0));
    let current = mode.clone();
    let server = Server::start(move |request| {
        let host = request.header("host").unwrap();
        let provider = |name: &str| format!(
            "  {name}: {{type: http, url: 'http://{host}/{name}'}}\n"
        );
        let mut body = String::from("proxies: []\nproxy-providers:\n");
        match request.path.as_str() {
            "/root" => match current.load(AtomicOrdering::SeqCst) {
                0 => {
                    body += &provider("p0");
                    body += &provider("saved");
                }
                1 => {
                    for n in 0..MAX_PROVIDERS {
                        body += &provider(&format!("p{n}"));
                    }
                    body += &provider("saved");
                }
                2 => body += &provider("nested"),
                _ => {
                    body += &provider("p0");
                    body += "  saved: {type: http, url: [invalid]}\n";
                }
            },
            "/nested" => {
                body = "proxies:\n  - {name: X, type: socks5, server: x.example, port: 1080}\nproxy-providers:\n".into();
                body += &provider("saved");
            }
            "/saved" => body = KEY_B.into(),
            _ => body = KEY_A.into(),
        }
        reply("200 OK", &[], body.as_bytes())
    }).await;
    let e = env();
    let group = e.import(&server.url("/root")).await;
    assert_eq!(e.rows().len(), 2);
    e.servers
        .update(|doc| {
            doc.profiles[1].missing_since = Some(now_ms() - MISSING_GRACE_MS - 1);
            Ok(())
        })
        .unwrap();
    let saved = e.rows()[1].clone();
    for (state, expected_requests) in [(1, MAX_PROVIDERS + 1), (2, 2), (3, 2)] {
        let before = server.seen().len();
        mode.store(state, AtomicOrdering::SeqCst);
        let report = e.refresh(&group, Owner::Manual).await.unwrap();
        assert!(report.partial, "state {state}");
        assert_eq!((report.archived, report.pending_absent), (0, 0));
        assert_eq!(e.servers.get(&saved.id), Some(saved.clone()));
        let seen = server.seen();
        assert_eq!(seen.len() - before, expected_requests);
        assert!(seen[before..].iter().all(|r| r.path != "/saved"));
    }
    mode.store(0, AtomicOrdering::SeqCst);
    assert!(!e.refresh(&group, Owner::Manual).await.unwrap().partial);
    let back = e.servers.get(&saved.id).unwrap();
    assert!(back.missing_since.is_none() && back.archived.is_none());
}

/// AT-04-007: a range containing a perfectly valid key cannot start or finish the
/// missing-key grace period. The server sees real requests, not a prebuilt ParseReport.
#[tokio::test]
async fn partial_http_answers_never_replace_a_complete_subscription() {
    let mode = Arc::new(AtomicUsize::new(0));
    let current = mode.clone();
    let server = Server::start(move |_| {
        let body = format!("{KEY_A}\n{KEY_B}\n");
        let range = format!("bytes 0-{}/{}", KEY_A.len() - 1, body.len());
        match current.load(AtomicOrdering::SeqCst) {
            0 => reply("200 OK", &[], body.as_bytes()),
            1 => reply(
                "206 Partial Content",
                &[("content-range", &range)],
                KEY_A.as_bytes(),
            ),
            2 => reply("206 Partial Content", &[], KEY_A.as_bytes()),
            3 => reply("200 OK", &[("content-range", &range)], KEY_A.as_bytes()),
            4 => reply(
                "200 OK",
                &[("content-type", "Multipart/ByteRanges; boundary=x")],
                KEY_A.as_bytes(),
            ),
            _ => reply("226 IM Used", &[], KEY_A.as_bytes()),
        }
    })
    .await;
    let e = env();
    let id = e.import(&server.url("/feed")).await;
    let before = e.rows();
    assert_eq!(before.len(), 2);
    for status in 1..=5 {
        mode.store(status, AtomicOrdering::SeqCst);
        assert!(e.refresh(&id, Owner::Manual).await.is_err());
        assert_eq!(e.rows(), before, "failed representation {status}");
    }
    // Pre-existing evidence is not advanced to an archive, even past the grace period.
    e.servers
        .update(|doc| {
            doc.profiles[1].missing_since = Some(now_ms() - MISSING_GRACE_MS - 1);
            Ok(())
        })
        .unwrap();
    let pending = e.rows();
    mode.store(1, AtomicOrdering::SeqCst);
    assert!(e.refresh(&id, Owner::Manual).await.is_err());
    assert_eq!(
        e.group(&id).fetch.last_outcome,
        Some(FetchOutcome::Http(206))
    );
    assert_eq!(e.rows(), pending);
    mode.store(0, AtomicOrdering::SeqCst);
    let recovered = e.refresh(&id, Owner::Manual).await.unwrap();
    assert_eq!((recovered.updated, recovered.archived), (2, 0));
    assert!(e.rows().iter().all(|r| r.missing_since.is_none()));
}

/// Servers §3.1, §7 #14 / #15 (S-05, S-20, S-45): a URL creates a subscription group with the
/// provider's title; the same subscription pasted again (any form) refreshes it; another device
/// gets its own group; pasted keys go to the manual group.
#[tokio::test]
async fn pasting_imports_then_refreshes() {
    let e = env();
    let server = panel(Arc::new(Mutex::new(201))).await;
    let url = server.url("/sub/token");
    let out = e.paste(url.as_str(), ClientDevice::Pc).await.unwrap();
    let AddOutcome::Added {
        report, skipped, ..
    } = out
    else {
        panic!("{out:?}")
    };
    assert_eq!((report.added.len(), skipped.len()), (2, 0));
    assert_eq!(report.selected.as_ref(), report.added.first());
    let group = e.group(&report.group);
    assert_eq!(group.name, "ALL VPN");
    assert_eq!(group.status(now_ms()), GroupStatus::Active);

    // The same subscription in another form refreshes it. A wrapped form (`happ://add/<url>`) is
    // refused here only because the test panel listens on loopback: a link must not send the app
    // into the local network (finding phones-a11), while the plain address stays allowed.
    let wrapped = e
        .paste(&format!("happ://add/{url}"), ClientDevice::Pc)
        .await
        .unwrap_err();
    assert_eq!(
        wrapped.msg.as_ref().map(|m| &*m.key),
        Some("profiles.deeplink.localTarget")
    );
    let again = e
        .paste(&format!("  {url}\n"), ClientDevice::Pc)
        .await
        .unwrap();
    let AddOutcome::Refreshed {
        group: same,
        report: refreshed,
    } = again
    else {
        panic!("{again:?}")
    };
    assert_eq!(same, report.group);
    assert_eq!((refreshed.added.len(), refreshed.updated), (0, 2));

    let android = e.paste(url.as_str(), ClientDevice::Android).await.unwrap();
    let AddOutcome::Added { report: second, .. } = android else {
        panic!("{android:?}")
    };
    assert_ne!(second.group, report.group);
    assert_eq!(e.group(&second.group).device(), Some(ClientDevice::Android));
    // ru-2026 item 1: a new group names its device by the User-Agent, without the HWID headers.
    let last = server.seen().last().cloned().unwrap();
    assert_eq!(last.header("user-agent"), Some("Happ/4.10.1/Android"));
    assert_eq!(
        (last.header("x-hwid"), last.header("x-device-os")),
        (None, None)
    );

    let keys = e.paste(KEY_A, ClientDevice::Pc).await.unwrap();
    let AddOutcome::Added { report: manual, .. } = keys else {
        panic!("{keys:?}")
    };
    assert!(e.group(&manual.group).is_manual());
    assert_eq!(e.rows().len(), 5);
    let err = e.paste("no keys here", ClientDevice::Pc).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
}

/// AT-00-005 / AT-00-007, servers §7 #4, #8, #9: a failed or empty answer changes no row and keeps
/// the selection; the
/// typed outcome drives the status; a later success clears it; the provider title replaces a
/// host-derived name.
#[tokio::test]
async fn failures_keep_rows_and_selection() {
    let e = env();
    let mode = Arc::new(Mutex::new(200));
    let server = panel(mode.clone()).await;
    let id = e.import(&server.url("/feed")).await;
    assert_eq!(e.group(&id).name, "127.0.0.1");
    let (rows, active) = (e.rows(), e.servers.read(|d| d.active_profile_id.clone()));
    let success = e.group(&id).fetch.last_success_at;

    *mode.lock() = 500;
    let err = e.refresh(&id, Owner::Manual).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Network);
    assert_eq!(
        e.group(&id).fetch.last_outcome,
        Some(FetchOutcome::Http(500))
    );
    assert_eq!(e.group(&id).status(now_ms()), GroupStatus::Failed);
    assert_eq!(e.group(&id).fetch.last_success_at, success);

    *mode.lock() = 0;
    // A new group sends no HWID: an empty list suggests turning it on (ru-2026 item 1).
    let err = e.refresh(&id, Owner::Manual).await.unwrap_err();
    assert_eq!(err.user_msg().key, "servers.fetch.emptyListNoHwid");
    e.servers.set_group_send_hwid(&id, true).unwrap();
    let err = e.refresh(&id, Owner::Manual).await.unwrap_err();
    assert_eq!(err.user_msg().key, "servers.fetch.emptyList");
    assert_eq!(e.group(&id).status(now_ms()), GroupStatus::Expired);
    assert_eq!(e.rows(), rows);
    assert_eq!(e.servers.read(|d| d.active_profile_id.clone()), active);

    *mode.lock() = 200;
    let report = e.refresh(&id, Owner::Manual).await.unwrap();
    assert_eq!((report.added.len(), report.updated), (0, 2));
    assert_eq!(e.group(&id).status(now_ms()), GroupStatus::Active);
    assert_eq!(e.servers.read(|d| d.active_profile_id.clone()), active);

    *mode.lock() = 201;
    e.refresh(&id, Owner::Manual).await.unwrap();
    assert_eq!(
        e.group(&id).name,
        "ALL VPN",
        "a host-derived name follows the provider title"
    );
}

/// AT-00-003, servers §7 #10: the deadline records `Timeout` at that moment (status Unreachable,
/// not due again for the interval); a cancel returns promptly and records only the attempt time.
#[tokio::test]
async fn deadline_and_cancel_bookkeeping() {
    let mut e = env();
    let server = panel(Arc::new(Mutex::new(200))).await;
    let id = e.import(&server.url("/feed")).await;
    let rows = e.rows();
    server.set_delay(Duration::from_secs(30));
    let slow = fetcher(vec![Route::Direct]).with_request_timeout(Duration::from_secs(60));
    e.ctx = RefreshCtx {
        deadline: Duration::from_millis(400),
        ..RefreshCtx::new(Arc::new(slow), e.ctx.ops.clone())
    };
    let admitted = now_ms();
    let err = e.refresh(&id, Owner::Manual).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Timeout);
    let group = e.group(&id);
    assert_eq!(group.fetch.last_outcome, Some(FetchOutcome::Timeout));
    assert_eq!(group.status(now_ms()), GroupStatus::Unreachable);
    let at = group.fetch.last_attempt_at.unwrap();
    assert!(
        at >= admitted + 300,
        "stamped at the deadline, not at admission"
    );
    assert!(!is_due(&group, at + MIN) && is_due(&group, at + 30 * MIN));
    assert_eq!(e.rows(), rows);

    e.ctx.deadline = Duration::from_secs(120);
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        trigger.cancel();
    });
    let started = Instant::now();
    let err = e
        .servers
        .refresh_group(&e.ctx, &id, Owner::Manual, cancel)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Cancelled);
    assert!(started.elapsed() < Duration::from_millis(900));
    let after = e.group(&id);
    assert_eq!(
        after.fetch.last_outcome,
        Some(FetchOutcome::Timeout),
        "a cancel records no outcome"
    );
    assert!(after.fetch.last_attempt_at > Some(at));
    assert_eq!(e.rows(), rows);
}

/// Servers §7 #10: the deadline of a refresh whose group was re-pointed meanwhile (its device
/// changed: the Rust form of "URL replaced") writes nothing on the group.
#[tokio::test]
async fn deadline_after_a_device_change_writes_nothing() {
    let mut e = env();
    let server = panel(Arc::new(Mutex::new(200))).await;
    let id = e.import(&server.url("/feed")).await;
    server.set_delay(Duration::from_secs(30));
    let slow = fetcher(vec![Route::Direct]).with_request_timeout(Duration::from_secs(60));
    e.ctx = RefreshCtx {
        deadline: Duration::from_millis(400),
        ..RefreshCtx::new(Arc::new(slow), e.ctx.ops.clone())
    };
    let seen = server.seen().len();
    let (servers, ctx, gid) = (e.servers.clone(), e.ctx.clone(), id.clone());
    let run = tokio::spawn(async move {
        servers
            .refresh_group(&ctx, &gid, Owner::Manual, CancellationToken::new())
            .await
    });
    while server.seen().len() == seen {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let before = e.group(&id).fetch;
    e.servers
        .set_group_device(&id, ClientDevice::Android)
        .unwrap();
    let err = run.await.unwrap().unwrap_err();
    assert_eq!(err.kind, ErrorKind::Timeout);
    assert_eq!(e.group(&id).fetch, before);
}

/// AT-00-003, servers §7 #10: a manual refresh pre-empts a scheduled one; only the manual result
/// persists.
#[tokio::test]
async fn manual_refresh_preempts_the_scheduled_one() {
    let e = env();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let server = Server::start(move |_| match count.fetch_add(1, AtomicOrdering::SeqCst) {
        1 => None,
        _ => reply("200 OK", &[], format!("{KEY_A}\n{KEY_B}\n").as_bytes()),
    })
    .await;
    let id = e.import(&server.url("/feed")).await;
    let (servers, ctx, gid) = (e.servers.clone(), e.ctx.clone(), id.clone());
    let scheduled = tokio::spawn(async move {
        servers
            .refresh_group(&ctx, &gid, Owner::Schedule, CancellationToken::new())
            .await
    });
    while server.seen().len() < 2 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let report = e.refresh(&id, Owner::Manual).await.unwrap();
    assert_eq!(report.updated, 2);
    assert_eq!(
        scheduled.await.unwrap().unwrap_err().kind,
        ErrorKind::Cancelled
    );
    assert_eq!(
        e.group(&id).fetch.last_outcome,
        Some(FetchOutcome::Ok { partial: false })
    );
}

/// AT-00-007, servers §7 #10: a group deleted during the fetch is not resurrected (`Conflict`); a
/// rename made during the fetch survives the provider's title.
#[tokio::test]
async fn edits_during_a_fetch_win() {
    let e = env();
    let mode = Arc::new(Mutex::new(201));
    let server = panel(mode).await;
    let renamed = e.import(&server.url("/one")).await;
    let deleted = e.import(&server.url("/two")).await;
    server.set_delay(Duration::from_millis(500));
    for (id, edit) in [(&renamed, 0), (&deleted, 1)] {
        let (servers, ctx, gid) = (e.servers.clone(), e.ctx.clone(), id.clone());
        let seen = server.seen().len();
        let run = tokio::spawn(async move {
            servers
                .refresh_group(&ctx, &gid, Owner::Manual, CancellationToken::new())
                .await
        });
        while server.seen().len() == seen {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if edit == 0 {
            e.servers.rename_group(id, "Mine").unwrap();
            run.await.unwrap().unwrap();
            assert_eq!(e.group(id).name, "Mine");
        } else {
            e.servers.delete_group(id, true).unwrap();
            let err = run.await.unwrap().unwrap_err();
            assert_eq!(err.user_msg().key, "servers.refresh.groupChanged");
            assert!(e.servers.read(|d| d.group(id).is_none()));
            assert!(e.rows().iter().all(|r| &r.group_id != id));
        }
    }
}

/// Speed audit ops2: a refresh remembers the route that brought the servers, and the next
/// refresh of the group asks it first.
#[tokio::test]
async fn a_refresh_remembers_its_route() {
    let e = env();
    let server = panel(Arc::new(Mutex::new(200))).await;
    let id = e.import(&server.url("/feed")).await;
    e.servers
        .refresh_group(&e.ctx, &id, Owner::Manual, CancellationToken::new())
        .await
        .unwrap();
    let note = e.servers.read(|doc| doc.fetch_note(&id).cloned()).unwrap();
    assert_eq!(note.route.as_deref(), Some("direct"));
    let (_, req) = e.servers.refresh_request(&id).unwrap();
    assert_eq!(req.prefer_route.as_deref(), Some("direct"));
}

/// Speed audit ops7: due groups queue per host, in their order.
#[test]
fn due_groups_queue_per_host() {
    let due = [("a", "x.example"), ("b", "y.example"), ("c", "x.example")]
        .map(|(id, host)| (GroupId::from(id), host.to_owned()));
    let queues = super::by_host(due.to_vec());
    let ids: Vec<Vec<&str>> = (queues.iter())
        .map(|q| q.iter().map(|id| id.0.as_str()).collect())
        .collect();
    assert_eq!(ids, [vec!["a", "c"], vec!["b"]]);
}

/// Speed audit ops7: two slow panels on two hosts are refreshed side by side, one sweep.
#[tokio::test]
async fn a_sweep_refreshes_two_hosts_at_once() {
    let e = env();
    let mut servers = Vec::new();
    for host in ["127.0.0.1", "localhost"] {
        let server = panel(Arc::new(Mutex::new(200))).await;
        let url = Url::parse(&format!("http://{host}:{}/feed", server.addr.port())).unwrap();
        e.import(&url).await;
        server.set_delay(Duration::from_millis(600));
        servers.push(server);
    }
    e.servers
        .update(|doc| {
            for g in &mut doc.groups {
                g.fetch.last_attempt_at = Some(now_ms() - 31 * MIN);
            }
            Ok(())
        })
        .unwrap();
    let started = std::time::Instant::now();
    let report = e.servers.sweep(&e.ctx, &CancellationToken::new()).await;
    assert_eq!(report.refreshed, 2);
    assert!(
        started.elapsed() < Duration::from_millis(1100),
        "{:?}",
        started.elapsed()
    );
}

/// Servers §7 #9: a sweep over [500, empty, ok] reports one refresh and two failures; the
/// scheduler stops promptly on shutdown.
#[tokio::test]
async fn sweep_counts_and_scheduler_stops() {
    let e = env();
    let modes = [
        Arc::new(Mutex::new(200)),
        Arc::new(Mutex::new(200)),
        Arc::new(Mutex::new(200)),
    ];
    let mut servers = Vec::new();
    for mode in &modes {
        let server = panel(mode.clone()).await;
        e.import(&server.url("/feed")).await;
        servers.push(server);
    }
    *modes[0].lock() = 500;
    *modes[1].lock() = 0;
    e.servers
        .update(|doc| {
            for g in &mut doc.groups {
                g.fetch.last_attempt_at = Some(now_ms() - 31 * MIN);
            }
            Ok(())
        })
        .unwrap();
    let report = e.servers.sweep(&e.ctx, &CancellationToken::new()).await;
    assert_eq!(
        report,
        SweepReport {
            refreshed: 1,
            failed: 2
        }
    );
    let again = e.servers.sweep(&e.ctx, &CancellationToken::new()).await;
    assert_eq!(again, SweepReport::default(), "nothing is due right after");

    let shutdown = CancellationToken::new();
    let handle = e.servers.spawn_scheduler(e.ctx.clone(), shutdown.clone());
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn a_cancelled_paste_never_writes_even_when_parsing_finishes_later() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let e = env();
        let mut events = e.servers.subscribe();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let err = e
            .servers
            .add_from_input(&e.ctx, KEY_A, None, ClientDevice::Pc, cancel)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Cancelled);

        // Occupy the only worker until the caller has cancelled the queued parse.
        let (release, wait) = std::sync::mpsc::channel();
        let (ready, started) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            ready.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(10)).unwrap();
        });
        started.await.unwrap();
        let (servers, ctx) = (e.servers.clone(), e.ctx.clone());
        let mut operations = ctx.ops.subscribe();
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let run = tokio::spawn(async move {
            servers
                .add_from_input(&ctx, KEY_B, None, ClientDevice::Pc, token)
                .await
        });
        let meta = tokio::time::timeout(Duration::from_secs(2), operations.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!format!("{meta:?}").contains(KEY_B));
        tokio::task::yield_now().await;
        cancel.cancel();
        let err = tokio::time::timeout(Duration::from_secs(2), run)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Cancelled);
        release.send(()).unwrap();
        blocker.await.unwrap();
        e.ctx.ops.close().await;
        assert!(events.try_recv().is_err());
        assert!(e.rows().is_empty());
        assert!(!e._dir.0.join("profiles.json").exists());
    });
}

#[tokio::test]
async fn legacy_import_yields_to_a_list_created_while_fetching() {
    let e = env();
    let servers = e.servers.clone();
    let panel = Server::start(move |_| {
        let target = crate::store::AddTarget::Keys {
            group: None,
            device: ClientDevice::Pc,
        };
        servers
            .add(vec![vless("Mine", "mine.example", 443, UUID_C)], target)
            .unwrap();
        reply("200 OK", &[], KEY_A.as_bytes())
    })
    .await;
    let direct = LegacyDirect {
        input: Secret::new(panel.url("/legacy").as_str()),
        selected: 1,
    };
    let result = e
        .servers
        .import_legacy_direct(&e.ctx, &direct, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result, None);
    assert_eq!(e.rows().len(), 1);
    assert_eq!(e.servers.active().unwrap().row.name, "Mine");
    assert_eq!(e.servers.read(|doc| doc.groups.len()), 1);
}

/// Storage spec §7.3 `import_legacy_direct`: the old single-key input goes in like a paste (keys
/// parsed, a subscription fetched as `pc`), the old selected index picks the selection (clamped),
/// and a list that is not empty any more is left alone.
#[tokio::test]
async fn legacy_direct_input_goes_in_like_a_paste() {
    use crate::legacy::LegacyDirect;
    let direct = |input: String, selected| LegacyDirect {
        input: Secret::new(input),
        selected,
    };
    let e = env();
    let keys = direct(format!("{KEY_A}\n{KEY_B}"), 1);
    let cancel = CancellationToken::new;
    let out = e
        .servers
        .import_legacy_direct(&e.ctx, &keys, cancel())
        .await;
    let Ok(Some(AddOutcome::Added { report, .. })) = out else {
        panic!("{out:?}")
    };
    assert_eq!(report.added.len(), 2);
    let active = e.servers.active().unwrap();
    assert_eq!((&active.row.id, active.fallback), (&report.added[1], false));
    let again = e
        .servers
        .import_legacy_direct(&e.ctx, &keys, cancel())
        .await;
    assert_eq!(again.unwrap(), None, "only into an empty list");

    let e = env();
    let server = panel(Arc::new(Mutex::new(200))).await;
    let feed = direct(server.url("/sub/token").to_string(), 7);
    let out = e
        .servers
        .import_legacy_direct(&e.ctx, &feed, cancel())
        .await;
    let Ok(Some(AddOutcome::Added { report, .. })) = out else {
        panic!("{out:?}")
    };
    assert!(!e.group(&report.group).is_manual());
    assert_eq!(e.group(&report.group).device(), Some(ClientDevice::Pc));
    let active = e.servers.active().unwrap().row.id;
    assert_eq!(
        Some(&active),
        report.added.last(),
        "index clamped to the list"
    );
}

/// twire-a1: an answer that adds keys and turns the provider's `fragmentation-*` headers on
/// seeds the new keys from its own headers, not from the previous answer's; known keys keep
/// what they had.
#[tokio::test]
async fn new_keys_take_the_headers_of_their_own_answer() {
    let e = env();
    let second = Arc::new(Mutex::new(false));
    let answers = second.clone();
    let server = Server::start(move |_| {
        if *answers.lock() {
            let list = format!("{KEY_A}\n{KEY_B}\n");
            reply("200 OK", &[("fragmentation-enable", "1")], list.as_bytes())
        } else {
            reply("200 OK", &[], format!("{KEY_A}\n").as_bytes())
        }
    })
    .await;
    let id = e.import(&server.url("/sub/token")).await;
    *second.lock() = true;
    e.refresh(&id, Owner::Manual).await.unwrap();
    let rows = e.rows();
    assert_eq!(rows.len(), 2);
    let seeded: Vec<_> = rows.iter().map(|r| r.tls_tricks).collect();
    let strong = Some(crate::model::RowTricks::Set(
        vpnte_profiles::model::TlsTricks::STRONG,
    ));
    assert_eq!(seeded, [None, strong], "the new key, from this answer");
}
