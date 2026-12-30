use std::time::Duration;

use vpnte_probes::leak::{CheckStatus, check, summarize};
use vpnte_tunnel::api::{ProxyEndpoint, SessionEndpoints};

use super::*;

fn status(capture: Option<CaptureKind>, proxy_port: Option<u16>) -> TunStatus {
    TunStatus {
        running: capture.is_some(),
        capture,
        session: capture.map(|_| SessionEndpoints {
            clash_port: 9090,
            clash_secret: "0".repeat(32),
            direct: ProxyEndpoint {
                port: 9091,
                user: "u".into(),
                pass: "p".into(),
            },
            probe: None,
            tun_luid: None,
            tun_alias: None,
            proxy_port,
            logs: Vec::new(),
        }),
        ..TunStatus::default()
    }
}

#[test]
fn upstream_uses_the_session_address_not_new_settings_or_unrelated_credentials() {
    let (proxy, _) =
        vpnte_core::settings::ProxyOverride::parse("http://alice:private-key@127.0.0.1:8123")
            .unwrap();
    let s = Settings {
        connection_mode: ConnectionMode::LocalProxy,
        proxy_type: ProxyKind::Http,
        proxy_override: Some(proxy.clone()),
        ..Default::default()
    };
    let configured = upstream_mode(&s, &TunStatus::default());
    assert_eq!(
        configured,
        Mode::LocalProxy {
            upstream: Some(proxy.route(ProxyKind::Http))
        }
    );
    assert!(!format!("{configured:?}").contains("private-key"));
    let mut up = TunStatus {
        running: true,
        mode: Some(ModeKind::LocalProxy),
        proxy_type: Some(ProxyKind::Http),
        proxy_addr: Some("127.0.0.1:8990".into()),
        ..TunStatus::default()
    };
    let addr = HostPort::parse("127.0.0.1:8990").unwrap();
    assert_eq!(
        upstream_mode(&s, &up),
        Mode::LocalProxy {
            upstream: Some(Route::proxy(ProxyKind::Http, &addr, None))
        }
    );
    up.proxy_addr = None;
    assert_eq!(upstream_mode(&s, &up), Mode::Unavailable);
    up.mode = Some(ModeKind::DirectVpn);
    assert_eq!(upstream_mode(&s, &up), Mode::DirectVpn);
}

#[tokio::test]
async fn a_quiet_sidecar_cannot_hide_a_missing_or_empty_capture_log() {
    let temp = crate::api_settings::test_support::TempDir::new("capture-log");
    let main = temp.0.join("sing-box.log");
    let side = temp.0.join("xray-a.log");
    let read = || engine_log(vec![main.clone(), side.clone()]);
    std::fs::write(&side, "INFO started\n").unwrap();
    assert_eq!(read().await, None);
    std::fs::write(&main, "  \n").unwrap();
    assert_eq!(read().await, None);
    std::fs::write(&side, "ERROR [1] outbound/vless: connection failed\n").unwrap();
    let lines = read().await.unwrap();
    assert_eq!(
        check::engine_log_item(Some(&lines), true).status,
        CheckStatus::Warn
    );
    std::fs::write(&side, "").unwrap();
    std::fs::write(&main, "INFO [1] sing-box started\n").unwrap();
    let lines = read().await.unwrap();
    assert_eq!(
        check::engine_log_item(Some(&lines), true).status,
        CheckStatus::Ok
    );
}

/// Re-check item 12c: the proxy capture's own inbound is the session route; under the TUN
/// a direct request already rides the tunnel, and idle there is none.
#[test]
fn the_session_route_is_the_proxy_capture_inbound() {
    let route = session_route(&status(Some(CaptureKind::Proxy), Some(20808)));
    assert_eq!(
        route.map(|r| r.label()).as_deref(),
        Some("socks5h://127.0.0.1:20808")
    );
    assert_eq!(session_route(&status(Some(CaptureKind::Tun), None)), None);
    assert_eq!(session_route(&status(None, None)), None);
}

#[test]
fn stopped_endpoints_cannot_be_used_for_pings_or_downloads() {
    let mut tun = status(Some(CaptureKind::Tun), None);
    assert!(net_path(&tun).tun_direct.is_some());
    tun.running = false;
    assert!(net_path(&tun).tun_direct.is_none());
    let mut soft = status(Some(CaptureKind::Proxy), Some(20808));
    assert!(session_route(&soft).is_some());
    soft.running = false;
    assert!(session_route(&soft).is_none());
}

#[test]
fn only_a_current_completed_test_can_describe_an_active_tunnel() {
    let mut tun = status(Some(CaptureKind::Tun), None);
    let mut settings = Settings {
        kill_switch: KillSwitchLevel::Standard,
        ..Settings::default()
    };
    let mut sample = SelfTestResult {
        at: 150,
        kill_switch: KillSwitchLevel::Standard,
        default_v4: None,
        probes: Vec::new(),
        inspection_complete: true,
        cross_checked: true,
        services_disagree: None,
        cancelled: false,
        default_direct: false,
    };
    assert!(!current_sample(&tun, &settings, &sample));
    tun.started_at = Some(100);
    assert!(current_sample(&tun, &settings, &sample));
    sample.at = 99;
    assert!(!current_sample(&tun, &settings, &sample));
    sample.at = 150;
    sample.cancelled = true;
    assert!(!current_sample(&tun, &settings, &sample));
    sample.cancelled = false;
    settings.kill_switch = KillSwitchLevel::Strict;
    assert!(!current_sample(&tun, &settings, &sample));
    settings.kill_switch = KillSwitchLevel::Standard;
    tun.running = false;
    assert!(!current_sample(&tun, &settings, &sample));
}

/// Owner logs O-4: a session in the helper service has its engine lines read through the
/// pipe (its folder is SYSTEM and Administrators only), one of this process from its files,
/// none while idle; the pipe's lines are cut to what a file read takes.
#[test]
fn the_engine_lines_come_from_where_the_engines_run() {
    let mut tun = status(Some(CaptureKind::Tun), None);
    if let Some(s) = tun.session.as_mut() {
        s.logs = ["sing-box.log", "xray-a.log", "other.log"]
            .map(|f| PathBuf::from(r"C:\data\logs").join(f))
            .to_vec();
    }
    assert_eq!(
        EngineLogs::of(&tun, true),
        EngineLogs::Service(vec![EngineLog::SingBox, EngineLog::XrayA])
    );
    let files = tun
        .session
        .as_ref()
        .map(|s| s.logs.clone())
        .unwrap_or_default();
    assert_eq!(EngineLogs::of(&tun, false), EngineLogs::Files(files));
    assert_eq!(EngineLogs::of(&status(None, None), true), EngineLogs::None);
    let long = vec!["x".repeat(40 * 1024), "y".repeat(30 * 1024), "z".into()];
    assert_eq!(recent(long), vec!["y".repeat(30 * 1024), "z".to_owned()]);
}

/// psmart-a1/b6: a refresh that failed while a session came up is tried again through it at
/// once (no toast first); not when the session's route was the one that failed, when the
/// user's route choice excludes it, or when the refresh did not fail.
#[test]
fn a_session_that_came_up_during_a_failed_refresh_gets_a_retry() {
    use vpnte_core::settings::BootstrapRouteMode;
    use vpnte_engine::routing::rulesets::RefreshFault;
    let idle = RefreshSettings::from_settings(&Settings::default());
    let failed = RefreshOutcome::Failed(RefreshFault::Download {
        file: "geoip-ru.srs".into(),
    });
    let up = status(Some(CaptureKind::Proxy), Some(20808));
    let none = status(None, None);
    assert!(retry_through_session(&idle, &failed, &none, &up));
    assert!(!retry_through_session(&idle, &failed, &none, &none));
    assert!(!retry_through_session(
        &idle,
        &RefreshOutcome::Fresh,
        &none,
        &up
    ));
    let through = RefreshSettings {
        session: session_route(&up),
        ..idle.clone()
    };
    assert!(
        !retry_through_session(&through, &failed, &up, &up),
        "it was tried"
    );
    let direct_only = RefreshSettings {
        bootstrap: BootstrapRouteMode::Direct,
        ..idle
    };
    assert!(!retry_through_session(&direct_only, &failed, &none, &up));
}

/// fixlists-a4: a Tunnel session that came up while a refresh failed is tried at once (the
/// app's own downloads ride its TUN), whatever the route choice; one that ran already is not.
#[test]
fn a_tunnel_session_that_came_up_during_a_failed_refresh_gets_a_retry() {
    use vpnte_core::settings::BootstrapRouteMode;
    use vpnte_engine::routing::rulesets::RefreshFault;
    let direct_only = RefreshSettings {
        bootstrap: BootstrapRouteMode::Direct,
        ..RefreshSettings::from_settings(&Settings::default())
    };
    let failed = RefreshOutcome::Failed(RefreshFault::Download {
        file: "geoip-ru.srs".into(),
    });
    let (none, tun) = (status(None, None), status(Some(CaptureKind::Tun), None));
    assert!(retry_through_session(&direct_only, &failed, &none, &tun));
    assert!(
        !retry_through_session(&direct_only, &failed, &tun, &tun),
        "it ran already"
    );
    let restarted = TunStatus {
        started_at: Some(2_000),
        ..tun.clone()
    };
    assert!(retry_through_session(
        &direct_only,
        &failed,
        &tun,
        &restarted
    ));
    let updated = RefreshOutcome::Updated {
        generation: "gen-1".into(),
    };
    assert!(!retry_through_session(&direct_only, &updated, &none, &tun));
}

/// p-tails-a: new Smart RU lists are a journal event; a refresh that changed nothing is not
/// (a failed one reaches the journal through its toast).
#[test]
fn new_lists_are_a_journal_event() {
    use vpnte_engine::routing::rulesets::RefreshFault;
    let dir = crate::api_settings::test_support::TempDir::new("probe-journal");
    let fault = RefreshFault::Download {
        file: "geoip-ru.srs".into(),
    };
    for outcome in [RefreshOutcome::Fresh, RefreshOutcome::Failed(fault)] {
        crate::svc_journal::smart_ru_refreshed(&dir.0, &outcome);
    }
    let journal = crate::svc_journal::Journal::open(&dir.0);
    assert!(journal.records().is_empty());
    let updated = RefreshOutcome::Updated {
        generation: "gen-1".into(),
    };
    crate::svc_journal::smart_ru_refreshed(&dir.0, &updated);
    let keys: Vec<String> = (journal.records().iter())
        .map(|r| r.title.key.to_string())
        .collect();
    assert_eq!(keys, ["app.journal.smartRu.updated"]);
}

/// A session start wakes the refresh (its route may reach the lists); other changes do not.
#[tokio::test]
async fn a_session_start_wakes_the_refresh() {
    let (tx, mut rx) = watch::channel(status(None, None));
    let waiting = tokio::spawn(async move { session_started(&mut rx).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    tx.send_replace(status(None, None));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiting.is_finished(), "not running yet");
    tx.send_replace(status(Some(CaptureKind::Proxy), Some(20808)));
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("woken")
        .expect("task");
}

/// A loopback stand-in for the session's Clash API: answers every request with `body`.
async fn clash_answering(body: String) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let body = body.clone();
            tokio::spawn(async move {
                let (mut buf, mut head) = (vec![0u8; 4096], Vec::new());
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn conn(host: &str, dst: &str, process: &str, chain: &str, rule: &str) -> serde_json::Value {
    serde_json::json!({
        "id": "1", "upload": 0, "download": 0, "start": "", "chains": [chain], "rule": rule,
        "metadata": {
            "network": "tcp", "type": "tun/tun-in", "sourceIP": "172.19.0.1",
            "sourcePort": "50000", "destinationIP": dst, "destinationPort": "443",
            "host": host, "processPath": process,
        },
    })
}

/// Lab live-13 L13-1: a Tunnel check read «—» because the direct-out audit was never wired
/// and the self-test, which runs only with the kill switch on, counted as missing. The
/// session's open connections are audited now (a rule's direct route and our own cores are
/// expected) and the self-test out of its mode is informational: a clean session reads «Нет».
#[tokio::test]
async fn a_clean_tunnel_session_reads_no_leaks() {
    let browser = r"C:\Apps\browser.exe";
    let xray = r"C:\Program Files\VPN Tunnel Enforcer Service\resources\xray.exe";
    // Public destinations: the audit leaves private and documentation ranges out.
    let body = serde_json::json!({
        "downloadTotal": 0, "uploadTotal": 0,
        "connections": [
            conn("ya.ru", "77.88.55.242", browser, "direct-out", "rule_set=geoip-ru => route(direct-out)"),
            conn("", "185.12.13.14", xray, "direct-out", "process_path_regex => route(direct-out)"),
            conn("example.com", "93.184.215.14", browser, "proxy-out", "final"),
        ],
    });
    let mut tun = status(Some(CaptureKind::Tun), None);
    let port = clash_answering(body.to_string()).await;
    if let Some(s) = tun.session.as_mut() {
        s.clash_port = port;
    }
    let settings = Settings {
        kill_switch: KillSwitchLevel::Off,
        smart_ru_split: true,
        ..Settings::default()
    };
    let input = check_input(
        &settings,
        &tun,
        IpEvidence::default(),
        None,
        EngineLogs::None,
    )
    .await;
    let audit = input
        .direct
        .clone()
        .expect("the session's connections were read");
    assert_eq!(
        (
            audit.by_rule,
            audit.smart_ru,
            audit.core,
            audit.leaked_count
        ),
        (1, 1, 1, 0)
    );
    assert!(!input.self_test_applies);
    let items = [
        check::ipv6_item(None, Some(&[]), true),
        check::self_test_item(input.self_test.as_ref(), input.self_test_applies),
        check::direct_out_item(input.direct.as_ref(), true),
    ];
    assert_eq!(summarize(&items), CheckStatus::Ok);
    // With the kill switch on the self-test belongs to the session (until its first run the
    // card stays «not checked»); Proxy mode has nothing to self-test.
    let on = Settings {
        kill_switch: KillSwitchLevel::Standard,
        ..settings
    };
    assert!(self_test_applies(&tun, &on));
    let proxy = status(Some(CaptureKind::Proxy), Some(20808));
    assert!(!self_test_applies(&proxy, &on));
    // A port from the snapshot alone cannot authorize an HTTP request.
    assert_eq!(capture_path(&proxy, false).await, Capture::Unknown);
    assert!(
        recheck_capture(Capture::Proxy(Some(20808)), &proxy)
            .await
            .is_err()
    );
}

/// An engine that does not answer leaves the audit unknown, never a pass.
#[tokio::test]
async fn an_unanswered_audit_is_not_a_pass() {
    let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = dead.local_addr().expect("addr").port();
    drop(dead);
    let mut tun = status(Some(CaptureKind::Tun), None);
    if let Some(s) = tun.session.as_mut() {
        s.clash_port = port;
    }
    assert_eq!(direct_audit(&tun, false).await, None);
    assert_eq!(direct_audit(&status(None, None), false).await, None);
}
