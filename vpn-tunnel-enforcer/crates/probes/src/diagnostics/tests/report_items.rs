//! Report item builders (systemDiagnostics.test.ts, systemDiagnostics.logging.test.ts).
use std::net::IpAddr;

use vpnte_base::Msg;
use vpnte_base::types::Verdict;

use crate::diagnostics::checks::{self, Finding, Hy2Facts, ProfileFacts, ProxyState};
use crate::diagnostics::endpoints::ENDPOINTS;
use crate::diagnostics::sysinfo::{ServiceRow, ServiceStart};
use crate::diagnostics::{Category, CheckItem, summarize};

/// `isBenignSingBoxLogNoise` vectors: routine lines are no errors here, as in the leak check
/// (one definition since owner logs O-3).
#[test]
fn benign_engine_noise() {
    let benign = [
        "ERROR[0012] connection: connection upload closed: raw-read tcp4: An existing connection was forcibly closed by the remote host.",
        "ERROR[0013] connection: connection download closed: context canceled",
        "INFO[0014] router: failed to search process: Access is denied.",
        "INFO[0014] [3402671] router: failed to search process: Access is denied.",
        "protocol error: received DATA after END_STREAM",
    ];
    let real = [
        "ERROR[0015] outbound/vless[proxy-out]: connection to server failed: i/o timeout",
        "ERROR[0016] router: failed to initialize rule-set geoip-ru: file missing",
    ];
    let lines: Vec<&str> = benign
        .iter()
        .chain(real.iter())
        .copied()
        .chain(["INFO started"])
        .collect();
    assert_eq!(
        crate::leak::check::summarize_engine_log(lines).errors,
        real.to_vec()
    );
}

#[test]
fn app_log_counts_only_fresh_problems() {
    use vpnte_core::logging::Problem;
    let p = |at, msg: &str| Problem {
        at,
        level: tracing::Level::WARN,
        target: "vpnte_x".into(),
        msg: msg.into(),
    };
    let now = 10_000_000;
    let item = checks::app_log_item(
        &[
            p(now - checks::FRESH_PROBLEM_MS - 1, "old"),
            p(now - 1_000, "token=SECRET-TOKEN-VALUE"),
        ],
        now,
    );
    assert_eq!(
        (item.verdict, item.value.args[0].1.as_str()),
        (Some(Verdict::Warn), "1")
    );
    assert!(!item.details.join(" ").contains("SECRET-TOKEN-VALUE"));
    assert_eq!(checks::app_log_item(&[], now).verdict, Some(Verdict::Ok));
}

#[test]
fn app_log_window_excludes_future_or_extreme_times() {
    use vpnte_core::logging::Problem;
    let at = |at| Problem {
        at,
        level: tracing::Level::WARN,
        target: "app".into(),
        msg: "fixture".into(),
    };
    let now = 10_000_000;
    for ts in [
        now + 1,
        i64::MAX,
        i64::MIN,
        now - checks::FRESH_PROBLEM_MS - 1,
    ] {
        let item = checks::app_log_item(&[at(ts)], now);
        assert_eq!(
            item.verdict,
            Some(Verdict::Ok),
            "unexpected fresh time {ts}"
        );
        assert!(item.details.is_empty());
    }
    let boundary = [at(now - checks::FRESH_PROBLEM_MS), at(now)];
    let item = checks::app_log_item(&boundary, now);
    assert_eq!(item.verdict, Some(Verdict::Warn));
    assert_eq!(item.details.len(), 2);
}

fn bulk(n: usize) -> Vec<CheckItem> {
    (0..n)
        .map(|i| {
            CheckItem::new(
                format!("info-{i}"),
                Category::App,
                "probes.diag.app.label",
                None,
                Msg::new("v"),
            )
        })
        .collect()
}

/// AT-00-005 / F-143: only warn / fail items become finding rows, redacted and bounded.
#[test]
fn findings_are_redacted_and_bounded() {
    let measured = CheckItem::new(
        "exits",
        Category::Routing,
        "label",
        Some(Verdict::Warn),
        Msg::new("probes.routing.thirdExit").arg("vpn", "8.8.4.4"),
    )
    .details(vec!["9.9.9.9".into()], 1);
    let logged = checks::findings(&[measured]);
    assert_eq!(logged[0].reason, "probes.routing.thirdExit");
    assert!(!format!("{logged:?}").contains("8.8.4.4"));
    let mut items = bulk(35);
    items.push(
        CheckItem::new(
            "dns-resolve",
            Category::Network,
            "probes.diag.dns.label",
            Some(Verdict::Warn),
            Msg::new("probes.diag.dns.failed"),
        )
        .details(vec!["token=PRIVATE-TOKEN".into()], 4),
    );
    items.push(
        CheckItem::new(
            "endpoint-google",
            Category::Internet,
            "probes.diag.endpoint.google",
            Some(Verdict::Fail),
            Msg::new("x"),
        )
        .details(
            vec!["vless://3f1c2b7e-0000-4000-8000-0123456789ab@example.test:443".into()],
            4,
        ),
    );
    items.push(
        CheckItem::new("proxy-current", Category::Proxy, "probes.diag.proxy.label", Some(Verdict::Fail), Msg::new("x"))
            .details(vec!["env:ALL_PROXY=socks5h://private-user:PRIVATE-PROXY-PASSWORD@proxy.example.test:1080".into()], 4),
    );
    let rows: Vec<Finding> = checks::findings(&items);
    assert_eq!(
        rows.iter().map(|f| f.check.as_str()).collect::<Vec<_>>(),
        ["dns-resolve", "endpoint-google", "proxy-current"]
    );
    let all = format!("{rows:?}");
    for secret in [
        "PRIVATE-TOKEN",
        "3f1c2b7e",
        "example.test",
        "private-user",
        "PRIVATE-PROXY-PASSWORD",
    ] {
        assert!(!all.contains(secret), "{secret} leaked: {all}");
    }
    let long = CheckItem::new(
        "x",
        Category::Logs,
        "probes.diag.appLog.label",
        Some(Verdict::Warn),
        Msg::new("v"),
    )
    .details(vec!["a".repeat(9_000)], 1);
    assert!(format!("{:?}", checks::findings(&[long])).len() < 200);
    let unknown = CheckItem::new(
        "custom",
        Category::Profile,
        "label",
        Some(Verdict::NotChecked),
        Msg::new("auth")
            .arg("code", 403)
            .arg("name", "Private label"),
    )
    .details(vec!["name=Private label".into()], 1);
    let logged = checks::findings(&[unknown]);
    assert_eq!(logged[0].code, Some(403));
    assert!(!format!("{logged:?}").contains("Private label"));
    // Healthy only: summary ok, no rows.
    let mut healthy = bulk(3);
    healthy.push(CheckItem::new(
        "adapters",
        Category::Network,
        "probes.diag.adapters.label",
        Some(Verdict::Ok),
        Msg::new("v"),
    ));
    assert_eq!(summarize(&healthy), Verdict::Ok);
    assert!(checks::findings(&healthy).is_empty());
}

#[test]
fn proxy_rows_never_carry_credentials() {
    assert_eq!(
        checks::strip_userinfo("socks5://user:pa:ss@127.0.0.1:1080"),
        "socks5://127.0.0.1:1080"
    );
    assert_eq!(
        checks::strip_userinfo("http://127.0.0.1:8080"),
        "http://127.0.0.1:8080"
    );
    let sp = crate::local_proxy::SystemProxy {
        wininet: None,
        winhttp: Some(None),
        env: vec![("ALL_PROXY".into(), "socks5://u:p@127.0.0.1:1080".into())],
    };
    let rows = checks::system_proxy_rows(&sp);
    assert_eq!(
        rows,
        [
            "env:ALL_PROXY=socks5://127.0.0.1:1080",
            "winhttp=direct",
            "wininet=unreadable"
        ]
    );
}

/// Direct VPN idle is informational; an unrelated tunnel cannot prove an upstream proxy.
#[test]
fn proxy_item_states() {
    let v = |s: ProxyState| {
        let i = checks::proxy_item(&s, Vec::new());
        (i.verdict, i.value.key.into_owned())
    };
    assert_eq!(
        v(ProxyState::DirectVpn(false)),
        (None, "probes.diag.proxy.directVpnIdle".into())
    );
    assert_eq!(
        v(ProxyState::DirectVpn(true)),
        (None, "probes.diag.proxy.directVpnUnused".into())
    );
    assert_eq!(
        v(ProxyState::Missing {
            external_tunnel: true,
            listeners: 0
        })
        .0,
        Some(Verdict::NotChecked)
    );
    assert_eq!(
        v(ProxyState::Missing {
            external_tunnel: false,
            listeners: 2
        }),
        (Some(Verdict::Warn), "probes.diag.proxy.notSelected".into())
    );
    assert_eq!(
        v(ProxyState::Missing {
            external_tunnel: false,
            listeners: 0
        })
        .0,
        Some(Verdict::Warn)
    );
    assert_eq!(
        v(ProxyState::Probed {
            addr: "127.0.0.1:7890 (http)".into(),
            open: false
        })
        .0,
        Some(Verdict::Fail)
    );
    assert_eq!(
        v(ProxyState::Probed {
            addr: "127.0.0.1:7890 (http)".into(),
            open: true
        })
        .0,
        Some(Verdict::Ok)
    );
}

#[test]
fn client_names_and_typical_ports_are_not_evidence_of_working_or_failed_proxies() {
    let running = [crate::diagnostics::ProcessRow {
        name: "xray.exe".into(),
        pid: 34,
    }];
    let listeners = [crate::diagnostics::ListenerInfo {
        process: "new-client".into(),
        pid: 34,
        addr: "127.0.0.1:1080".parse().unwrap(),
    }];
    for rows in [
        checks::client_items(Some(&listeners), Some(&running), false),
        checks::client_items(Some(&[]), Some(&[]), false),
    ] {
        assert!(rows.iter().all(|i| i.verdict.is_none()));
    }
    for row in checks::client_items(None, None, false) {
        assert_eq!(row.verdict, Some(Verdict::NotChecked));
        assert_eq!(row.value.key, "probes.diag.readFailed");
    }
    assert!(
        checks::adapter_items(&Err("access denied".into()))
            .iter()
            .all(|i| i.verdict == Some(Verdict::NotChecked))
    );
}

/// `buildActiveProfileDiagnosticItems` vectors, over the facts the app takes from the profile.
#[test]
fn profile_item() {
    let locked = checks::profile_item(Err(&Msg::new("locked")));
    assert_eq!(locked.verdict, Some(Verdict::NotChecked));
    assert_eq!(locked.value.key, "locked");
    let none = checks::profile_item(Ok(None));
    assert_eq!(
        (none.id.as_str(), none.verdict, none.value.key.as_ref()),
        (
            "active-profile-capabilities",
            None,
            "probes.diag.profile.none"
        )
    );

    let naive = ProfileFacts {
        name: "Naive".into(),
        protocol: "naive".into(),
        stealth: "ech".into(),
        tls: true,
        ech: true,
        ..Default::default()
    };
    let item = checks::profile_item(Ok(Some(&naive)));
    assert_eq!(item.verdict, None);
    assert!(item.details.contains(&"echConfigured=true".to_owned()));
    assert!(
        item.value
            .args
            .iter()
            .any(|(k, v)| k == "protocol" && v == "naive")
    );

    let hy2 = ProfileFacts {
        name: "HY2".into(),
        protocol: "hysteria2".into(),
        stealth: "tls".into(),
        tls: true,
        hy2: Some(Hy2Facts {
            obfs: None,
            server_ports: Some("8443:8450".into()),
            hop_interval: Some("30s".into()),
        }),
        warnings: vec![Msg::new("profiles.caps.udpOnTcpOnly")],
        ..Default::default()
    };
    let item = checks::profile_item(Ok(Some(&hy2)));
    assert_eq!(item.verdict, Some(Verdict::Warn));
    for row in [
        "hy2Transport=QUIC/UDP",
        "hy2ServerPorts=8443:8450",
        "hy2HopInterval=30s",
    ] {
        assert!(item.details.contains(&row.to_owned()), "{row}");
    }
    assert_eq!(item.notes, vec![Msg::new("profiles.caps.udpOnTcpOnly")]);
}

fn svc(name: &str, present: bool, running: Option<bool>, start: ServiceStart) -> ServiceRow {
    ServiceRow {
        name: name.into(),
        present,
        running,
        start,
    }
}

/// B-SD-3: BFE / Dnscache down fails the critical Network group; a disabled helper only warns;
/// a stopped demand-start service is normal.
#[test]
fn service_items() {
    let ok = [
        svc("BFE", true, Some(true), ServiceStart::Auto),
        svc("Dnscache", true, Some(true), ServiceStart::Auto),
    ];
    let others = [
        svc(
            "WinHttpAutoProxySvc",
            true,
            Some(false),
            ServiceStart::Manual,
        ),
        svc("Dhcp", true, Some(true), ServiceStart::Auto),
    ];
    let [core, other] = checks::service_items(&ok, &others);
    assert_eq!(
        (core.category, core.verdict, other.verdict),
        (Category::Network, Some(Verdict::Ok), Some(Verdict::Ok))
    );
    let down = [
        svc("BFE", true, Some(false), ServiceStart::Disabled),
        svc("Dnscache", true, Some(true), ServiceStart::Auto),
    ];
    let disabled = [
        svc("Dhcp", true, Some(false), ServiceStart::Disabled),
        svc("iphlpsvc", false, Some(false), ServiceStart::Unknown),
    ];
    let [core, other] = checks::service_items(&down, &disabled);
    assert_eq!(
        (core.verdict, other.verdict, other.category),
        (Some(Verdict::Fail), Some(Verdict::Warn), Category::Windows)
    );
    assert_eq!(summarize(&[core]), Verdict::Fail);
    assert!(
        other
            .details
            .contains(&"iphlpsvc: missing, start=unknown".to_owned())
    );
    let unknown = [svc("BFE", true, None, ServiceStart::Auto)];
    assert_eq!(
        checks::service_items(&unknown, &[])[0].verdict,
        Some(Verdict::NotChecked)
    );
    for incomplete in [&ok[..0], &ok[..1], &[ok[0].clone(), ok[0].clone()][..]] {
        let rows = checks::service_items(incomplete, &unknown);
        assert!(rows.iter().all(|i| i.verdict == Some(Verdict::NotChecked)));
    }
}

/// A and AAAA are independent: an AAAA-only answer is fine; no answer fails.
#[test]
fn dns_item() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let v6_only = checks::dns_item(&Ok(vec![ip("2606:2800:21f:cb07:6820:80da:af6b:8b2c")]));
    assert_eq!(v6_only.verdict, Some(Verdict::Ok));
    assert!(v6_only.details[0].starts_with("AAAA "));
    for addr in [
        "127.0.0.1",
        "0.0.0.0",
        "198.18.1.8",
        "::ffff:192.168.0.1",
        "::1",
    ] {
        for ips in [vec![ip(addr)], vec![ip("8.8.8.8"), ip(addr)]] {
            let row = checks::dns_item(&Ok(ips));
            assert_eq!(row.verdict, Some(Verdict::NotChecked), "{addr}");
        }
    }
    assert_eq!(
        checks::dns_item(&Ok(Vec::new())).verdict,
        Some(Verdict::Fail)
    );
    assert_eq!(
        checks::dns_item(&Err("timeout".into())).verdict,
        Some(Verdict::Fail)
    );
}

#[test]
fn binaries_item() {
    let item = checks::binaries_item(
        &[
            ("sing-box.exe", Some(82_074_624)),
            ("xray.exe", None),
            ("wintun.dll", Some(427_552)),
            ("libcronet.dll", Some(1)),
        ],
        &[
            ("sing-box.exe", Some(Ok("1.14.4".into()))),
            ("xray.exe", None),
        ],
    );
    assert_eq!(item.verdict, Some(Verdict::Fail));
    assert!(
        item.value
            .args
            .iter()
            .any(|(k, v)| k == "files" && v == "xray.exe")
    );
    assert!(item.details.contains(&"sing-box.exe: 80151 KB".to_owned()));
    assert!(
        item.details
            .contains(&"sing-box.exe version: 1.14.4".to_owned())
    );
    assert!(
        item.details
            .contains(&"xray.exe version: not run".to_owned())
    );
}

/// Both versions come through the engine crate's pinned one-shot runs (bundled binaries; skips
/// quietly without them); a missing folder runs nothing.
#[tokio::test]
async fn binaries_read_versions_through_the_engine_crate() {
    let resources = crate::test_support::resources();
    let bundled = ["sing-box.exe", "xray.exe"]
        .iter()
        .all(|exe| resources.join(exe).is_file());
    if bundled {
        let item = crate::diagnostics::report::binaries(&[
            resources.join("sing-box.exe"),
            resources.join("xray.exe"),
        ])
        .await;
        assert_eq!(item.verdict, Some(Verdict::Ok), "{:?}", item.details);
        let row = |name: &str| {
            item.details
                .iter()
                .find_map(|d| d.strip_prefix(&format!("{name} version: ")))
                .map(str::to_owned)
        };
        assert!(
            row("sing-box.exe").is_some_and(|v| v.starts_with("1.14.")),
            "{:?}",
            item.details
        );
        assert!(
            row("xray.exe").is_some_and(|v| v.starts_with("26.")),
            "{:?}",
            item.details
        );
    }
    let none = std::env::temp_dir().join("vpnte-probes-no-resources");
    let item =
        crate::diagnostics::report::binaries(&[none.join("sing-box.exe"), none.join("xray.exe")])
            .await;
    assert_eq!(item.verdict, Some(Verdict::Fail));
    assert!(
        item.details
            .contains(&"sing-box.exe version: not run".to_owned())
    );
    assert!(
        item.details
            .contains(&"xray.exe version: not run".to_owned())
    );
}

/// AT-04-001: a successful transfer still needs the right answer and socket evidence.
#[test]
fn endpoint_items() {
    use crate::curl::CurlOutcome;
    let check = |endpoint: usize, code, body: &str, meta: &str| {
        ENDPOINTS[endpoint].item(&CurlOutcome {
            launched: true,
            exit: Some(code),
            stdout: format!("{body}\n{meta}"),
            stderr: String::new(),
        })
    };
    let ok = "200|10.0.0.1|1.2.3.4|1|0.15";
    assert_eq!(
        check(2, 0, "", "204|10.0.0.1|1.2.3.4|1|0.153201").verdict,
        Some(Verdict::Ok)
    );
    assert_eq!(check(2, 0, "", ok).verdict, Some(Verdict::Warn));
    assert_eq!(
        check(3, 0, "Microsoft Connect Test", ok).verdict,
        Some(Verdict::Ok)
    );
    assert_eq!(check(3, 0, "Login", ok).verdict, Some(Verdict::Warn));
    assert_eq!(
        check(1, 0, "fl=1\nip=8.8.8.8", ok).verdict,
        Some(Verdict::Ok)
    );
    assert_eq!(
        check(1, 0, "ip=8.8.8.8\nip=9.9.9.9", ok).verdict,
        Some(Verdict::Warn)
    );
    assert_eq!(
        check(0, 0, "8.8.8.8", "000||1.2.3.4|1|1.0").verdict,
        Some(Verdict::NotChecked)
    );
    assert_eq!(
        check(0, 0, "8.8.8.8", "403|10.0.0.1|1.2.3.4|1|0.1").verdict,
        Some(Verdict::NotChecked)
    );
    assert_eq!(check(0, 6, "", "000|||0|0.01").verdict, Some(Verdict::Fail));
    assert_eq!(
        ENDPOINTS[0].item(&CurlOutcome::not_launched()).verdict,
        Some(Verdict::NotChecked)
    );
}

/// The whole report on this machine (DNS, curl.exe, `sing-box version`, native reads). Read-only;
/// Direct VPN mode and no proxy, so no local proxy port is ever dialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "touches the network and runs curl.exe / sing-box.exe"]
async fn real_report_runs() {
    use crate::diagnostics::{ReportInputs, TunnelFacts, system_report};
    let mut settings = vpnte_core::settings::Settings::default();
    settings.connection_mode = vpnte_core::settings::ConnectionMode::DirectVpn;
    let resources = crate::test_support::resources();
    let tmp = std::env::temp_dir().join("vpnte-probes-report");
    let dirs = vpnte_core::paths::DataDirs::new(tmp.clone(), tmp.join("legacy"), resources);
    let inputs = ReportInputs {
        app_version: "2.0.0".into(),
        engines: [
            dirs.resources.join("sing-box.exe"),
            dirs.resources.join("xray.exe"),
        ],
        dirs,
        settings,
        tunnel: TunnelFacts {
            capture: crate::leak::check::Capture::Idle,
            upstream: None,
            luid: None,
        },
        proxy: crate::leak::Mode::DirectVpn,
        profile: Ok(None),
        routing: Vec::new(),
        extra: Vec::new(),
        own_pids: Vec::new(),
    };
    let started = std::time::Instant::now();
    let report = system_report(inputs, tokio_util::sync::CancellationToken::new())
        .await
        .unwrap();
    for i in &report.items {
        println!(
            "{:<28} {:<16} {}",
            i.id,
            format!("{:?}", i.verdict),
            i.value.key
        );
    }
    println!("summary {:?} in {:?}", report.summary, started.elapsed());
    for expected in ["binaries", "dns-resolve", "adapters", "services-core"] {
        let row = report.items.iter().find(|i| i.id == expected).unwrap();
        assert_eq!(
            row.verdict,
            Some(Verdict::Ok),
            "{expected}: {}",
            row.value.key
        );
    }
    let ok = report
        .items
        .iter()
        .filter(|i| i.category == Category::Internet && i.verdict == Some(Verdict::Ok));
    assert!(
        ok.count() >= 2,
        "no independent confirmations of Internet access"
    );
}

/// Cancelled before it starts: `Cancelled`, nothing read or run.
#[tokio::test]
async fn cancelled_report_does_nothing() {
    use crate::diagnostics::{ReportInputs, TunnelFacts, system_report};
    let tmp = std::env::temp_dir().join("vpnte-probes-report-cancel");
    let inputs = ReportInputs {
        app_version: "2.0.0".into(),
        engines: [tmp.join("sing-box.exe"), tmp.join("xray.exe")],
        dirs: vpnte_core::paths::DataDirs::new(
            tmp.clone(),
            tmp.join("legacy"),
            tmp.join("resources"),
        ),
        settings: vpnte_core::settings::Settings::default(),
        tunnel: TunnelFacts {
            capture: crate::leak::check::Capture::Idle,
            upstream: None,
            luid: None,
        },
        proxy: crate::leak::Mode::DirectVpn,
        profile: Ok(None),
        routing: Vec::new(),
        extra: Vec::new(),
        own_pids: Vec::new(),
    };
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();
    let err = system_report(inputs, cancel).await.unwrap_err();
    assert_eq!(err.kind, vpnte_base::ErrorKind::Cancelled);
}
