//! Pure text rules of the Speed test page; the page passes the `Lang` it read from `LANG`.
use jiff::tz::TimeZone;
use vpnte_base::i18n::Lang;
use vpnte_base::types::UnixMs;

use super::model::{Egress, SpeedPath, SpeedPhase, SpeedProgress, SpeedResult};
use crate::availability::{text, text_with};
use crate::widgets::Tone;

/// Separator of the context lines («Cloudflare · через туннель · …»).
const DOT: &str = " · ";

/// A speed for display, three significant figures: two decimals below 10 Mbit/s, one below 100,
/// none above, trailing zeros kept so a column of results reads in one format («5.10», «76.0»,
/// «87.4», «413»). Not finite or negative reads as «0».
pub fn fmt_mbps(mbps: f64) -> String {
    if !mbps.is_finite() || mbps <= 0.0 {
        return "0".to_owned();
    }
    let decimals = if mbps < 10.0 {
        2
    } else if mbps < 100.0 {
        1
    } else {
        0
    };
    format!("{mbps:.decimals$}")
}

/// «11 нояб., 12:09» / «Nov 11, 12:09» in `tz` (the old `toLocaleString` with month short, day,
/// hour, minute; 24-hour clock in both languages).
pub fn format_date_time(lang: Lang, ts: UnixMs, tz: &TimeZone) -> String {
    let Ok(at) = jiff::Timestamp::from_millisecond(ts) else {
        return "—".to_owned();
    };
    let at = at.to_zoned(tz.clone());
    let months = text(lang, "ui.speedTest.months");
    let month = usize::try_from(at.month() - 1)
        .ok()
        .and_then(|i| months.split(' ').nth(i))
        .unwrap_or_default()
        .to_owned();
    let time = format!("{:02}:{:02}", at.hour(), at.minute());
    text_with(
        lang,
        "ui.speedTest.dateTime",
        &[
            ("day", at.day().to_string()),
            ("month", month),
            ("time", time),
        ],
    )
}

/// Label key of a running phase.
pub fn phase_key(phase: SpeedPhase) -> &'static str {
    match phase {
        SpeedPhase::Latency => "speedTest.phaseLatency",
        SpeedPhase::Download => "speedTest.phaseDownload",
        SpeedPhase::Upload => "speedTest.phaseUpload",
        SpeedPhase::Complete => "speedTest.phaseComplete",
    }
}

/// Words of a path: the sentence form and the short history form.
pub fn path_keys(path: SpeedPath) -> (&'static str, &'static str) {
    match path {
        SpeedPath::Tunnel => ("ui.speedTest.path.tunnel", "ui.speedTest.pathShort.tunnel"),
        SpeedPath::Proxy => ("ui.speedTest.path.proxy", "ui.speedTest.pathShort.proxy"),
        SpeedPath::Direct => ("ui.speedTest.path.direct", "ui.speedTest.pathShort.direct"),
        SpeedPath::OtherVpn => (
            "ui.speedTest.path.otherVpn",
            "ui.speedTest.pathShort.otherVpn",
        ),
    }
}

/// Where the next run goes, said before it starts.
pub fn next_run(lang: Lang, path: SpeedPath, profile: Option<&str>) -> String {
    let profile = profile.filter(|p| !p.is_empty());
    let key = match (path, profile) {
        (SpeedPath::Tunnel, Some(_)) => "ui.speedTest.next.tunnel",
        (SpeedPath::Tunnel, None) => "ui.speedTest.next.tunnelAnon",
        (SpeedPath::Proxy, Some(_)) => "ui.speedTest.next.proxy",
        (SpeedPath::Proxy, None) => "ui.speedTest.next.proxyAnon",
        (SpeedPath::Direct, _) => "ui.speedTest.next.direct",
        (SpeedPath::OtherVpn, _) => "ui.speedTest.next.otherVpn",
    };
    text_with(
        lang,
        key,
        &[("profile", profile.unwrap_or_default().to_owned())],
    )
}

/// «56.2 МБ»: whole megabytes from 100 up, one decimal below.
fn data(lang: Lang, bytes: u64) -> String {
    let mb = bytes as f64 / (1024.0 * 1024.0);
    let n = if mb >= 100.0 {
        format!("{mb:.0}")
    } else {
        format!("{mb:.1}")
    };
    text_with(lang, "ui.units.mb", &[("n", n)])
}

/// Seconds with one decimal («6.4»).
fn seconds(ms: u32) -> String {
    format!("{:.1}", f64::from(ms) / 1000.0)
}

/// What runs right now: a wait for the next connection to the VPN server (counted down from
/// `now`), else the phase's server and its live figures; `None` once complete.
pub fn live_line(lang: Lang, p: &SpeedProgress, now: UnixMs) -> Option<String> {
    if p.phase == SpeedPhase::Complete {
        return None;
    }
    if let Some(at) = p.slot_at.filter(|at| *at > now) {
        let seconds = vpnte_view::fmt::elapsed_ms(now, at).div_ceil(1_000);
        let args = [("seconds", seconds.to_string())];
        return Some(text_with(lang, "ui.speedTest.live.slot", &args));
    }
    let server = p.server.clone().unwrap_or_default();
    let key = match (p.phase, p.latency, p.live) {
        (SpeedPhase::Latency, Some(l), _) => {
            let mut args = vec![
                ("server", server),
                ("ms", l.ms.to_string()),
                ("n", l.samples.to_string()),
            ];
            let key = match l.jitter_ms {
                Some(jitter) => {
                    args.push(("jitter", jitter.to_string()));
                    "ui.speedTest.live.latency"
                }
                // One answer so far: nothing to compare yet.
                None => "ui.speedTest.live.latencyFirst",
            };
            return Some(text_with(lang, key, &args));
        }
        (_, _, None) => "ui.speedTest.live.connecting",
        (SpeedPhase::Download, _, Some(_)) => "ui.speedTest.live.download",
        (_, _, Some(_)) => "ui.speedTest.live.upload",
    };
    let live = p.live.unwrap_or_default();
    let args = [
        ("server", server),
        ("mbps", fmt_mbps(live.mbps)),
        ("streams", live.streams.to_string()),
        ("data", data(lang, live.bytes)),
        ("seconds", seconds(live.elapsed_ms)),
    ];
    Some(text_with(lang, key, &args))
}

/// The context of a result: the measuring servers, the path, the VPN server, the time.
pub fn result_line(lang: Lang, r: &SpeedResult, tz: &TimeZone) -> String {
    let servers = match r.upload_server.as_deref() {
        Some(up) if up != r.server_name => format!("{} / {up}", r.server_name),
        _ => r.server_name.clone(),
    };
    let mut parts = vec![servers, text(lang, path_keys(r.path).0)];
    parts.extend(r.profile_used.clone().filter(|p| !p.is_empty()));
    parts.push(format_date_time(lang, r.timestamp, tz));
    parts.join(DOT)
}

/// How the figures were taken: a figure that is a short estimate, latency jitter, streams per
/// direction, connections, data moved; `None` for results saved before these were recorded.
pub fn method_line(lang: Lang, r: &SpeedResult) -> Option<String> {
    let mut parts = Vec::new();
    let estimate = match (r.download_estimate, r.upload_estimate) {
        (true, true) => Some("ui.speedTest.method.estimateBoth"),
        (true, false) => Some("ui.speedTest.method.estimateDown"),
        (false, true) => Some("ui.speedTest.method.estimateUp"),
        (false, false) => None,
    };
    parts.extend(estimate.map(|key| text(lang, key)));
    if let Some(ms) = r.jitter_ms {
        parts.push(text_with(
            lang,
            "ui.speedTest.method.jitter",
            &[("ms", ms.to_string())],
        ));
    }
    match (r.download_streams, r.upload_streams) {
        (Some(down), Some(up)) => parts.push(text_with(
            lang,
            "ui.speedTest.method.streams",
            &[("down", down.to_string()), ("up", up.to_string())],
        )),
        (Some(down), None) => parts.push(text_with(
            lang,
            "ui.speedTest.method.streamsDown",
            &[("down", down.to_string())],
        )),
        _ => {}
    }
    if let Some(n) = r.connections {
        parts.push(text_with(
            lang,
            "ui.speedTest.method.connections",
            &[("n", n.to_string())],
        ));
    }
    if let Some(bytes) = r.data_bytes {
        parts.push(text_with(
            lang,
            "ui.speedTest.method.data",
            &[("data", data(lang, bytes))],
        ));
    }
    (!parts.is_empty()).then(|| parts.join(DOT))
}

/// The three big readouts: the live values while a run is in flight, else the shown result.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Readout {
    pub down: Option<String>,
    pub up: Option<String>,
    pub latency: Option<String>,
    /// Shown as «± 4 мс» under the latency.
    pub jitter_ms: Option<u32>,
    /// The readout being measured right now.
    pub live: Option<SpeedPhase>,
}

pub(crate) fn readout(result: Option<&SpeedResult>, progress: Option<&SpeedProgress>) -> Readout {
    if let Some(p) = progress {
        let rate = p.live.map(|l| fmt_mbps(l.mbps));
        let (down, up) = match p.phase {
            SpeedPhase::Download => (rate, None),
            SpeedPhase::Upload => (p.download_mbps.map(fmt_mbps), rate),
            _ => (p.download_mbps.map(fmt_mbps), None),
        };
        return Readout {
            down,
            up,
            latency: p.latency.map(|l| l.ms.to_string()),
            jitter_ms: p.latency.and_then(|l| l.jitter_ms),
            live: (p.phase != SpeedPhase::Complete).then_some(p.phase),
        };
    }
    let Some(r) = result else {
        return Readout::default();
    };
    Readout {
        down: Some(figure(r.download_mbps, r.download_estimate)),
        up: r.upload_mbps.map(|v| figure(v, r.upload_estimate)),
        latency: Some(r.latency_ms.to_string()),
        jitter_ms: r.jitter_ms,
        live: None,
    }
}

/// A result's speed; «≈ 413» when it is a short estimate (a5: the byte cap came before the rate
/// settled).
pub fn figure(mbps: f64, estimate: bool) -> String {
    let value = fmt_mbps(mbps);
    if estimate {
        format!("≈ {value}")
    } else {
        value
    }
}

/// What the result says about the exit IP: sentence key, short history mark key and tone.
/// `Match` says nothing (the figures describe the tunnel).
pub fn egress_look(egress: Egress) -> Option<(&'static str, &'static str, Tone)> {
    match egress {
        Egress::Match => None,
        Egress::Changed { .. } => Some((
            "speedTest.egressMismatch",
            "ui.speedTest.markChanged",
            Tone::Warn,
        )),
        Egress::Direct { .. } => Some((
            "ui.speedTest.egressDirect",
            "ui.speedTest.markDirect",
            Tone::Fail,
        )),
        Egress::NotChecked => Some((
            "ui.speedTest.egressNotChecked",
            "ui.speedTest.markNotChecked",
            Tone::Unknown,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::speedtest::model::{LiveLatency, LiveTransfer};

    /// One format per magnitude (unslop: numbers in one format): «76.0» next to «87.4», not «76».
    #[test]
    fn speeds_keep_meaningful_digits() {
        assert_eq!(fmt_mbps(87.4), "87.4");
        assert_eq!(fmt_mbps(76.0), "76.0");
        assert_eq!(fmt_mbps(92.13), "92.1");
        assert_eq!(fmt_mbps(5.10), "5.10");
        assert_eq!(fmt_mbps(0.456), "0.46");
        assert_eq!(fmt_mbps(412.7), "413");
        assert_eq!(fmt_mbps(f64::NAN), "0");
        assert_eq!(fmt_mbps(-1.0), "0");
    }

    /// The old `toLocaleString({month:'short', day:'numeric', hour, minute})` shape per language.
    #[test]
    fn date_time_is_short_and_local() {
        crate::test_locales::init_locales();
        let (ru, en) = (Lang::Ru, Lang::En);
        // 2026-11-11 09:05:00 UTC
        let ts = 1_794_387_900_000;
        assert_eq!(format_date_time(ru, ts, &TimeZone::UTC), "11 нояб., 09:05");
        assert_eq!(format_date_time(en, ts, &TimeZone::UTC), "Nov 11, 09:05");
        let msk = TimeZone::fixed(jiff::tz::offset(3));
        assert_eq!(format_date_time(ru, ts, &msk), "11 нояб., 12:05");
        assert_eq!(
            format_date_time(ru, 1_778_198_400_000, &TimeZone::UTC),
            "8 мая, 00:00"
        );
    }

    /// Owner §10.5 B: a changed exit is a warning, a test past the tunnel is a failure mark, an
    /// unchecked exit is "not checked" (never silence that reads as fine), a match says nothing.
    #[test]
    fn egress_marks() {
        use std::net::{IpAddr, Ipv4Addr};
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        assert_eq!(egress_look(Egress::Match), None);
        assert_eq!(
            egress_look(Egress::Changed { seen: None }).map(|l| l.2),
            Some(Tone::Warn)
        );
        assert_eq!(
            egress_look(Egress::Direct { seen: ip }).map(|l| l.2),
            Some(Tone::Fail)
        );
        assert_eq!(
            egress_look(Egress::NotChecked).map(|l| l.2),
            Some(Tone::Unknown)
        );
        assert_eq!(
            egress_look(Egress::Changed { seen: Some(ip) }).map(|l| l.0),
            Some("speedTest.egressMismatch")
        );
    }

    fn result() -> SpeedResult {
        SpeedResult {
            id: "r".into(),
            timestamp: 1_794_387_900_000,
            download_mbps: 48.63,
            upload_mbps: Some(12.1),
            latency_ms: 166,
            jitter_ms: Some(4),
            latency_samples: Some(10),
            server_name: "Cloudflare".into(),
            upload_server: Some("Cloudflare".into()),
            profile_used: Some("Netherlands · Amsterdam".into()),
            path: SpeedPath::Tunnel,
            download_streams: Some(8),
            upload_streams: Some(4),
            download_estimate: false,
            upload_estimate: false,
            data_bytes: Some(186 * 1024 * 1024),
            connections: Some(1),
            egress: Egress::Match,
            plain_http: false,
        }
    }

    /// Before a run the page says where it goes; without a VPN it measures the line itself.
    #[test]
    fn the_next_run_names_its_path() {
        crate::test_locales::init_locales();
        let ru = Lang::Ru;
        assert_eq!(
            next_run(ru, SpeedPath::Tunnel, Some("Netherlands · Amsterdam")),
            "Тест пойдёт через туннель, сервер Netherlands · Amsterdam."
        );
        assert_eq!(
            next_run(ru, SpeedPath::Tunnel, None),
            "Тест пойдёт через туннель."
        );
        assert_eq!(
            next_run(ru, SpeedPath::Proxy, Some("")),
            "Тест пойдёт через прокси приложения."
        );
        assert_eq!(
            next_run(ru, SpeedPath::Direct, Some("x")),
            "VPN не подключён: тест измерит ваш канал напрямую."
        );
        // b6: another VPN carries the traffic: the test measures it, and says so.
        assert_eq!(
            next_run(ru, SpeedPath::OtherVpn, None),
            "VPN не подключён, трафик идёт через другой VPN: тест измерит его."
        );
        assert_eq!(
            text(ru, path_keys(SpeedPath::OtherVpn).0),
            "через другой VPN"
        );
    }

    /// While it runs: the server being reached, the latency so far, then the transfer with its
    /// rate, streams, data and time; nothing once complete.
    #[test]
    fn live_lines_say_what_runs() {
        crate::test_locales::init_locales();
        let ru = Lang::Ru;
        let mut p = SpeedProgress {
            server: Some("speed.cloudflare.com".into()),
            ..SpeedProgress::default()
        };
        let line = |p: &SpeedProgress| live_line(ru, p, 0).unwrap_or_default();
        assert_eq!(line(&p), "Подключение к speed.cloudflare.com…");
        // b5: one answer has no jitter to show yet.
        p.latency = Some(LiveLatency {
            ms: 166,
            jitter_ms: None,
            samples: 1,
        });
        assert_eq!(
            line(&p),
            "Задержка до speed.cloudflare.com: 166 мс · замеров: 1"
        );
        p.latency = Some(LiveLatency {
            ms: 166,
            jitter_ms: Some(4),
            samples: 6,
        });
        assert_eq!(
            line(&p),
            "Задержка до speed.cloudflare.com: 166 мс, разброс 4 мс · замеров: 6"
        );
        p.phase = SpeedPhase::Download;
        p.server = Some("Cloudflare".into());
        p.live = Some(LiveTransfer {
            mbps: 42.31,
            bytes: 58_930_971,
            streams: 8,
            elapsed_ms: 6400,
        });
        assert_eq!(
            line(&p),
            "Загрузка с Cloudflare · 42.3 Мбит/с · потоков: 8 · 56.2 МБ · 6.4 с"
        );
        p.phase = SpeedPhase::Upload;
        assert!(line(&p).starts_with("Отдача на Cloudflare · 42.3 Мбит/с"));
        assert_eq!(
            live_line(Lang::En, &p, 0).unwrap_or_default(),
            "Upload to Cloudflare · 42.3 Mbit/s · streams: 8 · 56.2 MB · 6.4 s"
        );
        // a3: a new connection to the VPN server waits for its turn: counted down, whole seconds.
        p.slot_at = Some(60_000);
        assert_eq!(
            live_line(ru, &p, 2_500).unwrap_or_default(),
            "Следующее соединение с сервером через 58 с"
        );
        let after = live_line(ru, &p, 60_000).unwrap_or_default();
        assert!(after.starts_with("Отдача на Cloudflare"), "{after}");
        p.phase = SpeedPhase::Complete;
        assert_eq!(live_line(ru, &p, 0), None);
    }

    /// The result keeps its context: servers, path, VPN server, time; and how it was measured.
    #[test]
    fn the_result_keeps_its_context() {
        crate::test_locales::init_locales();
        let (ru, tz) = (Lang::Ru, TimeZone::UTC);
        let mut r = result();
        assert_eq!(
            result_line(ru, &r, &tz),
            "Cloudflare · через туннель · Netherlands · Amsterdam · 11 нояб., 09:05"
        );
        assert_eq!(
            method_line(ru, &r).as_deref(),
            Some(
                "разброс задержки 4 мс · потоков: 8 на загрузку, 4 на отдачу · соединений: 1 · 186 МБ за тест"
            )
        );
        // a5: a figure the byte cap cut before the rate settled says so.
        r.download_estimate = true;
        let line = method_line(ru, &r).unwrap_or_default();
        assert!(line.starts_with("загрузка — короткая оценка · "), "{line}");
        assert_eq!(readout(Some(&r), None).down.as_deref(), Some("≈ 48.6"));
        r.download_estimate = false;
        r.connections = None;
        r.path = SpeedPath::Direct;
        r.profile_used = None;
        r.server_name = "OVH".into();
        assert_eq!(
            result_line(ru, &r, &tz),
            "OVH / Cloudflare · напрямую, без VPN · 11 нояб., 09:05"
        );
        r.upload_streams = None;
        r.upload_server = None;
        r.jitter_ms = None;
        r.data_bytes = Some(3_250_000);
        assert_eq!(
            method_line(ru, &r).as_deref(),
            Some("потоков на загрузку: 8 · 3.1 МБ за тест")
        );
        r.download_streams = None;
        r.data_bytes = None;
        assert_eq!(method_line(ru, &r), None);
    }

    /// The readouts follow the run: the live rate of the running direction, the download
    /// figure kept during the upload, the latency so far; the shown result otherwise.
    #[test]
    fn readouts_follow_the_run() {
        let r = result();
        let idle = readout(Some(&r), None);
        assert_eq!(
            (
                idle.down.as_deref(),
                idle.up.as_deref(),
                idle.latency.as_deref()
            ),
            (Some("48.6"), Some("12.1"), Some("166"))
        );
        assert_eq!((idle.jitter_ms, idle.live), (Some(4), None));
        let mut p = SpeedProgress {
            phase: SpeedPhase::Download,
            latency: Some(LiveLatency {
                ms: 170,
                jitter_ms: Some(5),
                samples: 10,
            }),
            live: Some(LiveTransfer {
                mbps: 42.31,
                ..LiveTransfer::default()
            }),
            ..SpeedProgress::default()
        };
        let running = readout(Some(&r), Some(&p));
        assert_eq!(
            (
                running.down.as_deref(),
                running.up,
                running.latency.as_deref()
            ),
            (Some("42.3"), None, Some("170"))
        );
        assert_eq!(running.live, Some(SpeedPhase::Download));
        p.phase = SpeedPhase::Upload;
        p.download_mbps = Some(48.63);
        let up = readout(None, Some(&p));
        assert_eq!(
            (up.down.as_deref(), up.up.as_deref()),
            (Some("48.6"), Some("42.3"))
        );
        assert_eq!(readout(None, None), Readout::default());
    }

    #[test]
    fn extreme_clock_progress_slot_rounds_up_without_overflow() {
        crate::test_locales::init_locales();
        let p = SpeedProgress {
            slot_at: Some(i64::MAX),
            ..SpeedProgress::default()
        };
        let line = live_line(Lang::En, &p, i64::MIN).expect("wait");
        assert!(
            line.contains(&u64::MAX.div_ceil(1_000).to_string()),
            "{line}"
        );
    }
}
