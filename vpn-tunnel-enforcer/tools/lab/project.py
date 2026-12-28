#!/usr/bin/env python3
"""Build a disposable projection of the product's portable Rust modules.

Module roots and dependency lists are narrowed. No fallback implementations,
Win32 lookalikes or post-generation edits to the client config are provided.
This is *not* a build of the desktop executable or the Windows service.
"""
from pathlib import Path
import argparse
import re
import shutil
import subprocess
import tomllib

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]


def between(path, start, end):
    text = path.read_text()
    if text.count(start) != 1 or text.count(end) != 1:
        raise ValueError(f"{path}: reviewed module boundary changed")
    return text[text.index(start):text.index(end)]


def project_history(tunnel):
    """Pure row/export and statistics tests, not the Windows store or UI runtime."""
    history = tunnel / "history/mod.rs"
    omit = ("use std::collections::", "use std::path::Path;", "use std::sync::Arc;",
            "use tokio::sync::watch;", "use vpnte_core::store::")
    src = between(history, "//! Connection history:", "/// The `history/connections.json` document.")
    # Leave the Windows wiring visible to the original source/catalogue scan.
    history.with_name("projected.rs").write_text(
        "\n".join(line for line in src.splitlines() if not line.startswith(omit))
        + "\nmod export;\npub use export::*;\nmod tests;\n")
    tests = history.with_name("tests.rs")
    src = between(tests, "use serde_json::json;", "/// The history document of a data root.")
    omit = ("use crate::test_support::TempDir;", "use crate::outcome::tests::text;")
    tests.write_text("\n".join(line for line in src.splitlines() if not line.startswith(omit)))

    with (tunnel / "lib.rs").open("a") as mod:
        mod.write('#[cfg(test)] #[path = "history/projected.rs"] pub mod history;\n')
    with (tunnel.parent / "Cargo.toml").open("a") as manifest:
        manifest.write("uuid.workspace = true\n")


def project_report(core, probes):
    """Pure report rows with synthetic in-memory problems and system settings."""
    log = core / "logging/mod.rs"
    log.write_text("use vpnte_base::types::UnixMs;\n" +
                   between(log, "/// A recent warning or error", "/// Keeps the app log running"))
    with (core / "lib.rs").open("a") as mod:
        mod.write("pub mod logging;\n")
    proxy = probes / "local_proxy"
    system = proxy / "system.rs"
    system.write_text("use serde::Serialize;\n" +
                      between(system, "/// WinINet (per-user", "impl SystemProxy {"))
    with (proxy / "mod.rs").open("a") as mod:
        mod.write("#[cfg(test)] mod system;\n#[cfg(test)] pub use system::{SystemProxy, WinInet};\n")
    d = probes / "diagnostics"
    diag = d / "mod.rs"
    diag.write_text("pub mod routing;\n#[cfg(test)] mod tests;\n#[cfg(test)] mod checks;\n"
                    "use serde::Serialize;\nuse vpnte_base::{Msg, types::Verdict};\n"
                    + between(diag, "/// Group of a report item.", "/// A leak-check item")
                    + between(diag, "/// At most `max", "#[cfg(test)]\nmod tests;"))
    checks = d / "checks"
    net = checks / "network.rs"
    run = checks / "runtime.rs"
    src = run.read_text()
    start = "/// Window in which an app warning counts as current."
    if src.count(start) != 1:
        raise ValueError(f"{run}: report window changed")
    (checks / "mod.rs").write_text(
        "mod proxy;\nuse super::*;\nuse crate::local_proxy::SystemProxy;\n"
        "pub use proxy::strip_userinfo;\n"
        + between(net, "/// System proxy settings as report rows", "/// `proxy-current")
        + src[src.index(start):])
    items = d / "tests/report_items.rs"
    items.write_text("use crate::diagnostics::checks;\nuse vpnte_base::types::Verdict;\n"
                     + between(items, "#[test]\nfn app_log_counts_only_fresh", "fn bulk(n:")
                     + between(items, "#[test]\nfn proxy_rows_never", "/// Direct VPN idle"))
    with (d / "tests.rs").open("a") as mod:
        mod.write("\nmod report_items;\n")


def project_small_replies(probes):
    """The response reader and trace parser, no sockets or probe engine."""
    with (probes / "lib.rs").open("a") as mod:
        mod.write("#[cfg(test)] mod live;\n#[cfg(test)] mod key_health;\n")
    (probes / "live/mod.rs").write_text("mod wire;\n")
    wire = probes / "live/wire.rs"
    src = wire.read_text()
    head = "/// Response head cap"
    if src.count(head) != 1:
        raise ValueError(f"{wire}: response reader boundary changed")
    wire.write_text("use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};\n"
                    + between(probes / "live_stages/http.rs", "pub(crate) trait Io:", "/// The parsed head of one response.")
                    + between(wire, "pub(crate) type Stream =", "/// Where a connection starts.")
                    + src[src.index(head):])
    health = probes / "key_health/mod.rs"
    health.write_text("use serde::{Serialize, Deserialize};\nmod classify;\nmod tests;\n"
                      + between(health, "/// Why a key is offline (the old", "impl HealthReason {"))
    tests = health.with_name("tests.rs")
    tests.write_text("use std::net::IpAddr;\nuse vpnte_profiles::countries::Iso2;\n"
                     "use super::classify::parse_trace;\n"
                     + between(tests, "/// Vector 31", "/// Stored reason strings"))


def project_netmode(core, probes):
    """Scripted network diagnostics + local responders, no Windows or live checks."""
    # The scripted gatherer takes the real resolver enum, never a resolver.
    resolver = core / "resolve/mod.rs"
    resolver.write_text(between(resolver, "/// One DoH-by-name resolver", "/// Asks exactly"))
    with (core / "lib.rs").open("a") as mod:
        mod.write("pub mod resolve;\n")
    # Keep the original classifier inputs, without Win32 reach or public transfer calls.
    d = probes / "discipline"
    with (d / "mod.rs").open("a") as mod:
        mod.write("use std::ops::RangeInclusive;\n"
                  + between(d / "classify.rs", "/// How a plain probe", "/// Everything the checks")
                  + between(d / "reach.rs", "/// What the plain probes", "/// Probes `host:port`")
                  + between(d / "transfer.rs", "/// Raw bytes after", "/// Timing of one check.")
                  + between(d / "transfer.rs", "/// How the transfer went.", "/// Exit IP and its country"))
    with (probes / "lib.rs").open("a") as mod:
        mod.write("pub mod netmode;\n")
    n = probes / "netmode"
    root = n / "mod.rs"
    src = root.read_text()
    for part in ("mod live;\n", "pub use live::LiveProbe;\n", "WireLookup, "):
        if src.count(part) != 1:
            raise ValueError(f"{root}: reviewed netmode boundary changed")
        src = src.replace(part, "")
    root.write_text(src)
    canary = n / "canary.rs"
    canary.write_text(canary.read_text().replace(between(
        canary, "/// The Windows DNS client", "/// Runs the canary for TUN capture:"), ""))
    tests = n / "tests.rs"
    src = between(tests, "//! RU audit item 9", "/// The live canary through")
    # Do not rely on early returns in non-loopback negative tests for isolation.
    tests.write_text(src.replace(between(
        tests, "/// Review b5: a non-loopback target", "/// The STUN Binding Request:"), ""))


def project(root, dest):
    """Create an independent workspace; an existing destination is never reused."""
    dest.mkdir(parents=True, exist_ok=False)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, dest / name)

    def crate(name, deps, modules):
        source = root / "crates" / name
        target = dest / "crates" / name
        shutil.copytree(source / "src", target / "src")
        if (source / "locales").is_dir():
            shutil.copytree(source / "locales", target / "locales")
        if modules is not None:
            (target / "src/lib.rs").write_text(modules)
        if deps is None:
            shutil.copyfile(source / "Cargo.toml", target / "Cargo.toml")
        else:
            (target / "Cargo.toml").write_text(
                f'[package]\nname = "vpnte-{name}"\n'
                "version.workspace = true\nedition.workspace = true\n"
                "rust-version.workspace = true\npublish = false\n"
                "[lints]\nworkspace = true\n[features]\nlab = []\n[dependencies]\n" +
                "".join(f"{d}.workspace = true\n" for d in deps.split()) +
                "\n[dev-dependencies]\ntokio = { workspace = true, features = [\"test-util\"] }\n"
            )
        return target / "src"

    crate("base", None, None)
    # The base tests use these two embedded catalogues, not the UI runtime.
    manifest = dest / "Cargo.toml"
    header = "[workspace]\n"
    if manifest.read_text().count(header) != 1:
        raise ValueError("unexpected workspace declaration")
    manifest.write_text(manifest.read_text().replace(header, header + 'exclude = ["crates/ui"]\n'))
    locales = Path("crates/ui/assets/locales")
    (dest / locales).mkdir(parents=True)
    for name in ("en.json", "ru.json"):
        shutil.copyfile(root / locales / name, dest / locales / name)
    profiles = crate("profiles", None, None)
    # This one module reads Windows machine identity; neither importer nor emitter needs it.
    for file, line in ((profiles / "lib.rs", "pub mod device;\n"),
                       (profiles.parent / "Cargo.toml", "windows.workspace = true\n")):
        text = file.read_text()
        if text.count(line) != 1:
            raise ValueError(f"{file}: expected one Windows-only import")
        file.write_text(text.replace(line, ""))

    core = crate("core", "vpnte-base reqwest tokio tokio-util futures-util getrandom hex "
                 "anyhow fastrand hmac regex sha2 base64 parking_lot serde serde_json "
                 "thiserror tracing url",
                 "pub mod net;\npub mod redact;\npub mod socks5;\npub mod ops;\n")
    with (core.parent / "Cargo.toml").open("a") as manifest:
        manifest.write("tracing-subscriber.workspace = true\n")
    (core / "net/mod.rs").write_text(
        "mod addr;\nmod ip;\nmod route;\npub use addr::*;\npub use ip::*;\npub use route::*;\n"
    )
    winnet = crate("winnet", "ipnet", "pub mod adapters;\n")
    addresses = winnet / "adapters/mod.rs"
    # Include the four exact declarations, not the Windows adapter implementation.
    declarations = re.findall(r"^pub const TUN_(?:V4|V6|RESOLVER_V4|PROBE_V4):[^;]+;",
                              addresses.read_text(), re.M)
    if len(declarations) != 4:
        raise ValueError("TUN constant declarations changed")
    addresses.write_text("use std::net::{Ipv4Addr, Ipv6Addr};\n"
                         "use ipnet::{Ipv4Net, Ipv6Net};\n" + "\n".join(declarations))
    engine = crate("engine", "vpnte-base vpnte-core vpnte-profiles vpnte-winnet "
                   "serde serde_json sha2 thiserror getrandom hex",
                   "pub mod ports;\npub mod slot;\npub mod tags;\n"
                   "pub mod singbox_config;\npub mod xray_config;\n")
    # Only the enum declarations needed by the tunnel API. No engine selection runs here.
    (engine / "xray_config/mod.rs").write_text("use serde::Serialize;\n" + between(
        engine / "xray_config/select.rs", "/// Why the selected engine runs the profile.",
        "impl SelectReason {"))
    tunnel = crate("tunnel", "vpnte-base vpnte-core vpnte-profiles vpnte-engine "
                   "vpnte-winnet async-trait futures-util parking_lot serde serde_json thiserror tokio tokio-util tracing", None)
    t = tunnel / "lib.rs"
    t.write_text("#[cfg(test)]\nmod test_locales;\n" + between(t, "pub const LOCALES:", "pub mod api;")
                 + "pub mod api;\npub mod fsm;\npub mod outcome;\npub mod runtime;\npub mod switch;\n")
    project_history(tunnel)
    # Keep the actual portable capture path, not Win32 adapter management.
    # Expose only the dedicated local packet probe and config adapter from tun.rs.
    # Exact crash policy and pause table. Only two timeout constants from
    # singbox_process are needed by Timings; no process API is implemented.
    process = engine / "singbox_process/mod.rs"
    timeouts = re.findall(r"^pub const (?:STOP|READY)_TIMEOUT: Duration = [^;]+;",
                          process.read_text(), re.M)
    if len(timeouts) != 2:
        raise ValueError("process timeout declarations changed")
    process.write_text("use std::time::Duration;\n" + "\n".join(timeouts))
    with (engine / "lib.rs").open("a") as mod:
        mod.write("pub mod singbox_process;\n")
    with t.open("a") as mod:
        mod.write("pub mod lifecycle { pub mod pause; }\n")
    runtime = tunnel / "runtime/mod.rs"
    timings = between(runtime, "/// Deadlines and intervals", "/// The start request the next attempt")
    runtime.write_text("pub mod capture;\n#[cfg(test)] mod crash;\n#[cfg(test)] mod tests;\n"
                       "use std::time::Duration;\n" + timings)
    # Reuse the exact runtime egress proof, including timings and response
    # classification. Only loopback URLs from echo_tests are exercised.
    with runtime.open("a") as mod:
        mod.write("#[cfg(test)] mod echo_projection;\n")
    engines = runtime.with_name("engines.rs")
    src = ("use std::net::IpAddr;\nuse std::sync::Arc;\nuse std::time::Duration;\n"
           "use async_trait::async_trait;\nuse futures_util::{StreamExt, stream::FuturesUnordered};\n"
           "use tokio::time::sleep;\nuse tokio_util::sync::CancellationToken;\n"
           "use vpnte_base::{AppError, AppResult, ErrorKind, Msg};\n"
           "use vpnte_core::net::{Route, builder_for};\nuse vpnte_profiles::model::Profile;\n"
           + between(engines, "#[async_trait]\npub trait HandshakeGate:", "#[async_trait]\nimpl CoreProc for SingBoxProcess")
           + between(engines, "/// Public-IP echo services, in order", "/// The engine executables a runtime starts")
           + between(engines, "/// The egress proof's budget through a route", "#[async_trait]\nimpl Engines for RealEngines")
           + engines.read_text()[engines.read_text().index("#[cfg(test)]\nmod echo_tests {"):])
    # Preserve the full original for the crate-wide locale usage test.
    runtime.with_name("echo_projection.rs").write_text(src)
    # Keep route-confirmation semantics and test their pure/paused portions
    # without creating adapters or opening a desktop session.
    with runtime.open("a") as mod:
        mod.write("#[cfg(test)] mod switch_projection;\n")
    switch = runtime.with_name("switch_ops.rs")
    src = ("use vpnte_base::{AppError, AppResult, ErrorKind, Msg};\n"
           "use std::time::Duration;\nuse tokio_util::sync::CancellationToken;\n"
           "use super::echo_projection::{EchoFailure, echo_failed, echo_failure};\n"
           + between(switch, "/// How long a candidate proven", "/// How often a fresh candidate")
           + between(switch, "fn unconfirmed(", "/// The runtime's effects for one protected switch.")
           + between(switch, "/// The tunnel's echo", "/// How long a switch's stage")
           + between(switch, "#[cfg(test)]\nmod confirm_tests {", "#[cfg(test)]\nmod exit_tests {"))
    runtime.with_name("switch_projection.rs").write_text(src)
    tests = runtime.parent / "tests/mod.rs"
    helper = between(tests, "pub fn local_req()", "/// Obvious fakes:")
    tests.write_text("use std::sync::Arc;\nuse crate::api::{StartRequest, CaptureKind};\n"
                     "use vpnte_base::types::KillSwitchLevel;\n" + helper
                     + tests.read_text()[tests.read_text().index("pub fn vpn_req("):])
    capture = tunnel / "runtime/capture/mod.rs"
    src = capture.read_text()
    src = src.replace("#[cfg(test)]\npub(crate) use passes::model_probe;\n", "")
    src = src.replace("pub use tun::TunCapture;\n", "")
    src = src.replace("#[cfg(test)]\npub(crate) use tun::tun_config;",
                      "pub use tun::{fixture_probe, fixture_tun_config};")
    capture.write_text(src)
    tun = capture.with_name("tun.rs")
    src = ("use std::net::SocketAddr;\nuse serde_json::Value;\n"
           "use vpnte_engine::singbox_config::{self, ConfigError, ConfigInputs, TunParams};\n"
           "use vpnte_winnet::adapters;\nuse super::{CapturePlan, EngineParts, PassProbe};\n"
           + between(tun, "/// Any port does:", "/// Lab knob (the lab feature only")
           + between(tun, "/// The sing-box config of a TUN session", "#[cfg(test)]\nmod tests {"))
    src += ("pub fn fixture_probe() -> Option<PassProbe> { Some(Box::pin(probe_tun())) }\n"
            "pub fn fixture_tun_config(plan: &CapturePlan, parts: &EngineParts) "
            "-> Result<(Value, [u8; 32]), ConfigError> { tun_config(plan, parts) }\n")
    tun.write_text(src)
    # Speed test through the same measure(), Dials and HTTP clients, without the
    # Win32 atomic document store and its history/run wrapper.
    probes = crate("probes", None,
                   "pub mod discipline;\npub mod ping;\npub mod speedtest;\n"
                   "mod ip_echo;\npub mod public_ip;\npub mod ip_monitor;\npub mod diagnostics;\n"
                   "pub mod geo;\npub mod live_stages;\n"
                   "pub mod local_proxy;\n")
    # Pure grouping and exclusion of own endpoints, never scan the host.
    proxy = probes / "local_proxy/mod.rs"
    proxy.write_text("pub mod candidates;\npub mod handshake;\n"
                     "use candidates::*;\n"
                     + between(proxy, "/// What the real scan must leave out", "/// One full scan of the system, budget")
                     + "#[cfg(test)] mod tests;\n")
    proxy_tests = proxy.with_name("tests.rs")
    proxy_tests.write_text("use super::*;\nuse std::net::{Ipv4Addr, SocketAddr};\n"
                           + between(proxy_tests, "fn lo(port:", "#[derive(Clone, Copy)]")
                           + between(proxy_tests, "/// A Soft session sets WinINet", "#[test]\nfn listeners_are_filtered"))
    # Keep the actual country/ASN request logic and its injected transport
    # tests. Exclude the Windows settings-bound route builder and system DNS.
    geo = probes / "geo/mod.rs"
    src = geo.read_text()
    for start, end in (("/// Request routes of geo lookups", "/// One shared read of an IP"),
                       ("    /// Entry-IP country of a server name", "    /// ASN, organisation, network"),
                       ("/// Owner of a one-off lookup:", "/// Why a country was not verified.")):
        src = src.replace(between(geo, start, end), "")
    omit = ("use vpnte_core::settings::", "use vpnte_core::resolve::", "use vpnte_base::types::ProxyKind;")
    src = src.replace("{HostPort, Route, is_public_ip}", "{Route, is_public_ip}")
    src = src.replace("{Instant, interval, sleep_until, timeout}", "{Instant, interval, sleep_until}")
    geo.write_text("\n".join(line for line in src.splitlines() if not line.startswith(omit)))
    geo_tests = probes / "geo/tests.rs"
    src = geo_tests.read_text().replace(between(
        geo_tests, "/// Routes: TUN running", "/// ASN answers:"), "")
    geo_tests.write_text("\n".join(line for line in src.splitlines() if not line.startswith(omit)))
    # Standalone ASN response handling only; not Windows networking or live checks.
    stages = probes / "live_stages/mod.rs"
    stages.write_text(between(stages, "use std::time::Duration;", "pub mod dns;")
                      + "pub mod geo;\n"
                      + between(stages, "/// Timeouts of the stages", "/// Common head of a stage")
                      + between(stages, "/// Error text of a cancelled stage", "/// Milliseconds since"))
    # Routing verdicts and the injected EchoFn, not the Windows report collector.
    routing = probes / "diagnostics/tests.rs"
    imports = between(routing, "use std::net::IpAddr;", "fn item(category:")
    imports = imports.replace("use vpnte_base::types::{Loopback, Verdict};",
                              "use vpnte_base::types::Loopback;")
    imports = imports.replace("use vpnte_base::{ErrorKind, Msg};", "use vpnte_base::ErrorKind;")
    imports = imports.replace("use super::*;\n", "")
    routing.write_text(imports + between(routing, "/// AT-00-003/004/005", "/// Client listeners for"))
    project_report(core, probes)
    project_small_replies(probes)
    ping = probes / "ping/mod.rs"
    # TCP sample, fallback policy and scripted SOCKS tests; no adapter lookup,
    # Win32 ICMP call, system DNS or unbound connection to an external server.
    ping.write_text(
        "use std::net::{IpAddr, SocketAddr};\nuse std::time::Duration;\n"
        "use tokio::net::TcpSocket;\nuse tokio::time::{Instant, timeout};\n"
        "use futures_util::future::join_all;\n"
        "use futures_util::stream::{FuturesUnordered, StreamExt};\n"
        "use serde::{Deserialize, Serialize};\nmod socks;\nuse socks::rtt_ms;\n"
        "#[cfg(test)] mod tests;\n"
        + between(ping, "/// Per TCP sample", "/// Name resolution before")
        + between(ping, "const UNBOUND_HEAD_START:", "/// How probes reach the network")
        + between(ping, "/// How a ping sample", "/// What to ping")
        + between(ping, "pub fn is_loopback_host(", "/// The round trip of an echo reply")
        + between(ping, "/// `physical`, joined", "/// [`SAMPLES`] SOCKS")
        + between(ping, "/// Returns the TCP result", "/// One ICMP echo (optionally"))
    ping_tests = ping.with_name("tests.rs")
    ping_tests.write_text(
        "use super::*;\nuse tokio::net::TcpListener;\nuse vpnte_core::net::Host as NetHost;\n"
        + between(ping_tests, "/// AT-00-003 vector 20", "/// Vector 22:")
        + between(ping_tests, "/// The 3 ms anti-spoofing gate", "/// Vector 24:")
        + between(ping_tests, "async fn after<T>", "/// UDP transports are ICMP-only targets;"))
    pm = probes.parent / "Cargo.toml"
    pm.write_text("\n".join(line for line in pm.read_text().splitlines()
                            if not line.startswith("windows = ")) + "\n")
    (probes / "discipline/mod.rs").write_text("mod budget;\npub use budget::*;\n")
    project_netmode(core, probes)
    # Classification only: neither the resolver nor a live site is used.
    with (probes / "lib.rs").open("a") as mod:
        mod.write("#[cfg(test)] pub mod availability;\n")
    avail = probes / "availability/mod.rs"
    avail.write_text("mod geo_block;\nmod report;\nmod verdict;\nmod target;\nmod tests;\n"
                     "use geo_block::*;\nuse report::*;\nuse verdict::*;\n"
                     + between(avail, "/// Score each side independently", "fn failed("))
    tests = avail.with_name("tests.rs")
    tests.write_text("use super::*;\nuse serde_json::Value;\n"
                     + between(tests, "/// Russian text of a key", "const PAGE:"))
    speed = probes / "speedtest/mod.rs"
    src = between(speed, "mod dials;", "/// Runs a test as the `speed-test`")
    omit = ("mod history;", "pub use history::", "use vpnte_core::store::",
            "use vpnte_core::ops::", "use std::future::Future;")
    src = src.replace(between(speed, "fn server_changed() -> AppError", "/// Bound of one egress"), "")
    speed.write_text("\n".join(line for line in src.splitlines() if not line.startswith(omit)))
    # Exclude only the Windows history/storage wiring and its three tests;
    # keep the HTTP/1, HTTP/2, timing, cancellation and handshake-budget tests.
    tests = probes / "speedtest/tests.rs"
    src = tests.read_text()
    for start, end in (("/// A throw-away data root", "/// Routes of a healthy speed-test server."),
                       ("fn env(plan:", "/// speedTestOperations.test.ts: a failing server"),
                       ("/// B-ST-5: the connection", "/// B-ST-4: a failed upload"),
                       ("/// speedTestOperations.test.ts (AT-00-003): an operation", "/// The production plan: HTTPS first")):
        src = src.replace(between(tests, start, end), "")
    omit = ("use vpnte_core::", "use std::path::PathBuf;")
    tests.write_text("\n".join(line for line in src.splitlines() if not line.startswith(omit)))
    shutil.copytree(LAB / "src", dest / "crates/lab/src")
    # Keep the watch-based app canary ownership guard and tests; no desktop
    # services, actual OS resolver, notifier, filter or adapter code runs.
    leaks = root / "crates/app/src/svc_tunnel/leaks.rs"
    app_checks = dest / "crates/lab/src/canary_checks.rs"
    app_checks.write_text(
        "use tokio::sync::watch;\nuse tokio_util::sync::CancellationToken;\n"
        "use vpnte_probes::netmode::{Canary, CanaryLookup, dns_canary};\n"
        "use vpnte_tunnel::api::{TunStatus, CaptureKind};\n"
        + between(leaks, "/// A DNS result belongs to one active TUN run.", "#[cfg(test)]\nmod tests {"))
    with app_checks.with_name("main.rs").open("a") as mod:
        mod.write("#[cfg(test)] mod canary_checks;\n")
    shutil.copyfile(LAB / "Cargo.toml", dest / "crates/lab/Cargo.toml")
    return dest


def verify_lock(root, dest):
    """No third-party source/version/checksum may drift from the product lockfile."""
    def entries(path):
        pkgs = tomllib.loads(path.read_text())["package"]
        return {(p["name"], p["version"], p["source"], p["checksum"])
                for p in pkgs if "source" in p}

    drift = entries(dest / "Cargo.lock") - entries(root / "Cargo.lock")
    if drift:
        raise ValueError(f"unreviewed packages in projection: {sorted(drift)}")


def build(root, dest, target, *, offline=True):
    project(root, dest)
    target = target.resolve()
    # Resolve the smaller graph, then check its content *before* running any build scripts.
    flags = ["--offline"] if offline else []
    subprocess.run(["cargo", "metadata", "--format-version=1", "--filter-platform",
                    "x86_64-unknown-linux-gnu", *flags],
                   cwd=dest, stdout=subprocess.DEVNULL, check=True)
    verify_lock(root, dest)
    flags = ["--offline", "--locked", "--target-dir", str(target)]
    subprocess.run(["cargo", "build", "-p", "vpnte-lab", *flags], cwd=dest, check=True)
    return target / "debug/vpnte-lab"


if __name__ == "__main__":
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("destination", type=Path)
    arg.add_argument("--root", type=Path, default=ROOT)
    arg.add_argument("--target", type=Path)
    arg.add_argument("--fetch", action="store_true", help="allow fetching the locked build dependencies")
    args = arg.parse_args()
    if args.target:
        print(build(args.root, args.destination, args.target, offline=not args.fetch))
    else:
        print(project(args.root, args.destination))
