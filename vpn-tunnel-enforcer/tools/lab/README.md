# Linux packet lab (not a Windows VM)

This is a **test fixture**, not another shipped client. The Rust client under
`src/` imports an ephemeral Shadowsocks profile with the product's URI parser,
emits its native outbound, builds a complete client config with
`vpnte_engine::singbox_config::build`, and sends that JSON unchanged to the
pinned Linux sing-box. A separate sing-box instance is the test peer. Only the
peer config is handwritten. No real profile, credential, service state or
public speed-test provider is used.

## Reproduce

From `vpn-tunnel-enforcer/` at a clean Git commit, as a regular user on
Debian 13 amd64, use a dedicated scratch directory **outside** the source.
Requires Python 3.11+, Git, curl, dpkg-deb, ldd, standard runtime dependencies
of Debian's qemu-system-x86, tcpdump and iproute2, Rust/Cargo compatible with
the product lockfile (workspace MSRV 1.99), a C build toolchain and enough
room for Cargo's cache and target directory. Host test sockets use only
loopback; no root, KVM, host TUN, firewall edits, or host packet capture.

```sh
scratch=$(mktemp -d)
# Setup only. Downloads missing, SHA-256-pinned inputs, never installs them.
python3 -B tools/lab/deps.py "$scratch/deps" --fetch
python3 -B tools/lab/run.py "$scratch/deps" "$scratch/run1" \
    --target "$scratch/target" --fetch-cargo
# Offline rerun with the same caches. Use a fresh output directory each time.
python3 -B tools/lab/run.py "$scratch/deps" "$scratch/run2" \
    --target "$scratch/target"
# Replay only the evidence: no build, no network, no VM.
python3 -B tools/lab/evidence.py "$scratch/run2/guest.log"
python3 -B tools/lab/test_evidence.py "$scratch/run2"
```

The two fetch flags are independent. Omit both when inputs are provisioned.
The Debian paths and SHA-256s in `pins.json` come from trixie 13.8 main
amd64 (signed InRelease dated 2026-11-21, Packages.xz SHA-256
`be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412`).
`deps.py` pins both the [sing-box 1.14.4 release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)
archive and extracted executable. Preserve the verified inputs in a local
cache: mirrors may retire old builds. Do not silently substitute versions.
The guest contains the regular shared objects resolved by `ldd` for the
verified tools and locally built binary, not host settings or certificates.

## Scope of the build

`project.py` constructs a temporary, narrower workspace, **not** replacement
Win32 APIs. It keeps the product's lockfile as a starting point and checks
that resolved third-party names, versions, sources and checksums are a subset
before building offline. It narrows module roots/manifests, extracts the
exact four adapter constants, the engine selection enum, the loopback helper,
the portable speed-test code through `measure` (not Windows store/history)
and local HTTP/1 and HTTP/2 tests, including shaped loopback transfers.
The ping tests run production TCP samples and SOCKS against local listeners,
plus deterministic fallback timing. Network diagnostics use scripted answers
and real localhost UDP (STUN and QUIC test responders), not the external
reference hosts. The exact app canary ownership guard is exercised with
status changes, shutdown and fake resolver answers. No Win32 echo, system
DNS or adapter lookup runs here. Own-listener exclusions are checked on
synthetic rows and proxy hints only, never on a host process table or real
configuration files. Availability scoring uses synthetic page contents,
not live sites. Proxy report and snapshot fields, plus app log freshness,
are checked against in-memory fixtures (no registry reads or real logs).
Small diagnostic response framing uses in-memory duplex streams and trace
fixtures, including truncated and chunked replies; no remote trace is requested.
The tunnel projection includes API, outcome, state machine, switch
coordinator, bounded switch proof, crash policy, pause policy, capture plan, ProxyCapture,
wait_passing, and the original egress proof with its loopback echo tests.
It also tests portable history row parsing, period totals and JSON/CSV export,
not Win32 store persistence or visual rendering. It extracts just the original
bound probe and config functions from tun.rs
with public test shims, not Win32 adapter or WFP management. The desktop
workspace is unchanged.

`sources.json` maps the Rust fixture binary's local dep-info inputs to hashes
and marks whether each matches the original; this is **not** a line-coverage
report. The runner requires the original SS importer, config builder, SOCKS5,
speed latency and transfer modules, and expected regression names. Logs
`base.log`, `tunnel.log`, `probes.log`, `core.log` and `lab.log` name the
host-side tests. Speed and egress tests run serially so shaped-loopback
traffic does not compete for their timing windows. The base tests embed
the original English and Russian UI catalogues but run no UI. The core
filter is only the proxy route and SOCKS5 tests. The probe projection includes IP monitor state and
routing verdicts with injected answers, public-IP parsers, and country/ASN
tests with local or injected responses. The Windows settings-bound route
builder and system-DNS path for entry-country lookups are not projected.
The manual external provider test and host resolver test are explicitly
excluded. A failing assertion fails the run; no success by retry.

## Topology and checks

* QEMU TCG, one CPU, 768 MiB; diskless initramfs, **no virtual NIC**, no
  shared folders, host mounts or VM management port. `guest.sh` is PID 1
  there only; do not invoke it on the host. The test binary additionally
  requires the initramfs sentinel and kernel command-line flag.
* Inside the VM a private veth joins client `198.18.1.1` to peer namespace
  `198.18.1.2`. The nominal default gateway `.3` is deliberately absent.
  The peer has no default route and owns HTTP, UDP, speed and DNS fixtures
  on TEST-NET-1. The ordinary origin request must fail before and after the
  tunnel, and during a peer outage. The error must be transport-related
  and the origin must not observe the negative marker.
* The client starts mixed TUN, gVisor TUN, then proxy capture. Both tunnels
  check the route to the peer versus the origin, the product's TUN-bound
  packet probe (must answer, even though a silent probe is only advisory to
  the app), a second strict TCP connect on another port,
  fresh HTTP and UDP markers, UDP queries to the TUN resolver answered via
  a single configured TCP DNS upstream through the proxy, and both TUN
  packet counter deltas. A mixed-mode peer stop/restart must restore the
  three exchanges **without** restarting the client. A separate check
  uses the authenticated product SOCKS5 probe. Proxy mode must verify the
  listener via ProxyCapture::ready and check, reach the origin without a
  TUN, then prove port release via ProxyCapture::wait_gone. gVisor runs the real speed measurement with a
  guest-only plan (3 × 8192 B in each direction): a functional check, not
  a benchmark. Server-side HTTP/UDP/DNS and transfer logs corroborate it.
* Each ordinary disconnect waits for sing-box to exit, checks TUN removal
  and diffs guest links, addresses, rules, routes and resolver-file digest
  against the pre-connect snapshot. The host's network is never changed.
* Guest tcpdump captures the outer wire throughout and the mixed TUN across
  the outage. Each tcpdump requests a 32 MiB guest capture buffer (`-B 32768`,
  in KiB), at most two active requests for 64 MiB on the 768 MiB guest. The
  full snapshot length is unchanged. Any kernel drop aborts the run before
  that capture is exported. `evidence.py` reports the interface and loss
  rather than blaming the next missing checkpoint; it verifies lengths and zero kernel drops,
  correlates HTTP/UDP/DNS requests and replies on the TUN, checks peer-only
  outer TCP/UDP with payload in both directions and rejects clear fixture
  markers on the wire. On the TUN, IPv6 is rejected except for a counted,
  checksum-verified local router solicitation (Linux interface setup, not
  IPv6 data-plane coverage). This is bounded evidence for these flows, **not**
  cryptographic verification or exhaustive leak detection. The negative
  controls perturb copies of logs and captures; each must be rejected.
* Only a complete run writes `result.json` with Git SHA, tool/kernel
  versions, fingerprints, test counts and checks. Keep `guest.log` and
  `lan0.pcap`/`labtun0.pcap` together for independent replay.

This does **not** verify the Windows UI, Windows service, Wintun, WFP, UAC,
system proxy, Windows DNS settings, WebView2, real user networks, public
providers, Xray, IPv6 data, or recovery after a hard process/OS crash.
A real isolated Windows run is still necessary for those platform contracts.
