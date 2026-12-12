"""Run allowlisted x64 Rust test PEs in a diskless, loopback-only Linux/Wine guest.

Python 3.11+ on Debian x86-64. The host never runs a PE. No OS image, SDK,
kernel driver, root, KVM or credentials. This cannot certify native Windows.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lab"))
import deps
from initramfs import Archive
from vm import KERNEL

WINE = "usr/lib/x86_64-linux-gnu/wine"
WINE_PINS = json.loads((HERE / "wine-pins.json").read_text())
CASES = json.loads((HERE / "wine-cases.json").read_text())
PACKETS = {"sink", "vpnte-probes", "vpnte-update", "vpnte-engine", "vpnte-proxies"}
# Mixed suites can legitimately have no traffic in a narrower, state-only
# replay. These fixtures, however, require a real loopback request to pass.
PACKET_CASES = {
    "vpnte-app": {
        "api_settings::tests::flows::wizard::an_hwid_bound_subscription_is_added_after_the_click",
        "svc_tunnel::probe::tests::a_clean_tunnel_session_reads_no_leaks",
        "svc_tunnel::traffic::tests::real_sampler_replaces_a_stalled_controller_without_replaying_old_totals_or_hits",
    },
    "vpnte-automation": {"autopilot::tests::http_probe_requires_complete_bounded_headers"},
}
VM_PINS = {name: pin for name, pin in deps.PINS.items()
           if name not in {"iproute2.deb", "tcpdump.deb"}}
ENV = {"PATH": os.defpath, "LC_ALL": "C"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def dependencies(cache, fetch):
    """Reuse the portable lab's verified kernel/QEMU packages, not its VPN engines."""
    cache.mkdir(parents=True, exist_ok=True)
    for name, pin in (VM_PINS | WINE_PINS).items():
        deps.dependency(cache / name, deps.DEBIAN + pin["path"], pin["sha256"], fetch)


class GzipArchive(Archive):
    """Use the same newc writer but don't materialise a gigabyte of uncompressed PE files."""

    def __enter__(self):
        self.file = gzip.GzipFile(self.path, "xb", compresslevel=1, mtime=0)
        return self


def wine_files(arc, local, archive):
    # Only the x64 modules are used. No package scripts, optional desktop
    # environment or 32-bit programs. Keep the native Wine modules for ldd.
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", archive],
                          stdout=subprocess.PIPE, env=ENV) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|", bufsize=1 << 20) as tar:
            for m in tar:
                guest = PurePosixPath(m.name)
                require(not guest.is_absolute() and ".." not in guest.parts, "invalid package path")
                name = str(guest)
                if not m.isfile():
                    continue
                if name.startswith(WINE + "/x86_64-windows/"):
                    arc.add(name, tar.extractfile(m).read(), 0o755)
                elif name.startswith((WINE + "/x86_64-unix/", "usr/share/wine/")):
                    dest = local / guest
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with dest.open("xb") as f:
                        f.write(tar.extractfile(m).read())
                    dest.chmod(m.mode & 0o755)
        proc.stdout.read()
        require(proc.wait() == 0, "could not unpack libwine")

    zlib = (local / "usr/x86_64-w64-mingw32/lib/zlib1.dll").read_bytes()
    arc.add("lab/zlib1.dll", zlib)
    arc.add(WINE + "/x86_64-windows/zlib1.dll", zlib)
    for folder in (WINE, "usr/share/wine"):
        for path in sorted((local / folder).rglob("*")):
            if path.is_file() and not path.is_symlink():
                arc.add(str(path.relative_to(local)), path.read_bytes(), path.stat().st_mode & 0o755)


def linux_libs(arc, local):
    # Load only distro shared objects, never host user files/configuration.
    # Run ldd solely on pinned Linux binaries and distro libraries, not test PEs.
    wine_dir = local / WINE
    unix = wine_dir / "x86_64-unix"
    extra = [Path("/lib/x86_64-linux-gnu") / name for name in (
        "libgnutls.so.30", "libfreetype.so.6", "libfontconfig.so.1",
        "libz.so.1", "libnss_files.so.2", "libgcc_s.so.1")]
    inputs = [wine_dir / "wine", wine_dir / "wineserver", *unix.glob("*.so"), *extra]
    libs = set(extra)
    for target in inputs:
        listing = subprocess.check_output(["ldd", target], text=True,
                                          env=ENV | {"LD_LIBRARY_PATH": str(unix)})
        for soname in re.findall(r"(/\S+) \(0x[0-9a-f]+\)", listing):
            so = Path(soname)
            if so.is_relative_to(unix):
                continue
            require(so.resolve().is_relative_to("/usr/lib"), "non-system dependency")
            libs.add(so)
    digest = hashlib.sha256()
    for so in sorted(libs):
        raw = so.read_bytes()
        digest.update(str(so).encode() + b"\0" + hashlib.sha256(raw).digest())
        arc.add(str(so).lstrip("/"), raw, 0o755)
    print("System library set:", len(libs), digest.hexdigest(), flush=True)


def selectors(package):
    require(package in CASES and re.fullmatch(r"[a-z0-9-]+", package), "unknown suite")
    cases = CASES[package]
    require(cases and len(cases) == len(set(cases)), f"{package}: empty/duplicate suite")
    for case in cases:
        require(re.fullmatch(r"[a-z0-9_]+(?:::[a-z0-9_]+)+", case), "invalid case")
    return cases


def reviewed_subset(data, packages):
    """An evidence file may narrow a run, never introduce new suite names or cases."""
    def distinct(pairs):
        require(len(dict(pairs)) == len(pairs), "duplicate suite selector")
        return dict(pairs)

    subset = json.loads(data, object_pairs_hook=distinct)
    require(isinstance(subset, dict) and subset and set(subset) == set(packages),
            "subset must specify every and only the selected suites")
    for package, names in subset.items():
        allowed = set(selectors(package))
        require(isinstance(names, list) and names and
                all(isinstance(name, str) and name in allowed for name in names) and
                len(names) == len(set(names)), f"{package}: expected unique reviewed cases")
    return subset


TARGET = "x86_64-pc-windows-gnu"


def engine_lab_required():
    """Two synthetic sweep fixtures exist only in the optional test build."""
    return any(name.startswith("mihomo_process::") for name in selectors("vpnte-engine"))


def collect_artifacts(packages, output, root):
    """Use only the test PEs Cargo reported; never look up old files by glob."""
    expected = {p.replace("-", "_"): p for p in packages}
    found = {}
    finished = []
    for line in output.splitlines():
        obj = json.loads(line)
        if obj["reason"] == "build-finished":
            finished.append(obj["success"])
        elif obj["reason"] == "compiler-artifact" and obj["profile"]["test"]:
            target = obj["target"]
            if "lib" not in target["kind"] or target["name"] not in expected:
                continue
            package = expected[target["name"]]
            if package == "vpnte-engine":
                features = obj.get("features")
                require(isinstance(features, list) and ("lab" in features) == engine_lab_required(),
                        "vpnte-engine: Cargo feature set does not match the selected tests")
            require(package not in found and obj["executable"], f"{package}: missing or duplicate PE")
            exe = Path(obj["executable"]).resolve(strict=True)
            require(exe.is_relative_to(root / TARGET / "debug") and
                    exe.is_file() and exe.suffix.lower() == ".exe", f"{package}: unexpected target")
            found[package] = exe
    require(finished == [True] and set(found) == set(packages), "incomplete Cargo output")
    return {package: found[package] for package in packages}


def build(packages):
    for package in packages:
        selectors(package)
        require(package.startswith("vpnte-"), "standalone Rust tests require --pe")
    require(len(packages) == len(set(packages)), "duplicate build selector")
    workspace = HERE.parents[1]
    target = (workspace / os.environ.get("CARGO_TARGET_DIR", "target")).resolve()
    cmd = ["cargo", "test", "--locked", "--offline", "--target", TARGET, "--lib",
           "--no-run", "--message-format=json-render-diagnostics", "-j1",
           "--target-dir", str(target)]
    for package in packages:
        cmd.extend(["-p", package])
    if "vpnte-engine" in packages and engine_lab_required():
        # Package-qualified and test-only. Never enable lab on a product binary.
        cmd.extend(["--features", "vpnte-engine/lab"])
    env = os.environ | {"CARGO_PROFILE_TEST_DEBUG": "0", "CARGO_INCREMENTAL": "0"}
    output = subprocess.check_output(cmd, cwd=workspace, env=env, text=True)
    return collect_artifacts(packages, output, target)


def webview_loader():
    # The GNU target uses a dynamic WebView2 loader even for non-UI test
    # paths. Use the crate already fetched by Cargo (no SDK or WebView runtime).
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    matches = sorted((home / "registry/cache").glob("*/webview2-com-sys-0.38.2.crate"))
    expected = "381336cfffd772377d291702245447a5251a2ffa5bad679c99e61bc48bacbf9c"
    archive = next((p for p in matches if deps.digest(p) == expected), None)
    require(archive, "need Cargo.lock webview2-com-sys 0.38.2 in Cargo's cache")
    with tarfile.open(archive, mode="r:gz") as crate:
        data = crate.extractfile("webview2-com-sys-0.38.2/x64/WebView2Loader.dll").read()
    loader = hashlib.sha256(data).hexdigest()
    require(loader == "8427b1fc58ec707813e5c0a51eb5d69397bb333250a7b891be4d3b123f1e0f1c",
            "x64 WebView2Loader hash mismatch")
    print("WebView2Loader.dll", loader, flush=True)
    return data


def pe_bytes(path):
    require(path.is_file() and path.suffix.lower() == ".exe", "expected PE")
    data = path.read_bytes()
    nt = int.from_bytes(data[60:64], "little")
    require(data[:2] == b"MZ" and data[nt:nt+6] == b"PE\0\0d\x86", "expected AMD64 PE")
    return data


def product_version():
    with (HERE.parents[1] / "Cargo.toml").open("rb") as f:
        version = tomllib.load(f)["workspace"]["package"]["version"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", version),
            "invalid workspace version")
    return version


def prepare(arc, binaries, product=None):
    script = (HERE / "wine-user.sh").read_text() + "\n"
    if product:
        require(not binaries, "run the product entry point separately")
        data = pe_bytes(product)
        print("PE vpn-tunnel-enforcer", hashlib.sha256(data).hexdigest(),
              "expected version", product_version(), flush=True)
        arc.add("lab/WebView2Loader.dll", webview_loader())
        arc.add("lab/vpn-tunnel-enforcer.exe", data, 0o755)
        script += "version_only\n"
    if {"vpnte-app", "vpnte-ui"}.intersection(binaries):
        arc.add("lab/WebView2Loader.dll", webview_loader())
    for package, path in binaries.items():
        names = selectors(package)
        data = pe_bytes(path)
        print("PE", package, hashlib.sha256(data).hexdigest(), len(names), flush=True)
        arc.add("lab/" + package + ".exe", data, 0o755)
        script += "run " + package + " " + " ".join(names) + "\n"
    arc.add("cases", (script + 'exit "$failed"\n').encode())


def image(cache, local, target, binaries, product=None):
    for name in (VM_PINS | WINE_PINS):
        if name != "libwine.deb":
            subprocess.run(["dpkg-deb", "-x", cache / name, local], check=True, env=ENV)
    with GzipArchive(target) as arc:
        for folder in ("proc", "sys", "run", "etc", "tmp", "home/lab", "var", "root"):
            arc.mkdir(folder)
        arc.console()
        arc.add("vpn-wine-guest", b"")
        arc.add("bin/busybox", (local / "usr/bin/busybox").read_bytes(), 0o755)
        arc.link("bin/sh", "busybox")
        arc.add("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\nlab:x:1000:1000:lab:/home/lab:/bin/sh\n")
        arc.add("etc/group", b"root:x:0:\nlab:x:1000:\n")
        arc.add("etc/hosts", b"127.0.0.1 localhost vpnte-lab\n::1 localhost\n")
        arc.add("etc/nsswitch.conf", b"passwd: files\ngroup: files\nhosts: files\n")
        arc.add("etc/fonts/fonts.conf",
                b"<fontconfig><dir>/usr/share/fonts</dir><cachedir>/tmp/fonts</cachedir></fontconfig>\n")
        font = "usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
        arc.add(font, Path("/", font).read_bytes())
        wine_files(arc, local, cache / "libwine.deb")
        linux_libs(arc, local)
        arc.add("init", (HERE / "wine-init.sh").read_bytes(), 0o755)
        prepare(arc, binaries, product)


def run(local, target, log):
    command = [
        local / "usr/bin/qemu-system-x86_64", "-L", local / "usr/share/qemu",
        "-bios", local / "usr/share/seabios/bios-256k.bin",
        "-nodefaults", "-no-reboot", "-machine", "pc,accel=tcg", "-cpu", "max",
        "-smp", "1", "-m", "3072", "-nic", "none", "-serial", "stdio",
        "-display", "none", "-monitor", "none", "-kernel", local / "boot" / f"vmlinuz-{KERNEL}",
        "-initrd", target, "-append", "console=ttyS0 quiet panic=-1",
    ]
    print("Linux", KERNEL, "QEMU TCG, no NIC; initramfs:", deps.digest(target), flush=True)
    with log.open("xb") as out:
        subprocess.run(command, env=ENV | {"LD_LIBRARY_PATH": str(local / "usr/lib/x86_64-linux-gnu")},
                       stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                       timeout=720, check=True)


def verify_version(text, version):
    lines = text.splitlines()
    marks = [line for line in lines if line.startswith("LAB_")]
    require(any(line.startswith("wine-11.0 ") for line in lines), "Wine 11 not confirmed")
    require(marks == ["LAB_NETWORK_BEFORE=lo", "LAB_UID=1000", "LAB_READY", "LAB_VERSION_BEGIN",
                      "LAB_VERSION_DONE=0", "LAB_NETWORK_AFTER=lo", "LAB_EXIT=0"],
            "version command failed or incomplete")
    require(lines[lines.index("LAB_VERSION_BEGIN")+1:lines.index("LAB_VERSION_DONE=0")] == [version],
            "version output does not match the workspace")


def verify(text, packages):
    lines = text.splitlines()
    marks = [line for line in lines if line.startswith("LAB_")]
    required = ["LAB_NETWORK_BEFORE=lo", "LAB_UID=1000", "LAB_READY"]
    require(any(line.startswith("wine-11.0 ") for line in lines), "Wine 11 not confirmed")
    count = 0
    for package in packages:
        expected = sorted(selectors(package))
        begin, end = "LAB_BEGIN=" + package, "LAB_DONE=" + package + "/0"
        require(begin in lines and end in lines, f"{package}: test process failed or incomplete")
        body = lines[lines.index(begin) + 1:lines.index(end)]
        plural = "test" if len(expected) == 1 else "tests"
        runs = [s for s in body if re.fullmatch(r"running [0-9]+ tests?", s)]
        require(runs == [f"running {len(expected)} {plural}"], f"{package}: wrong test count")
        totals = [s for s in body if s.startswith("test result:")]
        want = f"test result: ok. {len(expected)} passed; 0 failed; 0 ignored; 0 measured;"
        require(len(totals) == 1 and totals[0].startswith(want), f"{package}: invalid totals")
        # A test can write directly to stdout (e.g. --version, startup tracing)
        # between libtest's "... " and "ok". Check each complete block AND
        # --show-output's final successes list independently, including names.
        sections = [i for i, line in enumerate(body) if line == "successes:"]
        require(len(sections) == 2, f"{package}: missing success list")
        first, last = sections
        reported = [s for s in body[last+1:body.index(totals[0])] if s]
        require(sorted(reported) == ["    " + n for n in expected], f"{package}: wrong success list")
        entries = [(i, m[1]) for i, s in enumerate(body[:first])
                   if (m := re.match(r"test ([a-z0-9_:]+) \.\.\. ", s))]
        require(sorted(name for _, name in entries) == expected, f"{package}: wrong exact cases")
        stops = [i for i, _ in entries[1:]] + [first]
        for (start, name), stop in zip(entries, stops, strict=True):
            block = "\n".join(body[start:stop]).rstrip()
            status = block.removeprefix(f"test {name} ... ").splitlines()
            require(status and status[-1] == "ok" and "FAILED" not in status,
                    f"{package}: {name} not confirmed")
        require(not re.search(r"\bskip(?:ped|ping)?\b|unimplemented function",
                              "\n".join(body), re.I), f"{package}: skipped or unsupported")
        packets = re.fullmatch(r"LAB_RX=" + package + r"/(\d+)", body[-1])
        needs_packets = package in PACKETS or not PACKET_CASES.get(package, set()).isdisjoint(expected)
        require(packets and (not needs_packets or int(packets[1]) > 0),
                f"{package}: missing loopback evidence")
        required.extend([begin, body[-1], end])
        count += len(expected)
    required.extend(["LAB_NETWORK_AFTER=lo", "LAB_EXIT=0"])
    require(count and marks == required, "missing, repeated or out-of-order receipts")
    return count


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("cache", type=Path)
    arg.add_argument("--fetch", action="store_true", help="fetch pinned Debian packages only, then exit")
    arg.add_argument("--build", action="append", default=[], metavar="SUITE",
                     help="build this workspace test PE with offline Cargo (repeatable)")
    arg.add_argument("--app-version", type=Path, metavar="PRODUCT.EXE",
                     help="run only the desktop binary's --version and require the workspace version")
    arg.add_argument("--pe", action="append", default=[], metavar="SUITE=TEST.EXE")
    arg.add_argument("--subset", type=Path, metavar="REVIEWED.JSON",
                     help="narrow tests to exact names already allowlisted, for all selected suites")
    arg.add_argument("--log", type=Path, help="new serial capture file (always keep it on failures)")
    opt = arg.parse_args()
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "requires a non-root Linux x86_64 user")
    if opt.fetch:
        require(not opt.pe and not opt.build and not opt.app_version and not opt.subset
                and opt.log is None, "--fetch is a separate, preparation-only step")
        dependencies(opt.cache, True)
        return
    require(opt.log and not opt.log.exists() and bool(opt.pe or opt.build) != bool(opt.app_version),
            "need either unit tests or --app-version, and a new --log path")
    bins = {}
    for pair in opt.pe:
        package, _, path = pair.partition("=")
        selectors(package)
        require(package not in bins, "repeated suite")
        bins[package] = Path(path)
    require(not set(bins).intersection(opt.build), "suite provided twice")
    if opt.subset:
        require(not opt.app_version and opt.subset.is_file(), "expected a test subset file")
        with opt.subset.open("rb") as f:
            data = f.read((1 << 20) + 1)
        require(len(data) <= 1 << 20, "oversize subset")
        CASES.update(reviewed_subset(data, [*bins, *opt.build]))
        print("Reviewed subset SHA256:", hashlib.sha256(data).hexdigest(), flush=True)
    dependencies(opt.cache, False)
    if opt.build:
        bins.update(build(opt.build))
    inputs = [opt.app_version] if opt.app_version else bins.values()
    require(sum(p.stat().st_size for p in inputs) <= 380 << 20, "split into smaller batches")
    with tempfile.TemporaryDirectory() as temp:
        local = Path(temp) / "local"
        target = Path(temp) / "guest.cpio.gz"
        image(opt.cache, local, target, bins, opt.app_version)
        run(local, target, opt.log)
    serial = opt.log.read_text(errors="replace")
    if opt.app_version:
        version = product_version()
        verify_version(serial, version)
        print("EXACTLY one --version verified:", version, "under Wine, not native Windows.")
        return
    passed = verify(serial, bins)
    print(f"EXACTLY {passed} cases verified under Wine, not native Windows.")


if __name__ == "__main__":
    main()
