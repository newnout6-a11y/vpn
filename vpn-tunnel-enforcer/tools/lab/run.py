#!/usr/bin/env python3
"""Build a narrow Linux test workspace; run local tests and a networkless QEMU guest."""

from pathlib import Path
import argparse
import datetime
import json
import os
import platform
import re
import shlex
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

import deps
import evidence
import project
import test_evidence
import vm

ROOT = project.ROOT
LAB = project.LAB


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def source_changes():
    roots = ("base", "core", "engine", "profiles", "probes", "tunnel", "winnet")
    return bool(command(
        "git", "status", "--porcelain", "--untracked-files=all", "--",
        "Cargo.lock", "Cargo.toml", "tools/lab", "crates/ui/assets/locales",
        "crates/app/src/svc_tunnel/leaks.rs", *(f"crates/{name}" for name in roots)
    ))


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def workspace_manifest(workspace, binary):
    """What rustc reports as inputs for the fixture; not a claim of test coverage."""
    paths = binary.with_suffix(".d").read_text().split(": ", 1)[1]
    result = {}
    for raw in shlex.split(paths):
        path = Path(raw).resolve()
        name = path.relative_to(workspace).as_posix()
        if name.startswith("crates/lab/"):
            original = LAB / path.relative_to(workspace / "crates/lab")
        else:
            original = ROOT / name
        sha = deps.digest(path)
        result[name] = {
            "sha256": sha,
            "unchanged": original.is_file() and deps.digest(original) == sha,
        }
    for required in ("base/src/http/probe_body.rs",
                     "engine/src/singbox_config/mod.rs", "profiles/src/uri/ss.rs",
                     "probes/src/speedtest/latency.rs", "probes/src/speedtest/rounds.rs",
                     "core/src/socks5/mod.rs", "tunnel/src/runtime/capture/passes.rs",
                     "tunnel/src/runtime/capture/proxy.rs"):
        if not result.get("crates/" + required, {}).get("unchanged"):
            raise ValueError(f"{required}: changed or missing")
    return result


def tests(workspace, target, out):
    groups = {
        "base": ["-p", "vpnte-base", "--lib"],
        "tunnel": ["-p", "vpnte-tunnel", "--lib"],
        "probes": ["-p", "vpnte-probes", "--lib"],
        "core": ["-p", "vpnte-core", "--lib", "--", "net::route::", "socks5::"],
        "lab": ["-p", "vpnte-lab"],
    }
    expected = {
        "base": ("the_offline_check_carries_bundled_roots_and_builds", "plural_lookup_ru_en"),
        "tunnel": ("held_protection_denies_", "held_protection_invalidates_",
                   "cancel_at_each_boundary_preserves_the_previous_upstream",
                   "a_silent_capture_ends_the_wait_at_the_bound", "tun_form_follows_the_wfp_guard",
                   "a_large_echo_is_an_answer_but_not_an_exit_address",
                   "switch_proof_compares_the_canonical_address", "traffic_only_proof_bounds_a_stalled_counter_read",
                   "a_stuck_service_is_passed_at_the_hedge", "silence_for_the_whole_budget_is_no_reply",
                   "stats_only_include_the_requested_window", "stats_skip_failed_starts",
                   "json_renders_the_engine_reason_and_round_trips_as_text",
                   "guard_of_a_new_session", "terminal_outcomes", "slow_retries_back_off_to_five_minutes"),
        "probes": ("a_short_echo_is_not_a_complete_body", "a_trace_requires_complete_chunks_and_trailers",
                   "terminal_chunk_text_inside_payload_is_data", "ambiguous_reply_framing_is_not_close_delimited",
                   "trace_values_must_fill_their_own_lines", "trace_vectors",
                   "app_log_window_excludes_future_or_extreme_times",
                   "snapshots_keep_proxy_flags_without_raw_configuration",
                   "reports_keep_proxy_origins_but_not_pac_paths_or_userinfo",
                   "two_denial_pages_do_not_report_a_working_direct_path",
                   "direct_refusal_is_not_success_after_a_protected_denial",
                   "a_location_is_not_a_denial_by_itself", "own_ports_stay_excluded_across_all_sources",
                   "own_listener_pid_excludes_loopback_aliases_in_hints",
                   "dns_canary_requires_a_completed_pair_for_one_name", "dns_canary_states",
                   "quic_probe_on_loopback", "stun_probe_on_loopback", "gather_runs_the_stages_in_order",
                   "unrelated_udp_replies_are_inconclusive", "insufficient_reference_data_does_not_claim_a_block",
                   "healthy_tcp_does_not_wait_for_icmp_", "fallback_echo_stays_inside_",
                   "local_tcp_median_reaches_the_listener_three_times", "socks_latency_encodings_and_auth",
                   "oversized_latency_replies_", "bounded_latency_replies_", "oversized_upload_replies_",
                   "streams_share_a_connection_and_every_connection_takes_a_slot", "cancel_aborts_the_streams",
                   "latency_leaves_the_handshake_out", "failed_stream_aborts_its_sibling",
                   "mismatch_is_indeterminate_until_adopted", "exit_completed_before_session_change_",
                   "tunnel_liveness_belongs_to_one_connection", "routing_compares_canonical_ips",
                   "a_broken_body_is_not_a_geo_answer", "routing_requires_a_complete_small_echo",
                   "changing_proxy_identity_cannot_reuse_a_cached_client",
                   "disabling_geo_interrupts_asn_before_fallback", "stale_owners_do_not_receive_cached_geo"),
        "core": ("socks_route_end_to_end", "http_route_sends_proxy_authorization"),
        "lab": ("loopback_confirms_", "only_a_single_synthetic_",
                "stale_dns_answers_cannot_warn_for_a_replacement_tunnel",
                "tunnel_end_or_shutdown_interrupts_an_unanswered_canary"),
    }
    counts = {}
    for name, args in groups.items():
        # Avoid unrelated throughput tests competing with timing-sensitive probes.
        if name == "tunnel":
            args += ["--", "--test-threads=1"]
        if name == "probes":
            args += ["--", "--test-threads=1",
                     "--skip", "public_ip::tests::live_wave_reads_a_public_ipv4",
                     "--skip", "public_ip::tests::resolver_keeps_one_family"]
        cmd = ["cargo", "test", "--offline", "--locked", "--target-dir", str(target), *args]
        print("Testing:", name, flush=True)
        result = subprocess.run(cmd, cwd=workspace, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=600)
        # Keep test names and output, not host paths or compiler progress.
        match = re.search(r"^running \d+ tests?$", result.stdout, re.M)
        text = result.stdout[match.start():] if match else ""
        if text:
            (out / f"{name}.log").write_text(text)
        if result.returncode:
            print(result.stdout[-3500:], file=sys.stderr)
            result.check_returncode()
        match = re.search(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored;", text, re.M)
        if not match or not all(case in text for case in expected[name]):
            raise ValueError(f"missing expected tests: {name}")
        counts[name] = int(match[1])
    return counts


def run(args):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ValueError("requires Linux amd64")
    if os.geteuid() == 0:
        raise ValueError("run as a normal user, not as root")
    os.environ.update(CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0")
    os.environ.setdefault("CARGO_BUILD_JOBS", "2")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    info = {
        "start": timestamp(),
        "commit": command("git", "rev-parse", "HEAD"),
        "source_changes": source_changes(),
        "rustc": command("rustc", "--version"),
        "cargo": command("cargo", "--version"),
        "host_kernel": platform.release(),
        "guest_kernel": vm.KERNEL,
        "package_pins_sha256": deps.digest(LAB / "pins.json"),
        "sing_box_sha256": deps.ENGINE_SHA256,
        "product_lock_sha256": deps.digest(ROOT / "Cargo.lock"),
    }
    if info["source_changes"]:
        raise ValueError("commit or isolate source edits first for a reproducible run")
    with tempfile.TemporaryDirectory(prefix="vpn-lab-", dir=out.parent) as tmp:
        work = Path(tmp)
        local, engine = deps.extract(args.cache.resolve(), work)
        info["qemu"] = subprocess.check_output(
            [local / "usr/bin/qemu-system-x86_64", "--version"],
            env={"PATH": os.defpath, "LD_LIBRARY_PATH": str(local / "usr/lib/x86_64-linux-gnu")},
            text=True,
        ).splitlines()[0]
        workspace = work / "workspace"
        target = args.target.resolve() if args.target else work / "target"
        binary = project.build(ROOT, workspace, target, offline=not args.fetch_cargo)
        info["binary_sha256"] = deps.digest(binary)
        info["projected_lock_sha256"] = deps.digest(workspace / "Cargo.lock")
        manifest = workspace_manifest(workspace, binary)
        (out / "sources.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        info["tests_passed"] = tests(workspace, target, out)
        print("Booting isolated Linux (no disk, no NIC)", flush=True)
        image = work / "ramfs.cpio"
        vm.guest(local, engine, binary, image)
        info["image_sha256"] = deps.digest(image)
        log = out / "guest.log"
        vm.boot(local, image, log)
        info["network"] = evidence.analyze(log, out)
        info["negative_controls_passed"] = test_evidence.check(out)
        if info["commit"] != command("git", "rev-parse", "HEAD") or source_changes():
            raise ValueError("source changed during run; retry at a stable commit")
    info["end"] = timestamp()
    results = json.dumps(info, indent=2) + "\n"
    (out / "result.json").write_text(results)
    print(results)


if __name__ == "__main__":
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("cache", type=Path, help="directory verified by deps.py")
    arg.add_argument("output", type=Path, help="new directory for logs, evidence and pcaps")
    arg.add_argument("--target", type=Path, help="dedicated throwaway Cargo target cache")
    arg.add_argument("--fetch-cargo", action="store_true", help="allow missing Cargo inputs to download")
    run(arg.parse_args())
