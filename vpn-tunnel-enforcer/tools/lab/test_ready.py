"""Deterministic guest log timing checks. Never execute guest.sh as a program."""

from pathlib import Path
import os
import subprocess
import tempfile


def check():
    src = Path(__file__).with_name("guest.sh").read_text()
    # Run just the wait loop, in a temporary directory, with a fake clock.
    start = src.index("wait_for() {")
    wait = src[start:src.index("\n}", start) + 2]
    launch = src.split("client_start() {", 1)[1].split("\n}", 1)[0]
    before, _ = launch.split("    sing-box run ", 1)
    # Only mirror the synchronous truncate, never the real client commands.
    reset = ": >trace" if "    : >/run/client.log\n" in before else ""
    cases = {
        "late file": ("", "", "1:ready-new"),
        "previous client": ("echo ready-old >trace", reset, "1:ready-new"),
        "ready immediately": ("echo ready-now >trace", "", "0:ready-now"),
        "timeout": ("echo pending >trace", "", "timeout: ready\n149:pending"),
    }
    failures = []
    for name, (initial, prep, expected) in cases.items():
        script = wait + """
ticks=0
sleep() {
    [ "$1" = 0.1 ] || exit 11
    ticks=$((ticks + 1))
    [ "$ticks" -lt 151 ] || exit 12
    if [ "$respond" = yes ]; then echo ready-new >trace; fi
}
""" + initial + "\n" + prep + """
if wait_for trace ready; then
    [ "$respond" = yes ] || exit 13
else
    [ "$respond" = no ] || exit 14
fi
echo "$ticks:$(cat trace)"
"""
        env = {"PATH": os.defpath, "LC_ALL": "C", "respond": "no" if name == "timeout" else "yes"}
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run(["sh", "-eu", "-c", script], cwd=folder, env=env,
                                    text=True, capture_output=True, timeout=5)
        ok = result.returncode == 0 and result.stdout.strip() == expected and not result.stderr
        print(name, "PASS" if ok else "FAIL", "output:", repr(result.stdout),
              "stderr:", repr(result.stderr))
        if not ok:
            failures.append(name)
    if failures:
        raise ValueError(f"readiness races: {failures}")


if __name__ == "__main__":
    check()
