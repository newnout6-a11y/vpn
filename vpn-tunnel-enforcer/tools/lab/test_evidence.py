"""Negative controls on this run's in-memory copies, not on live interfaces."""

from pathlib import Path
import argparse
import re

import evidence


class Log:
    def __init__(self, value):
        self.value = value

    def read_text(self, encoding):
        return self.value


def rejected(verified, function, *args, why):
    try:
        function(*args)
    except ValueError as exc:
        if why not in str(exc):
            raise
        verified.append(why)
        return
    raise AssertionError(f"verifier accepted: {why}")


def check(directory):
    verified = []
    text = (directory / "guest.log").read_text(encoding="utf-8")
    marker = re.search(r"^LAB MARKER ([0-9a-f]{8})$", text, re.M)[1]
    wire = (directory / "lan0.pcap").read_bytes()
    tun = (directory / "labtun0.pcap").read_bytes()
    # Corrupted state, incomplete measurements, missing recovery.
    for original, changed, why in [
        ("CLIENT bound TUN probe answered", "unanswered", "CLIENT bound TUN probe answered"),
        ("CLIENT mixed inbound released", "occupied", "CLIENT mixed inbound released"),
        ("AFTER mixed\n", "AFTER mixed\nextra route\n", "network state not restored"),
        ("0 packets dropped by kernel", "1 packets dropped by kernel", "incomplete tcpdump"),
        ("DNS answered dns-recovered-", "NO answer ", "missing evidence: DNS"),
        ("TRANSPORT absent-outage-", "no transport observation ", "no transport failure for outage"),
    ]:
        rejected(verified, evidence.analyze, Log(text.replace(original, changed)), why=why)

    # guest.sh aborts before client_stop when the TUN capture loses packets:
    # do not misdiagnose the missing RESTORED marker as a teardown failure.
    prefix = text[:text.index("BEGIN-PCAP labtun0")]
    early_exit = prefix.replace("0 packets dropped by kernel", "4 packets dropped by kernel")
    rejected(verified, evidence.analyze, Log(early_exit + "LAB EXIT 1\n"),
             why="incomplete tcpdump on labtun0: 4 packets dropped by kernel")

    # Incomplete capture; missing token on return path, but client text intact.
    rejected(verified, evidence.outer, evidence.frames(wire[:-1], 1), marker, why="truncated capture")
    bad = tun.replace(b"confirmed:udp-recovered-", b"xxxxxxxxx:udp-recovered-")
    rejected(verified, evidence.inner, evidence.frames(bad, 101), marker, why="missing inner request/response pair")

    # Actual 48-byte router solicitation captured on the guest's TUN.
    # This one packet form can occur during interface setup. It must not
    # turn into an exemption for IPv6 data, wrong scope or corrupt frames.
    rs = bytes.fromhex("6000000000083aff fe8000000000000080465aa097e7492e"
                       "ff020000000000000000000000000002 8500c13a00000000")
    baseline = list(evidence.frames(tun, 101))
    evidence.inner([rs, *baseline], marker)
    for name, invalid in [
        ("other protocol", rs[:6] + b"\x11" + rs[7:]),
        ("wrong destination", rs[:24] + b"\x20" + rs[25:]),
        ("corrupt checksum", rs[:42] + b"\x00\x00" + rs[44:]),
    ]:
        rejected(verified, evidence.inner, [invalid, *baseline], marker, why="unexpected inner IPv6 packet")
        verified[-1] += ": " + name

    # Keep frame lengths fixed. A plaintext marker on the peer wire, or a
    # non-peer outer IPv4 target, must cause a failure even if all logs pass.
    packets = list(evidence.frames(wire, 1))
    for index, frame in enumerate(packets):
        if frame[12:14] != b"\x08\x00":
            continue
        key, body = evidence.ipv4(frame[14:])
        if key[3] != "198.18.1.2" or len(body) < len(marker):
            continue
        leaked = packets.copy()
        leaked[index] = frame.replace(body, marker.encode() + body[len(marker):], 1)
        rejected(verified, evidence.outer, leaked, marker, why="clear fixture marker")
        altered = packets.copy()
        altered[index] = frame[:30] + b"\xc0\x00\x02\x11" + frame[34:]
        rejected(verified, evidence.outer, altered, marker, why="unexpected outer flow")
        return verified
    raise AssertionError("no outer flow to check")


if __name__ == "__main__":
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("directory", type=Path)
    print("Negative controls passed:", check(arg.parse_args().directory))
