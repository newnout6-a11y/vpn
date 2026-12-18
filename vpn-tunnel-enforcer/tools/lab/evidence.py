"""Verify the guest log and both packet captures. Read-only; no live capture APIs."""

from collections import Counter, defaultdict
from pathlib import Path
import argparse
import base64
import hashlib
import ipaddress
import json
import re
import struct


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def frames(data, linktype):
    """Classic little-endian libpcap, full packets (experimental lab is amd64)."""
    require(len(data) >= 24, "missing pcap header")
    magic, major, minor, _, _, snap, link = struct.unpack_from("<IHHIIII", data)
    require((magic, major, minor, link) == (0xA1B2C3D4, 2, 4, linktype), "wrong pcap format")
    offset = 24
    while offset < len(data):
        require(len(data) - offset >= 16, "missing packet header")
        _, _, captured, wire = struct.unpack_from("<IIII", data, offset)
        offset += 16
        end = offset + captured
        require(0 < wire == captured <= snap and end <= len(data), "truncated capture")
        yield data[offset:end]
        offset = end


def ipv4(packet):
    require(len(packet) >= 20, "truncated IPv4 header")
    ihl = (packet[0] & 15) * 4
    length = int.from_bytes(packet[2:4], "big")
    require(packet[0] >> 4 == 4 and 20 <= ihl < length <= len(packet), "not a complete IPv4 packet")
    require(not int.from_bytes(packet[6:8], "big") & 0x3FFF, "unexpected IP fragment")
    require(packet[9] in (6, 17), "unexpected IP protocol")
    proto = {6: "tcp", 17: "udp"}[packet[9]]
    src, dst = (str(ipaddress.IPv4Address(packet[n:n + 4])) for n in (12, 16))
    buf = packet[ihl:length]
    require(len(buf) >= (8 if proto == "udp" else 20), "truncated transport header")
    sport, dport = struct.unpack_from("!HH", buf)
    begin = 8 if proto == "udp" else (buf[12] >> 4) * 4
    require((8 if proto == "udp" else 20) <= begin <= len(buf), "bad transport header")
    return (proto, src, sport, dst, dport), buf[begin:]


def outer(packets, marker):
    """Only ARP, local neighbour discovery and encrypted peer transport are expected."""
    counts = Counter()
    streams = defaultdict(bytearray)
    for frame in packets:
        etype, ip = frame[12:14], frame[14:]
        if etype == b"\x08\x06":
            counts["arp"] += 1
            continue
        if etype == b"\x86\xdd":
            require(len(ip) >= 41, "truncated IPv6 neighbour discovery")
            src, dst = (ipaddress.IPv6Address(ip[i:i + 16]) for i in (8, 24))
            require(ip[6] == 58 and ip[40] in (133, 134, 135, 136)
                    and (src.is_link_local or src.is_unspecified)
                    and (dst.is_multicast or dst.is_link_local), "unexpected IPv6 traffic")
            counts["icmpv6_nd"] += 1
            continue
        require(etype == b"\x08\x00", "unexpected L2 protocol")
        key, body = ipv4(ip)
        proto, src, sport, dst, dport = key
        if (src, dst, dport) == ("198.18.1.1", "198.18.1.2", 19081):
            direction = "to_peer"
        elif (src, dst, sport) == ("198.18.1.2", "198.18.1.1", 19081):
            direction = "from_peer"
        else:
            raise ValueError(f"unexpected outer flow {key}")
        counts[f"{proto}_{direction}"] += 1
        counts[f"{proto}_{direction}_payload_bytes"] += len(body)
        streams[key].extend(body)
    for proto in ("tcp", "udp"):
        for direction in ("to_peer", "from_peer"):
            require(counts[f"{proto}_{direction}_payload_bytes"] > 0, "missing outer payload")
    for body in streams.values():
        for clear in (b"GET /vpn-lab-", b"confirmed:", marker.encode()):
            require(clear not in body, "clear fixture marker visible outside the tunnel")
    return dict(counts)


def local_router_solicitation(packet):
    """Linux may solicit a router on the new point-to-point TUN during the capture."""
    if (len(packet) != 48 or packet[0] >> 4 != 6
            or packet[4:8] != b"\x00\x08\x3a\xff"  # length 8, ICMPv6, hop limit 255
            or not ipaddress.IPv6Address(packet[8:24]).is_link_local
            or ipaddress.IPv6Address(packet[24:40]) != ipaddress.IPv6Address("ff02::2")
            or packet[40:42] != b"\x85\x00" or packet[44:] != bytes(4)):
        return False
    # The IPv6 pseudo-header and the whole eight-byte solicitation,
    # including the checksum, must add to one's-complement zero.
    message = packet[8:40] + struct.pack("!II", 8, 58) + packet[40:]
    return sum(struct.unpack("!24H", message)) % 0xFFFF == 0


def inner(packets, marker):
    """Match both directions on the actual TUN, not on the loopback proxy."""
    streams = defaultdict(bytearray)
    solicitations = 0
    for frame in packets:
        if frame and frame[0] >> 4 == 6:
            require(local_router_solicitation(frame), "unexpected inner IPv6 packet")
            solicitations += 1
            continue
        key, body = ipv4(frame)
        streams[key].extend(body)
    for phase in ("mixed", "recovered"):
        for proto, dst, port, tag in [
            ("tcp", "192.0.2.17", 18080, "http"),
            ("udp", "192.0.2.17", 18081, "udp"),
            ("udp", "192.168.250.254", 53, "dns"),
        ]:
            token = f"{tag}-{phase}-{marker}".encode()
            responses = []
            for (kind, source, sport, target, dport), data in streams.items():
                if (kind, source, target, dport) == (proto, "192.168.250.253", dst, port) and token in data:
                    responses.append(streams.get((kind, target, dport, source, sport), b""))
            expected = token + b"\x04test" if tag == "dns" else b"confirmed:" + token
            require(any(expected in response for response in responses),
                    f"missing inner request/response pair: {phase} {tag}")
    return {"mixed": ["tcp", "udp", "dns"], "recovered": ["tcp", "udp", "dns"],
            "local_router_solicitations": solicitations}


def analyze(log, out=None):
    text = log.read_text(encoding="utf-8")
    match = re.search(r"^LAB MARKER ([0-9a-f]{8})$", text, re.M)
    require(match, "guest did not start")
    marker = match[1]
    sequence = [
        "UNAVAILABLE before", "BEFORE", "CONNECT mixed", "CLIENT bound TUN probe answered", "ACTIVE mixed",
        f"CLIENT confirmed http-mixed-{marker}", f"CLIENT confirmed check-{marker}",
        "UNAVAILABLE outage", f"CLIENT confirmed http-recovered-{marker}",
        "RESTORED mixed", "UNAVAILABLE after", "CONNECT gvisor", "CLIENT bound TUN probe answered", "ACTIVE gvisor",
        f"CLIENT confirmed http-gvisor-{marker}", f"CLIENT speed {marker} tunnel bytes=49152 complete",
        "RESTORED gvisor", "CONNECT proxy", "CLIENT mixed inbound verified", "ACTIVE proxy", f"CLIENT confirmed proxy-{marker}",
        "CLIENT mixed inbound released", "RESTORED proxy", "LAB PASS", "LAB EXIT 0",
    ]
    lines = text.splitlines()
    # emit_capture stops before teardown or PCAP export on a kernel drop.
    # Report that cause first, not a misleading missing RESTORED marker.
    capture = None
    for line in lines:
        if line in ("CAPTURE lan0", "CAPTURE labtun0"):
            capture = line.split()[1]
        elif line.startswith(("BEGIN-PCAP ", "DEBUG ")):
            capture = None
        elif capture and re.fullmatch(r"[1-9]\d* packets? dropped by kernel", line):
            raise ValueError(f"incomplete tcpdump on {capture}: {line}")
    pos = 0
    for step in sequence:
        pos = lines.index(step, pos) + 1
    require(lines.count("CLIENT authenticated listener ready") == 3, "missing listener proof")
    require(lines.count("CLIENT TUN probe ready 192.0.2.253:53") == 2, "missing TUN probe")
    require(len(re.findall("^PEER started [0-9]+$", text, re.M)) == 2, "missing peer restart")
    require("ORIGIN accepted absent-" not in text, "unexpected origin hit")
    for phase in ("before", "outage", "after"):
        require(any(s.startswith(f"TRANSPORT absent-{phase}-{marker} ") for s in lines),
                f"no transport failure for {phase}")
    counters = {}
    for phase in ("mixed", "recovered", "gvisor"):
        for line in (f"ORIGIN accepted http-{phase}-{marker}",
                     f"UDP accepted udp-{phase}-{marker}",
                     f"CLIENT udp-confirmed udp-{phase}-{marker}",
                     f"DNS answered dns-{phase}-{marker}.test",
                     f"CLIENT resolved dns-{phase}-{marker}.test via 192.168.250.254 to 192.0.2.17"):
            require(line in lines, f"missing evidence: {line}")
        match = re.search(rf"^TRAFFIC {phase} rx=([1-9]\d*) tx=([1-9]\d*)$", text, re.M)
        require(match, f"missing TUN counter delta for {phase}")
        counters[phase] = {"rx": int(match[1]), "tx": int(match[2])}
    for path in ("check", "proxy"):
        require(f"ORIGIN accepted {path}-{marker}" in lines, f"missing {path} witness")
    for direction in ("down", "up"):
        require(lines.count(f"SPEED {direction} {marker}") == 3, f"incomplete {direction} transfer")
    require(lines.count(f"SPEED ping {marker}") >= 2, "missing warm ping")
    before = lines[lines.index("BEFORE") + 1:lines.index("CONNECT mixed")]
    require(any("default via 198.18.1.3 dev lan0" in s for s in before), "missing isolated default")
    for mode in ("mixed", "gvisor", "proxy"):
        after = lines[lines.index(f"AFTER {mode}") + 1:lines.index(f"RESTORED {mode}")]
        require(before == after, f"network state not restored after {mode}")
    evidence = {"marker": marker, "tun_packet_deltas": counters,
                "restored": ["mixed", "gvisor", "proxy"], "speed_data_bytes": 49152}
    for name, kind, check in (("lan0", 1, outer), ("labtun0", 101, inner)):
        start = lines.index("CAPTURE " + name)
        begin = lines.index("BEGIN-PCAP " + name)
        end = lines.index("END-PCAP " + name)
        data = base64.b64decode("".join(lines[begin + 1:end]), validate=True)
        packets = list(frames(data, kind))
        stats = lines[start:begin]
        require(f"{len(packets)} packets captured" in stats and "0 packets dropped by kernel" in stats,
                f"incomplete tcpdump on {name}")
        evidence[name] = {"frames": len(packets), "sha256": hashlib.sha256(data).hexdigest(),
                          "verified": check(packets, marker)}
        if out is not None:
            (out / f"{name}.pcap").write_bytes(data)
    return evidence


if __name__ == "__main__":
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("guest_log", type=Path)
    opt = arg.parse_args()
    print(json.dumps(analyze(opt.guest_log), indent=2))
