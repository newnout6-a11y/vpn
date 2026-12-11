"""Assemble the isolated Linux guest. No disks, KVM, host mounts or network devices."""

from pathlib import Path
import lzma
import os
import subprocess

from initramfs import Archive

LAB = Path(__file__).resolve().parent
KERNEL = "6.12.117+deb13-cloud-amd64"


def guest(local, engine, binary, image, init=None):
    lib = local / "usr/lib/x86_64-linux-gnu"
    tools = local / "usr/bin"
    with Archive(image) as arc:
        for directory in ("proc", "sys", "run", "etc", "tmp"):
            arc.mkdir(directory)
        arc.link("var/run", "/run")
        arc.add("vpn-test-guest", b"")
        arc.console()
        arc.add("bin/busybox", (tools / "busybox").read_bytes(), 0o755)
        arc.link("bin/sh", "busybox")
        for module in ("tun", "veth"):
            path = local / "usr/lib/modules" / KERNEL / f"kernel/drivers/net/{module}.ko.xz"
            arc.add(f"{module}.ko", lzma.decompress(path.read_bytes()))
        arc.binaries({"sbin/ip": tools / "ip", "bin/tcpdump": tools / "tcpdump",
                      "bin/sing-box": engine, "bin/lab": binary}, lib)
        arc.add("init", (init or LAB / "guest.sh").read_bytes(), 0o755)
        arc.add("etc/passwd", b"root:x:0:0:root:/:/bin/sh\n")
        arc.add("etc/group", b"root:x:0:\n")
        arc.add("etc/hosts", b"127.0.0.1 localhost\n")
        arc.add("etc/resolv.conf", b"")
        arc.add("etc/nsswitch.conf", b"hosts: files\n")


def boot(local, image, log):
    command = [
        local / "usr/bin/qemu-system-x86_64", "-L", local / "usr/share/qemu",
        "-bios", local / "usr/share/seabios/bios-256k.bin",
        "-nodefaults", "-no-reboot", "-machine", "pc,accel=tcg", "-cpu", "max",
        "-smp", "1", "-m", "768", "-nic", "none", "-serial", "stdio",
        "-display", "none", "-monitor", "none",
        "-kernel", local / "boot" / f"vmlinuz-{KERNEL}", "-initrd", image,
        "-append", "console=ttyS0 quiet panic=-1 vpn_lab_guest",
    ]
    with log.open("xb") as handle:
        subprocess.run(
            command, env={"PATH": os.defpath, "LC_ALL": "C",
                          "LD_LIBRARY_PATH": str(local / "usr/lib/x86_64-linux-gnu")},
            stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
            timeout=210, check=True,
        )
