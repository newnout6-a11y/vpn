"""Small newc archive writer. No mounts, root permissions or host device access."""

from pathlib import Path, PurePosixPath
import os
import re
import stat
import subprocess


class Archive:
    """Write a new initramfs. All names are guest-relative, without '..'."""

    def __init__(self, path):
        self.path = Path(path)
        self.names = set()

    def __enter__(self):
        self.file = self.path.open("xb")
        return self

    def __exit__(self, kind, value, tb):
        try:
            if kind is None:
                self._write("TRAILER!!!", b"", 0)
                self._align(512)
        finally:
            self.file.close()

    def _align(self, multiple):
        self.file.write(b"\0" * (-self.file.tell() % multiple))

    def _write(self, name, data, mode, rdev=(0, 0)):
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError(f"unsafe archive name: {name}")
        if path in self.names:
            raise ValueError(f"duplicate archive entry: {name}")
        if path.parent.parts and path.parent not in self.names:
            self.mkdir(path.parent)
        self.names.add(path)
        name = str(path).encode() + b"\0"
        nlink = 2 if stat.S_ISDIR(mode) else 1
        fields = (len(self.names), mode, 0, 0, nlink, 0, len(data), 0, 0, *rdev, len(name), 0)
        self.file.write(b"070701" + "".join(f"{n:08x}" for n in fields).encode())
        self.file.write(name)
        self._align(4)
        self.file.write(data)
        self._align(4)

    def mkdir(self, name, perms=0o755):
        self._write(name, b"", stat.S_IFDIR | perms)

    def add(self, name, data, perms=0o644):
        self._write(name, data, stat.S_IFREG | perms)

    def link(self, name, target):
        self._write(name, str(target).encode(), stat.S_IFLNK | 0o777)

    def console(self):
        self._write("dev/console", b"", stat.S_IFCHR | 0o600, (5, 1))
        self._write("dev/null", b"", stat.S_IFCHR | 0o666, (1, 3))

    def binaries(self, paths, libdir):
        """For pinned Debian x86_64 tools and the locally built lab binary only.

        Bundle the exact dynamically linked libraries resolved for those tools,
        not any host configuration, certificates or user files.
        """
        libraries = {}
        for name, path in paths.items():
            self.add(name, path.read_bytes(), 0o755)
            lines = subprocess.check_output(
                ["ldd", str(path.resolve())],
                env={"PATH": os.defpath, "LC_ALL": "C", "LD_LIBRARY_PATH": str(libdir.resolve())},
                text=True,
            ).splitlines()
            for line in lines:
                if "linux-vdso" in line:
                    continue
                m = re.fullmatch(r"\s*(?:(\S+) => )?(/.+) \(0x[0-9a-f]+\)", line)
                if not m:
                    raise ValueError(f"{path}: dependency unavailable: {line}")
                soname, host = m.groups()
                guest = "lib/x86_64-linux-gnu/" + soname if soname else host.lstrip("/")
                host = Path(host).resolve()
                if libraries.setdefault(guest, host) != host:
                    raise ValueError(f"conflicting libraries for {guest}")
        for guest, host in sorted(libraries.items()):
            self.add(guest, host.read_bytes(), 0o755)
