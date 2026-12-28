"""Verify or explicitly fetch the pinned Linux lab inputs (no system installs)."""

from pathlib import Path
import argparse
import hashlib
import json
import shutil
import subprocess
import tarfile
import tempfile

PINS = json.loads(Path(__file__).with_name("pins.json").read_text())
DEBIAN = "https://deb.debian.org/debian/"
ENGINE = "sing-box-1.14.4-linux-amd64"
TARBALL = ENGINE + ".tar.gz"
RELEASE = "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/"
ARCHIVE_SHA256 = "699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968"
ENGINE_SHA256 = "1264361b5f8868c8768f7555d3e77e20118bf503c41ac08bb290a0d99056aa3a"


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(path, expected):
    if digest(path) != expected:
        raise ValueError(f"{path}: SHA-256 mismatch")


def dependency(dest, url, expected, fetch):
    if not dest.is_file():
        if not fetch:
            raise FileNotFoundError(f"{dest}: supply this input or use deps.py --fetch")
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            f = Path(tmp) / "download"
            subprocess.run([
                "curl", "--disable", "--proto", "=https", "--proto-redir", "=https",
                "-fLsS", "--retry", "2", "--max-time", "180", url, "-o", str(f),
            ], check=True)
            verify(f, expected)
            f.replace(dest)
    verify(dest, expected)


def prepare(cache, fetch=False):
    cache.mkdir(parents=True, exist_ok=True)
    for name, pin in PINS.items():
        dependency(cache / name, DEBIAN + pin["path"], pin["sha256"], fetch)
    dependency(cache / TARBALL, RELEASE + TARBALL, ARCHIVE_SHA256, fetch)


def extract(cache, work):
    """Only verified packages, into fresh scratch space. No apt or maintainer scripts."""
    local = work / "local"
    local.mkdir()
    prepare(cache)
    for name in PINS:
        subprocess.run(["dpkg-deb", "-x", cache / name, local], check=True)
    engine = work / "sing-box"
    with tarfile.open(cache / TARBALL, "r:gz") as archive, engine.open("xb") as out:
        member = archive.getmember(ENGINE + "/sing-box")
        if not member.isfile():
            raise ValueError("unexpected archive member")
        with archive.extractfile(member) as content:
            shutil.copyfileobj(content, out)
    verify(engine, ENGINE_SHA256)
    engine.chmod(0o755)
    return local, engine


if __name__ == "__main__":
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("cache", type=Path)
    arg.add_argument("--fetch", action="store_true", help="download missing pinned files")
    args = arg.parse_args()
    prepare(args.cache, args.fetch)
    print(f"Verified {len(PINS)} Debian packages and the {ENGINE} archive")
