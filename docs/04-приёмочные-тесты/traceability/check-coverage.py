#!/usr/bin/env python3
"""Проверка структуры и актуальности приёмочных тестов VPN Tunnel Enforcer 2.0 (Rust)."""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parent.parent
CRATES_DIR = REPO / "vpn-tunnel-enforcer" / "crates"
XTASK_DIR = REPO / "vpn-tunnel-enforcer" / "xtask"

SUITE_FILE = re.compile(r"^(0[1-9]|[1-9]\d)-.+\.md$")
TEST_HEADING = re.compile(r"^### (AT-(\d{2})-(\d{3})):\s*(\S.*)$", re.M)
META_LINE = re.compile(
    r"^\*\*Уровень:\*\*\s*(?P<level>[^·\n]+?)\s*·\s*\*\*Проверка:\*\*\s*(?P<check>\S.*)$",
    re.M,
)
ORACLE_LINE = re.compile(r"^\*\*Оракул:\*\*", re.M)
CRATE_REF = re.compile(r"`(vpnte-[a-z0-9-]+|xtask)`")

LEGACY_MARKERS = re.compile(
    r"\b("
    r"ipcRenderer|ipcMain|senderFrame|contextBridge|BrowserWindow|BrowserView|"
    r"webPreferences|nodeIntegration|contextIsolation|safeStorage|"
    r"generate-v8-snapshot|build:sidecar|dist:win|fast-check|Vitest|MacSelect|"
    r"netsh advfirewall|Get-NetFirewallFilter|setState-after-unmount"
    r")\b"
)


def available_crates() -> set[str]:
    crates = set()
    if CRATES_DIR.is_dir():
        for cargo in CRATES_DIR.glob("*/Cargo.toml"):
            crates.add(f"vpnte-{cargo.parent.name}")
    if (XTASK_DIR / "Cargo.toml").is_file():
        crates.add("xtask")
    return crates


def collect_suites(root: Path = ROOT, known_crates: set[str] | None = None) -> dict:
    if known_crates is None:
        known_crates = available_crates()
    files = sorted(p for p in root.iterdir() if p.is_file() and SUITE_FILE.match(p.name))
    if not files:
        raise ValueError(f"Не найдены файлы наборов AT в {root}")

    cases = {}
    referenced_crates = set()
    for path in files:
        expected_group = int(path.name[:2])
        text = path.read_text(encoding="utf-8")
        legacy = LEGACY_MARKERS.search(text)
        if legacy:
            raise ValueError(f"Устаревший Electron/JS/PowerShell-маркер в {path.name}: {legacy.group(0)}")
        headings = list(TEST_HEADING.finditer(text))
        if not headings:
            raise ValueError(f"В файле {path.name} нет ни одного теста ### AT-XX-NNN:")

        for idx, match in enumerate(headings):
            at_id, group_str, _, title = match.groups()
            if int(group_str) != expected_group:
                raise ValueError(f"Номер группы в {at_id} не совпадает с файлом {path.name}")
            if at_id in cases:
                raise ValueError(f"Повторный идентификатор теста: {at_id}")
            end = headings[idx + 1].start() if idx + 1 < len(headings) else len(text)
            body = text[match.end() : end]
            meta = META_LINE.search(body)
            if not meta:
                raise ValueError(f"В {at_id} ({path.name}) отсутствует строка **Уровень:** … · **Проверка:** …")
            if not ORACLE_LINE.search(body):
                raise ValueError(f"В {at_id} ({path.name}) отсутствует раздел **Оракул:**")

            crates = CRATE_REF.findall(meta.group("check"))
            if not crates:
                raise ValueError(f"В {at_id} ({path.name}) строка **Проверка:** должна ссылаться на крейт `vpnte-*` или `xtask`")
            unknown = sorted(c for c in crates if known_crates and c not in known_crates)
            if unknown:
                raise ValueError(f"В {at_id} ({path.name}) указаны несуществующие крейты: {', '.join(unknown)}")

            referenced_crates.update(crates)
            cases[at_id] = {
                "file": path.name,
                "title": title.strip(),
                "level": meta.group("level").strip(),
                "crates": sorted(set(crates)),
            }

    return {
        "files": [p.name for p in files],
        "test_count": len(cases),
        "referenced_crates": sorted(referenced_crates),
        "cases": cases,
    }


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--json", action="store_true", help="вывести сводку набора AT в JSON")
    args = cli.parse_args()

    known = available_crates()
    report = collect_suites(ROOT, known)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(
            f"Набор AT v2.0 (Rust): {report['test_count']} тестов в {len(report['files'])} файлах; "
            f"связано крейтов: {len(report['referenced_crates'])}/{len(known)}."
        )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        sys.exit(f"Ошибка проверки приёмочных тестов: {exc}")
