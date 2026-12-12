#!/usr/bin/env python3
"""Сверка связей требований с описаниями AT, а не результатов тестирования."""
import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SOURCES = ROOT.parent.parent / "docs-factory8090" / "02-фичи"
FINDINGS = {f"F-{i:03d}" for i in range(1, 211)}
REF = re.compile(
    r"\b(?:AC-[A-Z0-9]+(?:-[A-Z0-9]+)*?-\d{3}(?:\.\d+)?(?:…\d{3}(?:\.\d+)?)?"
    r"|F-\d{3}(?:…(?:F-)?\d{3})?)\b(?!…|\.\d)"
)
TEST = re.compile(r"^### (AT-(\d{2})-\d{3}):", re.M)
TRACE = re.compile(r"^\*\*Трассировка:\*\*[ \t]*(\S.*)$", re.M)


def inventory():
    """Reject an empty, truncated, duplicated or stale generated CSV."""
    actual = {}
    for path in sorted(SOURCES.rglob("requirements.md")):
        text = path.read_text(encoding="utf-8")
        for ac in re.findall(r"^\* \*\*(AC-[A-Z0-9-]+\.\d+):\*\*", text, re.M):
            if ac in actual:
                raise ValueError(f"Повторный критерий в требованиях: {ac}")
            actual[ac] = path.parent.relative_to(SOURCES).as_posix()
    if not actual:
        raise ValueError("Не найдены исходные критерии")
    with (HERE / "ac-inventory.csv").open(encoding="utf-8", newline="") as f:
        csv_rows = csv.DictReader(f)
        if csv_rows.fieldnames != ["ac_id", "req_id", "feature"]:
            raise ValueError("Неверные заголовки ac-inventory.csv")
        items = {}
        for row in csv_rows:
            ac = row["ac_id"]
            if not ac or not row["feature"] or ac in items or None in row:
                raise ValueError(f"Пустой, повреждённый или повторный AC: {ac}")
            if row["req_id"] != "REQ-" + ac.split(".")[0].removeprefix("AC-"):
                raise ValueError(f"REQ не соответствует AC: {ac}")
            items[ac] = row["feature"]
    if actual != items:
        bad = sorted(k for k in actual.keys() | items.keys() if actual.get(k) != items.get(k))
        raise ValueError("Инвентарь не совпадает с requirements.md: " + ", ".join(bad[:8]))
    return set(items)


def expand(token):
    if "…" not in token:
        return {token}
    start, finish = token.split("…")
    if "." in start:
        left, first = start.split(".")
        end, sep, last = finish.partition(".")
        if not sep or not left.endswith("-" + end):
            raise ValueError(f"Неверный диапазон: {token}")
        prefix, width = left + ".", 1
    else:
        stem, first = start.rsplit("-", 1)
        last = finish.removeprefix("F-")
        prefix, width = stem + "-", 3
    if not last.isdecimal() or int(last) < int(first) or int(last) - int(first) > 999:
        raise ValueError(f"Неверный диапазон: {token}")
    return {prefix + str(i).zfill(width) for i in range(int(first), int(last) + 1)}


def trace_files():
    cases = {}
    for wp in range(13):
        paths = list(ROOT.glob(f"{wp + 1:02d}-WP-{wp}-*.md"))
        if len(paths) != 1:
            raise ValueError(f"Ожидался один пакет WP-{wp}")
        text = paths[0].read_text(encoding="utf-8")
        headings = list(TEST.finditer(text))
        if not headings or len(TRACE.findall(text)) != len(headings):
            raise ValueError(f"Проверьте заголовки AT и строки трассировки WP-{wp}")
        for i, h in enumerate(headings):
            case = h[1]
            stop = headings[i + 1].start() if i + 1 < len(headings) else len(text)
            references = TRACE.findall(text[h.end():stop])
            if case in cases or int(h[2]) != wp or len(references) != 1:
                raise ValueError(f"Повторный, перемещённый или неполный тест: {case}")
            cases[case] = references[0].split("·", 1)[0].strip()
    return cases


def links(acs, cases):
    stems = defaultdict(set)
    for ac in acs:
        stems[ac.split(".")[0]].add(ac)
    result = {k: [] for k in sorted(acs | FINDINGS)}
    for case, text in cases.items():
        residue = REF.sub("", text)
        if re.search(r"\b(?:AC|F)-", residue):
            raise ValueError(f"Нераспознанная ссылка {case}: {text}")
        seen = set()
        for token in REF.findall(text):
            for key in expand(token):
                if key not in result and key not in stems:
                    raise ValueError(f"Неизвестная ссылка {case}: {key}")
                seen.update(stems.get(key, {key}))
        for key in seen:
            result[key].append(case)
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--strict", action="store_true", help="требовать ссылки на каждый AC и F")
    cli.add_argument("--json", action="store_true", help="показать полную карту AC/F → AT")
    args = cli.parse_args()
    acs, cases = inventory(), trace_files()
    linked = links(acs, cases)
    pending = {k for k, tests in linked.items() if not tests}
    known = set((HERE / "unlinked.txt").read_text(encoding="utf-8").splitlines())
    added, resolved = sorted(pending - known), sorted(known - pending)
    if args.json:
        print(json.dumps({"test_descriptions": len(cases), "links": linked,
                          "new_gaps": added, "obsolete_exceptions": resolved}, ensure_ascii=False))
    else:
        print(f"Описаний AT: {len(cases)}. Сверяются ссылки, не результаты запусков.")
        for name, items in (("AC", acs), ("F", FINDINGS)):
            missing = len(items & pending)
            print(f"{name}: есть ссылки на {len(items) - missing}/{len(items)}, без ссылок {missing}")
        if pending:
            print("Связи неполные. Все пропуски: --json. Строгая проверка: --strict.")
        if added:
            print("Появились пропуски:", ", ".join(added))
        if resolved:
            print("Удалите закрытые строки из unlinked.txt:", ", ".join(resolved))
    return int(bool(added or resolved or (args.strict and pending)))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, csv.Error) as exc:
        sys.exit(f"Ошибка трассировки: {exc}")
