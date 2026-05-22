#!/usr/bin/env python3
"""
Beta=8 recall-boost generator for PDN Scanner.

The script takes a conservative baseline submission and expands it with
objective path-based candidates from high-risk operational zones:
- Billing / customer exports
- Logistics exports
- HR/private workflow files
- personal/operational documents by filename markers

It deliberately suppresses public documents, site pages, policy/terms files,
partner documents, and mass archive OCR scans.

Usage:
    python make_beta8_path_recall.py \
        reports_objective/submission_objective_no_archive_scans_*.txt \
        ./share \
        beta8_path_recall.txt
"""

from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import unquote

SUPPORTED = {
    ".txt", ".csv", ".tsv", ".json", ".jsonl", ".parquet",
    ".xls", ".xlsx", ".doc", ".docx", ".pdf", ".rtf",
    ".jpg", ".jpeg", ".png", ".tif", ".tiff", ".gif",
}

PUBLIC_BAD = [
    "протокол", "protokol", "prot",
    "отчет", "отчёт", "otchet", "report",
    "публич", "public",
    "правила", "pravila", "приема", "приёма",
    "program", "программа",
    "privacy", "policy", "terms",
    "disclosure", "aicte", "ugc",
    "сведения о доходах", "sved", "dohod",
    "декларация", "pfhd", "пфхд",
    "положение", "приказ",
    "brochure", "catalogue", "course",
    "документы партнеров",
    "self-disclosure",
    "mandatory-disclosure",
    "публичный отчет",
    "публичный отчёт",
    "реестровая выписка",
]

GOOD_DIRS = [
    "/выгрузки/дочерние предприятия/billing/",
    "/выгрузки/логистика/",
    "/выгрузки/дочерние предприятия/employes/мои бумажки/",
]

PERSONAL_NAME_HINTS = [
    "anketa", "анкета",
    "zayav", "заяв", "заявление", "заявка",
    "soglas", "согласие",
    "dover", "доверенность",
    "dms", "дмс",
    "propusk", "пропуск",
    "kompens", "компенсация",
    "dostav", "доставка",
    "perep", "переписка",
    "servis", "сервис",
    "incident", "инцидент",
    "spd",
    "passport", "паспорт",
    "snils", "снилс",
    "inn", "инн",
    "card", "карта",
    "medical", "мед",
    "sprav", "справ",
    "personal", "личн",
    "employee", "sotrud", "сотруд",
    "client", "клиент",
    "subscriber", "абонент",
    "physical",
    "dogovor", "договор",
    "agreement",
    "processing",
]

STRUCTURED_HINTS = [
    "client", "clients", "customer", "customers",
    "subscriber", "subscribers",
    "physical",
    "employee", "employees",
    "staff",
    "billing",
    "logistics",
    "hr",
    "crm",
    "1c",
]


def clean(s: str) -> str:
    return unquote(str(s)).replace("\\", "/").strip()


def low(s: str) -> str:
    return clean(s).lower().replace("ё", "е").replace("й", "и")


def normalize_submission_path(path: str) -> str:
    p = clean(path)

    if "/share/" in p:
        p = "/" + p.split("/share/", 1)[1]
    elif p.startswith("./share/"):
        p = p[len("./share"):]
    elif p.startswith("share/"):
        p = "/" + p[len("share/"):]

    if not p.startswith("/"):
        p = "/" + p

    return p


def rel_path(file_path: Path, share_root: Path) -> str:
    return "/" + file_path.relative_to(share_root).as_posix()


def is_public_bad(path: str) -> bool:
    q = low(path)

    if "/выгрузки/саи" in q:
        return True

    if "/документы партнеров/" in q:
        return True

    return any(marker in q for marker in PUBLIC_BAD)


def is_path_recall_candidate(path: str) -> bool:
    q = low(path)
    ext = Path(path).suffix.lower()

    if ext not in SUPPORTED:
        return False

    if is_public_bad(path):
        return False

    # 1. Proven high-risk operational zones.
    if any(directory in q for directory in GOOD_DIRS):
        return True

    # 2. Structured exports with suspicious business/person entities.
    if ext in {".csv", ".tsv", ".json", ".jsonl", ".parquet", ".xls", ".xlsx"}:
        if any(hint in q for hint in STRUCTURED_HINTS):
            return True

    # 3. /Прочее/ only with personal or operational filename context.
    if q.startswith("/прочее/"):
        if any(hint in q for hint in PERSONAL_NAME_HINTS):
            return True

    # 4. Non-archive images/scans with explicit personal context.
    if ext in {".jpg", ".jpeg", ".png", ".tif", ".tiff"}:
        if not q.startswith("/архив сканы/") and any(hint in q for hint in PERSONAL_NAME_HINTS):
            return True

    # 5. Mass archive scans are not added by path-only recall boost.
    return False


def priority(path: str) -> tuple[int, str]:
    q = low(path)

    if "/employes/мои бумажки/" in q:
        return 100, path
    if "/billing/" in q:
        return 90, path
    if "/логистика/" in q:
        return 80, path
    if q.startswith("/прочее/"):
        return 60, path
    return 40, path


def build_recall_submission(baseline_file: Path, share_root: Path, max_lines: int) -> list[str]:
    baseline = [
        normalize_submission_path(line)
        for line in baseline_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    paths: list[str] = []
    seen: set[str] = set()

    for path in baseline:
        if path not in seen:
            paths.append(path)
            seen.add(path)

    extra: list[str] = []

    for file_path in share_root.rglob("*"):
        if not file_path.is_file():
            continue

        path = rel_path(file_path, share_root)

        if path in seen:
            continue

        if is_path_recall_candidate(path):
            extra.append(path)

    extra.sort(key=priority, reverse=True)

    for path in extra:
        if path not in seen:
            paths.append(path)
            seen.add(path)

        if len(paths) >= max_lines:
            break

    return paths


def main() -> None:
    parser = argparse.ArgumentParser(description="Build beta=8 recall-boost submission.")
    parser.add_argument("baseline", type=Path, help="Baseline submission txt file.")
    parser.add_argument("share_root", type=Path, help="Path to share directory.")
    parser.add_argument("output", type=Path, help="Output submission txt file.")
    parser.add_argument("--max-lines", type=int, default=90, help="Maximum output lines. Default: 90.")
    args = parser.parse_args()

    if not args.baseline.exists():
        raise SystemExit(f"Baseline file not found: {args.baseline}")

    if not args.share_root.exists() or not args.share_root.is_dir():
        raise SystemExit(f"share_root is not a directory: {args.share_root}")

    paths = build_recall_submission(args.baseline, args.share_root, args.max_lines)

    args.output.write_text("\n".join(paths) + "\n", encoding="utf-8")

    print(f"baseline: {len([x for x in args.baseline.read_text(encoding='utf-8').splitlines() if x.strip()])}")
    print(f"output:   {len(paths)}")
    print(f"saved:    {args.output}")

    bad_abs = [p for p in paths if "/Users/" in p or p.startswith("./share")]
    if bad_abs:
        print("WARNING: invalid path format detected:")
        for p in bad_abs[:10]:
            print("  ", p)


if __name__ == "__main__":
    main()
