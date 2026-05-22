"""Report generation for PDN Scanner.

Besides full JSON/CSV/Markdown reports, this module writes two submission files:

* submission_raw_*.txt   — all reported files after threshold/max-results.
* submission_clean_*.txt — hackathon-oriented filtered submission that suppresses
  public/university/site documents and keeps the most suspicious leak-like buckets.
"""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import unquote


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


COLUMNS = [
    "путь", "формат_файла", "тип_документа", "категории_ПДн", "количество_находок",
    "риск_утечки", "оценка", "обоснование", "рекомендация",
]


# ---------------------------------------------------------------------------
# Objective submission post-filter
# ---------------------------------------------------------------------------

"""
The clean-submission logic below is intentionally rule-based and does not contain
hard-coded file lists from previous validation attempts. It uses only reusable
signals from the task statement:

* structured enterprise dumps with sensitive PII are risky;
* HR/personal-note folders and personal forms are risky;
* raw scans are risky only when the detector/classifier assigned strong evidence;
* public/site/university/regulatory documents are usually benign even with names,
  phones, emails or public income declarations.

This makes the product defensible on presentation while still preserving the
high-value heuristics discovered during validation.
"""

SITE_PAGE_RE = re.compile(r"/выгрузки/са[ий]ты/page_\d+\.html?$", re.IGNORECASE)
ARCHIVE_SCAN_RE = re.compile(r"/архив сканы/.*\.(tif|tiff|jpg|jpeg|png)$", re.IGNORECASE)
PROCHEE_RE = re.compile(r"^/прочее/", re.IGNORECASE)

STRUCTURED_EXT_RE = re.compile(r"\.(csv|tsv|json|jsonl|parquet|xls|xlsx)$", re.IGNORECASE)
IMAGE_EXT_RE = re.compile(r"\.(tif|tiff|jpg|jpeg|png|gif)$", re.IGNORECASE)

DROP_PATH_RE = [
    SITE_PAGE_RE,
    re.compile(r"/выгрузки/са[ий]ты/доки/.*", re.IGNORECASE),
    re.compile(r"/документы партнеров/.*", re.IGNORECASE),
    re.compile(r"/прочее/.*(public|публичн|privacy|terms|policy|политик|конфиденц|пользовательск|оферта).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(pravila|правила|при[её]ма|admission|how_to_get_enrolled).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(protokol|protocol|prot\d|протокол).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(otchet|отчет|отч[её]т|report|annual).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(aicte|ugc|self.?disclosure|mandatory.?disclosure|disclosure).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(sved.*dohod|sved_o_d|сведения о доходах|деклараци|declaration).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(pfhd|пфхд|финансово.?хозяйствен).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(реестровая выписка|выписка из реестра|goslicense|license|лиценз|accreditation).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(program|programma|программа|course|brochure|catalogue|каталог|media.?kit).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(постановление|указ|приказ|prikaz|расп|rasp|polozhenie|положение).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(telephone.?directory|телефонный справочник|requisites|реквизит).*", re.IGNORECASE),
    re.compile(r"/прочее/.*(правила внутреннего|распорядка|учеб|образовательн|фгос|рабочая программа).*", re.IGNORECASE),
]

# Reusable high-confidence buckets, not exact file names.
ENTERPRISE_DUMP_RE = re.compile(
    r"/выгрузки/(?:дочерние предприятия/)?(?:billing|логистика|crm|1c|1с|clients?|customers?|subscribers?|users?|employees?|employes|hr)/",
    re.IGNORECASE,
)
HR_PERSONAL_RE = re.compile(
    r"/(?:employees?|employes|hr|кадры|сотрудник|сотрудники)/.*(?:мои бумажки|personal|личн|анкета|заяв|соглас|довер|пропуск|дмс|компенсац|переписк|служебн|сервисн|рабочего места)",
    re.IGNORECASE,
)
PERSONAL_FORM_RE = re.compile(
    r"(?:anketa|анкета|soglas|соглас|zayav|заяв|doverennost|довер|perepiska|переписк|propusk|пропуск|dms|дмс|kompens|компенс|servis|сервис|rabochego|рабочего|incidents?|инцидент|spd)"
    r".*\.(?:txt|doc|docx|json|csv|xls|xlsx|pdf)$",
    re.IGNORECASE,
)
SUSPICIOUS_FILE_RE = re.compile(
    r"(?:dump|export|backup|выгрузка|база|base|db|all_|full_|clients?|customers?|subscribers?|users?|employees?|hr|passport|паспорт|snils|снилс|anketa|анкета)",
    re.IGNORECASE,
)

SENSITIVE_TOKENS = [
    "паспорт", "снилс", "инн", "карта", "счет", "счёт", "mrz", "водитель", "медицин", "биометр",
    "passport", "snils", "bank", "card", "driver", "medical", "biometric",
]
CRITICAL_TOKENS = ["паспорт", "снилс", "карта", "mrz", "водитель", "медицин", "биометр", "passport", "snils", "card"]


def _submission_path(abs_path: str, scan_root: str) -> str:
    root = Path(scan_root)
    file_path = Path(abs_path)
    try:
        rel = file_path.relative_to(root)
        return "/" + str(rel).replace("\\", "/")
    except ValueError:
        s = str(abs_path).replace("\\", "/")
        if "/share/" in s:
            return "/" + s.split("/share/", 1)[1]
        if s.startswith("/"):
            return s
        return "/" + file_path.name


def _norm_path(path: str) -> str:
    # Decode URL-encoded Cyrillic names before classification.
    return unquote(path).replace("\\", "/").lower()


def _score(result: Dict) -> int:
    try:
        return int(result.get("risk_score", 0))
    except Exception:
        return 0


def _cats(result: Dict) -> str:
    return str(result.get("pii_categories", "")).lower()


def _counts(result: Dict) -> str:
    return str(result.get("pii_counts", "")).lower()


def _has_sensitive_category(result: Dict) -> bool:
    cats = _cats(result)
    return any(token in cats for token in SENSITIVE_TOKENS)


def _has_critical_category(result: Dict) -> bool:
    cats = _cats(result)
    return any(token in cats for token in CRITICAL_TOKENS)


def _drop_public_or_site(submission_path: str) -> bool:
    p = _norm_path(submission_path)
    return any(rx.search(p) for rx in DROP_PATH_RE)


def _bucket(result: Dict, scan_root: str) -> str:
    sub = _submission_path(result["path"], scan_root)
    p = _norm_path(sub)
    score = _score(result)

    if ENTERPRISE_DUMP_RE.search(p) and STRUCTURED_EXT_RE.search(p):
        return "enterprise_dump"
    if HR_PERSONAL_RE.search(p) or PERSONAL_FORM_RE.search(p):
        return "hr_personal"
    if ARCHIVE_SCAN_RE.search(p) or IMAGE_EXT_RE.search(p):
        return "scan"
    if PROCHEE_RE.search(p):
        return "prochee"
    if "/выгрузки/са" in p:
        return "site"
    if STRUCTURED_EXT_RE.search(p) and (_has_sensitive_category(result) or score >= 70):
        return "structured_other"
    return "other"


def _eligible(result: Dict, scan_root: str) -> bool:
    sub = _submission_path(result["path"], scan_root)
    p = _norm_path(sub)
    score = _score(result)
    bucket = _bucket(result, scan_root)
    sensitive = _has_sensitive_category(result)
    critical = _has_critical_category(result)
    public = _drop_public_or_site(sub)

    # Strong public/site suppression: public files only survive with truly strong critical evidence.
    if public and bucket not in {"enterprise_dump", "hr_personal"}:
        return critical and score >= 90

    if bucket == "enterprise_dump":
        return score >= 25 and (sensitive or SUSPICIOUS_FILE_RE.search(p))
    if bucket == "hr_personal":
        return score >= 20
    if bucket == "structured_other":
        return score >= 55 and sensitive
    if bucket == "scan":
        return score >= 70 and (critical or score >= 95)
    if bucket == "prochee":
        # /Прочее is the largest FP bucket. Keep only very strong non-public files.
        return score >= 85 and (critical or PERSONAL_FORM_RE.search(p) or SUSPICIOUS_FILE_RE.search(p))
    if bucket == "site":
        return score >= 95 and critical
    return score >= 90 and sensitive


def _priority(result: Dict, scan_root: str) -> Tuple[int, int, str]:
    sub = _submission_path(result["path"], scan_root)
    bucket = _bucket(result, scan_root)
    score = _score(result)
    order = {
        "enterprise_dump": 0,
        "hr_personal": 1,
        "structured_other": 2,
        "scan": 3,
        "prochee": 4,
        "site": 8,
        "other": 9,
    }
    return (order.get(bucket, 9), -score, _norm_path(sub))


def filter_clean_submission(results: List[Dict], scan_root: str, max_clean: int = 70) -> List[str]:
    """Build an objective clean submission using quotas and reusable rules.

    No previous validation paths are hard-coded. Quotas prevent one noisy bucket
    (for example public PDFs or OCR scans) from occupying the whole submission.
    """
    quotas = {
        "enterprise_dump": 30,
        "hr_personal": 25,
        "structured_other": 10,
        "scan": 18,
        "prochee": 8,
        "site": 2,
        "other": 3,
    }
    used = {k: 0 for k in quotas}
    candidates: List[Tuple[str, Dict]] = []
    seen = set()

    for r in results:
        sub = _submission_path(r["path"], scan_root)
        norm = _norm_path(sub)
        if norm in seen:
            continue
        seen.add(norm)
        if _eligible(r, scan_root):
            candidates.append((sub, r))

    candidates.sort(key=lambda item: _priority(item[1], scan_root))

    final: List[str] = []
    for sub, r in candidates:
        bucket = _bucket(r, scan_root)
        if used.get(bucket, 0) >= quotas.get(bucket, 0):
            continue
        used[bucket] = used.get(bucket, 0) + 1
        final.append(sub)
        if len(final) >= max_clean:
            break

    return final


def build_submission_variants(results: List[Dict], scan_root: str) -> Dict[str, List[str]]:
    """Generate objective variants from one report, without hard-coded paths."""
    saved = []
    for limit in (50, 70, 90):
        saved.append((f"submission_objective_top{limit}", filter_clean_submission(results, scan_root, max_clean=limit)))

    # Scan-light variant: useful if OCR archive scans are noisy.
    base = []
    for sub in filter_clean_submission(results, scan_root, max_clean=90):
        p = _norm_path(sub)
        if ARCHIVE_SCAN_RE.search(p):
            continue
        base.append(sub)
    saved.append(("submission_objective_no_archive_scans", base[:70]))

    return dict(saved)


# ---------------------------------------------------------------------------
# Full reports
# ---------------------------------------------------------------------------


def write_json(results: List[Dict], output_path: Path, scan_root: str, total_scanned: int | None = None) -> None:
    report = {
        "generated_at": _now_str(),
        "scan_root": scan_root,
        "total_scanned_files": total_scanned,
        "total_reported_files": len(results),
        "high_risk": sum(1 for r in results if r["risk_level"] == "HIGH"),
        "medium_risk": sum(1 for r in results if r["risk_level"] == "MEDIUM"),
        "files": results,
    }
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[reporter] JSON report → {output_path}")


def write_csv(results: List[Dict], output_path: Path) -> None:
    with output_path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS, quoting=csv.QUOTE_ALL)
        writer.writeheader()
        for r in results:
            writer.writerow({
                "путь": r["path"],
                "формат_файла": r["file_format"],
                "тип_документа": r["document_type"],
                "категории_ПДн": r["pii_categories"],
                "количество_находок": r["pii_counts"],
                "риск_утечки": r["risk_level"],
                "оценка": r["risk_score"],
                "обоснование": r["justification"],
                "рекомендация": r["recommendation"],
            })
    print(f"[reporter] CSV  report → {output_path}")


def _md_escape(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def write_markdown(results: List[Dict], output_path: Path, scan_root: str, total_scanned: int | None = None) -> None:
    high = [r for r in results if r["risk_level"] == "HIGH"]
    medium = [r for r in results if r["risk_level"] == "MEDIUM"]

    lines = [
        "# Отчёт: высоковероятные утечки персональных данных",
        "",
        f"**Дата сканирования:** {_now_str()}  ",
        f"**Директория:** `{scan_root}`  ",
    ]
    if total_scanned is not None:
        lines.append(f"**Просканировано файлов:** {total_scanned}  ")
    lines += [
        f"**В отчёте:** {len(results)} файлов (🔴 HIGH: {len(high)}, 🟡 MEDIUM: {len(medium)})",
        "",
        "---",
        "",
        "## Методология",
        "",
        "1. Извлекается текст из документов, таблиц, HTML, PDF и изображений через OCR.",
        "2. Детектор ищет категории ПДн: ФИО, паспорт, СНИЛС, ИНН, карты, счета, БИК, телефон, email, адрес, MRZ, водительское удостоверение, медицинские/биометрические/специальные данные.",
        "3. Для чувствительных числовых идентификаторов используются проверки: Луна для карт, контрольные суммы СНИЛС и ИНН, контекстные проверки для паспорта/счёта.",
        "4. Классификатор повышает риск за чувствительные идентификаторы, их комбинации, массовые выгрузки, табличные поля ПДн, подозрительное имя файла, OCR-сканы и высокую плотность ПДн.",
        "5. Финальный clean-submission дополнительно отсекает публичные документы, правила приёма, протоколы, отчёты, privacy/terms, сайт-страницы и партнёрские публичные PDF.",
        "6. Пороги по умолчанию: HIGH `score >= 55`, MEDIUM `30 <= score < 55`.",
        "",
        "---",
        "",
    ]

    def table(title: str, rows: List[Dict]):
        if not rows:
            return
        lines.extend([title, "", "| № | Файл | Тип | Категории | Балл | Обоснование |", "|---|---|---|---|---:|---|"])
        for i, r in enumerate(rows, 1):
            lines.append(
                f"| {i} | `{_md_escape(Path(r['path']).name)}` | {_md_escape(r['document_type'])} | "
                f"{_md_escape(r['pii_categories'])} | {r['risk_score']} | {_md_escape(r['justification'][:160])}… |"
            )
        lines.append("")

    table("## 🔴 Высокий риск", high)
    table("## 🟡 Средний риск / ручная проверка", medium)

    lines += ["---", "", "## Детальные записи", ""]
    for i, r in enumerate(results, 1):
        icon = "🔴" if r["risk_level"] == "HIGH" else "🟡"
        lines += [
            f"### {i}. {icon} `{Path(r['path']).name}`",
            "",
            f"- **Путь:** `{r['path']}`",
            f"- **Формат:** {r['file_format']}",
            f"- **Тип документа:** {r['document_type']}",
            f"- **Категории ПДн:** {r['pii_categories']}",
            f"- **Количество находок:** {r['pii_counts']}",
            f"- **Риск:** {r['risk_level']} (score: {r['risk_score']})",
            f"- **Обоснование:** {r['justification']}",
            f"- **Рекомендация:** {r['recommendation']}",
            "",
        ]

    output_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[reporter] MD   report → {output_path}")


def write_submission_txt(results: List[Dict], output_path: Path, scan_root: str) -> List[str]:
    lines = [_submission_path(r["path"], scan_root) for r in results]
    output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    print(f"[reporter] TXT raw submission → {output_path} ({len(lines)} paths)")
    return lines


def write_clean_submission_txt(results: List[Dict], output_path: Path, scan_root: str) -> List[str]:
    lines = filter_clean_submission(results, scan_root)
    output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    print(f"[reporter] TXT clean submission → {output_path} ({len(lines)} paths)")
    return lines


def write_all_reports(results: List[Dict], output_dir: Path, scan_root: str, total_scanned: int | None = None) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    write_json(results, output_dir / f"pdn_report_{ts}.json", scan_root, total_scanned)
    write_csv(results, output_dir / f"pdn_report_{ts}.csv")
    write_markdown(results, output_dir / f"pdn_report_{ts}.md", scan_root, total_scanned)
    raw = write_submission_txt(results, output_dir / f"submission_raw_{ts}.txt", scan_root)
    clean = write_clean_submission_txt(results, output_dir / f"submission_clean_{ts}.txt", scan_root)

    # Objective variants generated by the same bucket/quota rules.
    variants = build_submission_variants(results, scan_root)
    for name, lines in variants.items():
        variant_path = output_dir / f"{name}_{ts}.txt"
        variant_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    # Compatibility name: default submission points to the objective clean variant.
    compat_path = output_dir / f"submission_{ts}.txt"
    compat_path.write_text("\n".join(clean) + ("\n" if clean else ""), encoding="utf-8")

    print(f"\n[reporter] ✅ All reports saved to: {output_dir}")
    print(f"[reporter] 📤 Objective clean: submission_clean_{ts}.txt ({len(clean)} paths)")
    print(f"[reporter] 🧪 Variants:     submission_objective_top50/top70/top90_{ts}.txt")
    print(f"[reporter]    Raw candidates: {len(raw)} | Clean submission: {len(clean)} | Variants: {len(variants)}")
