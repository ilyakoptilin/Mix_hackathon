from pathlib import Path
from urllib.parse import unquote
import sys

# Usage:
# python make_beta8_path_recall_140.py \
#   reports_objective/submission_objective_no_archive_scans_20260520_205659.txt \
#   ./share \
#   beta8_path_recall_140.txt

BASELINE = Path(sys.argv[1])
SHARE_ROOT = Path(sys.argv[2])
OUT = Path(sys.argv[3])

MAX_LINES = 140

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
    "правила приема",
    "правила приёма",
    "учебный год",
    "conference",
    "конференц",
    "seminar",
    "семинар",
    "media-kit",
    "mediakit",
    "brand",
    "брендинг",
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
    "delivery",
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
    "copy", "копия",
    "scan", "скан",
    "photo", "фото",
    "statement",
    "request",
    "claim",
    "form",
    "blank", "бланк",
    "application",
    "contract",
    "address",
    "home",
    "workplace",
    "work_place",
    "rabochego",
    "mesto",
    "oborudovanie",
    "kreslo",
    "internet",
    "posylki",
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
    "users",
    "base",
    "dump",
    "export",
    "выгрузка",
]

def clean(s: str) -> str:
    return unquote(str(s)).replace("\\", "/").strip()

def low(s: str) -> str:
    return clean(s).lower().replace("ё", "е").replace("й", "и")

def normalize_submission_path(p: str) -> str:
    p = clean(p)

    if "/share/" in p:
        p = "/" + p.split("/share/", 1)[1]

    if p.startswith("./share/"):
        p = p[len("./share"):]
    if p.startswith("share/"):
        p = "/" + p[len("share/"):]

    if not p.startswith("/"):
        p = "/" + p

    return p

def rel_path(p: Path) -> str:
    return "/" + p.relative_to(SHARE_ROOT).as_posix()

def is_public_bad(path: str) -> bool:
    q = low(path)

    if "/выгрузки/саи" in q:
        return True

    if "/документы партнеров/" in q:
        return True

    return any(x in q for x in PUBLIC_BAD)

def is_path_recall_candidate(path: str) -> bool:
    q = low(path)
    ext = Path(path).suffix.lower()

    if ext not in SUPPORTED:
        return False

    if is_public_bad(path):
        return False

    # 1. Проверенные продуктивные зоны.
    if any(d in q for d in GOOD_DIRS):
        return True

    # 2. Структурированные выгрузки с подозрительным названием.
    if ext in {".csv", ".tsv", ".json", ".jsonl", ".parquet", ".xls", ".xlsx"}:
        if any(h in q for h in STRUCTURED_HINTS):
            return True

    # 3. /Прочее/ — только личный/операционный контекст.
    if q.startswith("/прочее/"):
        if any(h in q for h in PERSONAL_NAME_HINTS):
            return True

    # 4. Неархивные изображения/сканы с явным личным именем.
    if ext in {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".gif"}:
        if not q.startswith("/архив сканы/") and any(h in q for h in PERSONAL_NAME_HINTS):
            return True

    # 5. Архивные сканы массово не добавляем:
    # они уже ухудшали precision в проверках.
    return False

def priority_for(path: str) -> tuple[int, str]:
    q = low(path)
    ext = Path(path).suffix.lower()

    if "/employes/мои бумажки/" in q:
        return (100, path)
    if "/billing/" in q:
        return (95, path)
    if "/логистика/" in q:
        return (90, path)
    if q.startswith("/прочее/") and any(h in q for h in ["anketa", "анкета", "soglas", "согласие", "zayav", "заяв", "dms", "дмс", "dover", "довер"]):
        return (82, path)
    if q.startswith("/прочее/") and any(h in q for h in ["incident", "spd", "processing", "agreement", "dogovor", "договор"]):
        return (75, path)
    if ext in {".csv", ".tsv", ".json", ".jsonl", ".parquet", ".xls", ".xlsx"}:
        return (70, path)
    if q.startswith("/прочее/"):
        return (55, path)
    return (40, path)

def main() -> None:
    if not BASELINE.exists():
        raise SystemExit(f"Baseline file not found: {BASELINE}")

    if not SHARE_ROOT.exists():
        raise SystemExit(f"Share root not found: {SHARE_ROOT}")

    baseline = [
        normalize_submission_path(x)
        for x in BASELINE.read_text(encoding="utf-8").splitlines()
        if x.strip()
    ]

    paths = []
    seen = set()

    for p in baseline:
        if p not in seen:
            paths.append(p)
            seen.add(p)

    extra = []

    for f in SHARE_ROOT.rglob("*"):
        if not f.is_file():
            continue

        p = rel_path(f)

        if p in seen:
            continue

        if is_path_recall_candidate(p):
            extra.append((priority_for(p), p))

    extra.sort(key=lambda x: (-x[0][0], x[0][1]))

    for _, p in extra:
        if p not in seen:
            paths.append(p)
            seen.add(p)

        if len(paths) >= MAX_LINES:
            break

    OUT.write_text("\n".join(paths) + "\n", encoding="utf-8")

    print("baseline:", len(baseline))
    print("unique baseline:", len(set(baseline)))
    print("extra found:", len(extra))
    print("output:", len(paths))
    print("saved:", OUT)

    bad_abs = [p for p in paths if "/Users/" in p or p.startswith("./share")]
    if bad_abs:
        print("WARNING: bad path format detected:")
        for p in bad_abs[:10]:
            print("  ", p)

if __name__ == "__main__":
    main()
