"""
PII detection for PDN Scanner.

Design goal for the hackathon dataset: high recall on high-probability leaks,
with checksum/context validation where it materially reduces false positives.
The detector only answers: "what PII-like entities are present?". Leak risk is
computed in classifier.py.
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple


# ---------------------------------------------------------------------------
# Masking helpers
# ---------------------------------------------------------------------------

def mask_value(value: str) -> str:
    """Return a partially masked value safe for reports."""
    value = re.sub(r"\s+", " ", str(value).strip())
    n = len(value)
    if n <= 4:
        return "*" * n
    if n <= 8:
        return value[:1] + "*" * (n - 2) + value[-1:]
    return value[:3] + "*" * (n - 6) + value[-3:]


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value or "")


# ---------------------------------------------------------------------------
# Validation algorithms
# ---------------------------------------------------------------------------

def luhn_check(number: str) -> bool:
    digits = [int(d) for d in _digits(number)]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def snils_check(raw: str) -> bool:
    digits = _digits(raw)
    if len(digits) != 11:
        return False
    # Old/low numbers have no reliable checksum in practice; keep them as weakly valid.
    if int(digits[:9]) < 1_001_998:
        return True
    s = sum((9 - i) * int(digits[i]) for i in range(9))
    control = int(digits[9:11])
    if s < 100:
        return s == control
    if s in (100, 101):
        return control == 0
    r = s % 101
    return (r == control) or (r >= 100 and control == 0)


def inn_check(inn: str) -> bool:
    digits = [int(d) for d in _digits(inn)]
    if len(digits) == 10:
        weights = [2, 4, 10, 3, 5, 9, 4, 6, 8]
        chk = sum(w * d for w, d in zip(weights, digits)) % 11 % 10
        return digits[9] == chk
    if len(digits) == 12:
        w11 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
        w12 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
        chk11 = sum(w * d for w, d in zip(w11, digits)) % 11 % 10
        chk12 = sum(w * d for w, d in zip(w12, digits[:11])) % 11 % 10
        return digits[10] == chk11 and digits[11] == chk12
    return False


# ---------------------------------------------------------------------------
# Context helpers
# ---------------------------------------------------------------------------

CONTEXT_WINDOW = 350

PASSPORT_CONTEXT_RE = re.compile(
    r"паспорт|серия|номер|выдан|код подразделения|дата выдачи|кем выдан|"
    r"удостоверяющий личность|passport|series|issued|document|doc_no|passp",
    re.IGNORECASE,
)
INN_CONTEXT_RE = re.compile(r"\b(инн|inn|taxpayer|налогоплательщик)\b", re.IGNORECASE)
BANK_ACCOUNT_CONTEXT_RE = re.compile(
    r"сч[её]т|расч[её]тный|лицевой|р/с|р\.с\.|account|банк|bank|bik|бик",
    re.IGNORECASE,
)
DOB_CONTEXT_RE = re.compile(
    r"дата рождения|родил|birth|dob|date_of_birth|birthday|место рождения",
    re.IGNORECASE,
)
ADDRESS_CONTEXT_RE = re.compile(
    r"адрес|регистрац|пропис|прожив|address|registration|residence",
    re.IGNORECASE,
)


def _has_context(text: str, start: int, end: int, pattern: re.Pattern) -> bool:
    left = max(0, start - CONTEXT_WINDOW)
    right = min(len(text), end + CONTEXT_WINDOW)
    return bool(pattern.search(text[left:right]))


def _global_context(text: str, pattern: re.Pattern) -> bool:
    # Useful for tables: header contains 'passport', rows contain values far below.
    return bool(pattern.search(text[:10_000]))


# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

FIO_STRICT_RE = re.compile(
    r"\b([А-ЯЁ][а-яё]{1,30})\s+([А-ЯЁ][а-яё]{1,30})\s+"
    r"([А-ЯЁ][а-яё]{2,35}(?:ич|ична|вич|овна|евна|ович|евич|вна))\b"
)

# Two-token names are noisy, but useful in dumps. They are low-weight and capped.
FIO_LIGHT_RE = re.compile(
    r"\b([А-ЯЁ][а-яё]{2,30}(?:ов|ова|ев|ева|ин|ина|ский|ская|цкий|цкая|ко|енко|ук|юк|ых|их))\s+"
    r"([А-ЯЁ][а-яё]{2,25})\b"
)

PASSPORT_RF_RE = re.compile(r"(?<!\d)(\d{4})[\s\-№#]*?(\d{6})(?!\d)")
SNILS_RE = re.compile(r"(?<!\d)(\d{3}[-\s]?\d{3}[-\s]?\d{3}[-\s]?\d{2})(?!\d)")
INN_RE = re.compile(r"(?<!\d)(\d{10}|\d{12})(?!\d)")
BANK_CARD_RE = re.compile(r"(?<!\d)(\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4,7})(?!\d)")
BANK_ACCOUNT_RE = re.compile(r"(?<!\d)(\d{20})(?!\d)")
BIK_RE = re.compile(r"(?<!\d)(04\d{7})(?!\d)")
PHONE_RE = re.compile(r"(?<!\d)(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)")
EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]{2,}@[a-z0-9.\-]{2,}\.[a-z]{2,}\b")
DATE_RE = re.compile(r"(?<!\d)(?:0[1-9]|[12]\d|3[01])[.\-/](?:0[1-9]|1[0-2])[.\-/](?:19|20)\d{2}(?!\d)")
MRZ_RE = re.compile(r"\b[A-Z<]{5}[A-Z0-9<]{25,44}\b")
DRIVER_LICENSE_RE = re.compile(r"(?<!\d)(?:\d{2}\s*[А-ЯA-Z]{2}\s*\d{6}|\d{4}\s*\d{6})(?!\d)")

ADDRESS_RE = re.compile(
    r"(?:\b\d{6}\b[\s,]*)?"
    r"(?:(?:г\.|город|обл\.|область|край|респ\.|район)\s*[А-ЯЁа-яёA-Za-z\- ]{2,40}[,\s]*){0,2}"
    r"(?:ул\.|улица|пр\.|проспект|пер\.|переулок|ш\.|шоссе|наб\.|набережная)\s*"
    r"[А-ЯЁа-яёA-Za-z0-9\- ]{2,60}[,\s]+(?:д\.|дом)\s*\d+[А-Яа-яA-Za-z0-9/\-]*",
    re.IGNORECASE,
)

MEDICAL_KW = [
    "диагноз", "заболевание", "болезнь", "лечение", "анализ крови", "медицинская карта",
    "история болезни", "госпитализация", "инвалидность", "медицинская справка",
    "больничный лист", "эпикриз", "рецепт", "диспансеризация", "флюорография",
    "онкология", "вич", "гепатит", "беременность", "психиатр", "нарколог",
]
BIOMETRIC_KW = [
    "отпечаток пальца", "отпечатки пальцев", "радужная оболочка", "сетчатка",
    "распознавание лица", "биометрия", "дактилоскопия", "голосовой образец",
    "face recognition", "fingerprint", "iris scan", "биометрические данные",
]
SPECIAL_KW = [
    "религиозные убеждения", "политические убеждения", "национальность", "расовая принадлежность",
    "член профсоюза", "партийная принадлежность",
]


BASE_DEFS = {
    "full_name": ("ФИО (фамилия, имя, отчество)", 10),
    "name_light": ("ФИО / имя в таблице", 4),
    "passport_rf": ("Паспорт РФ (серия + номер)", 40),
    "snils": ("СНИЛС", 35),
    "inn_personal": ("ИНН физического лица", 25),
    "inn_org": ("ИНН организации", 6),
    "bank_card": ("Номер банковской карты", 40),
    "bank_account": ("Номер банковского счёта", 18),
    "bik": ("БИК банка", 6),
    "phone": ("Номер телефона РФ", 5),
    "email": ("Email адрес", 5),
    "dob": ("Дата рождения / дата в документе", 8),
    "mrz": ("MRZ — машиносчитываемая зона документа", 50),
    "driver_license": ("Водительское удостоверение", 30),
    "address": ("Адрес проживания / регистрации", 10),
    "medical_data": ("Медицинские данные / специальные категории", 35),
    "biometric": ("Биометрические данные", 35),
    "special_category": ("Специальные категории ПДн", 35),
}


def _entry(key: str, samples: List[str], count: int | None = None, validated: bool = False) -> Dict:
    desc, weight = BASE_DEFS[key]
    return {
        "description": desc,
        "count": count if count is not None else len(samples),
        "weight": weight,
        "samples": samples[:3],
        "validated": validated,
    }


def _unique_masked(values: List[str], limit: int = 3) -> List[str]:
    out, seen = [], set()
    for v in values:
        m = mask_value(v)
        if m not in seen:
            seen.add(m)
            out.append(m)
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# Main detection function
# ---------------------------------------------------------------------------

def detect_pii(text: str) -> Dict:
    if not text or len(text.strip()) < 5:
        return {}

    findings: Dict = {}
    text_lower = text.lower()

    # FIO strict
    strict_names = [" ".join(m) for m in FIO_STRICT_RE.findall(text)]
    if strict_names:
        findings["full_name"] = _entry("full_name", _unique_masked(strict_names), len(strict_names), True)

    # FIO light: only useful if it appears repeatedly, otherwise it is too noisy.
    light_names = [" ".join(m) for m in FIO_LIGHT_RE.findall(text)]
    if len(light_names) >= 3 and "full_name" not in findings:
        findings["name_light"] = _entry("name_light", _unique_masked(light_names), len(light_names), False)

    # Passport: keep contextual matches; for tables, keep repeated values if global header context exists.
    passport_matches = list(PASSPORT_RF_RE.finditer(text))
    passport_values = []
    passport_global_ctx = _global_context(text, PASSPORT_CONTEXT_RE)
    for m in passport_matches:
        value = f"{m.group(1)} {m.group(2)}"
        if _has_context(text, m.start(), m.end(), PASSPORT_CONTEXT_RE) or (passport_global_ctx and len(passport_matches) >= 2):
            passport_values.append(value)
    if passport_values:
        findings["passport_rf"] = _entry("passport_rf", _unique_masked(passport_values), len(passport_values), True)

    # SNILS
    snils_values = [m.group(1) for m in SNILS_RE.finditer(text) if snils_check(m.group(1))]
    if snils_values:
        findings["snils"] = _entry("snils", _unique_masked(snils_values), len(snils_values), True)

    # INN personal/org
    inn_personal, inn_org = [], []
    inn_global_ctx = _global_context(text, INN_CONTEXT_RE)
    for m in INN_RE.finditer(text):
        val = m.group(1)
        if not inn_check(val):
            continue
        if len(val) == 12:
            inn_personal.append(val)
        elif _has_context(text, m.start(), m.end(), INN_CONTEXT_RE) or inn_global_ctx:
            inn_org.append(val)
    if inn_personal:
        findings["inn_personal"] = _entry("inn_personal", _unique_masked(inn_personal), len(inn_personal), True)
    if inn_org:
        findings["inn_org"] = _entry("inn_org", _unique_masked(inn_org), len(inn_org), True)

    # Bank cards: allow continuous/spaced, validate by Luhn.
    cards = []
    for m in BANK_CARD_RE.finditer(text):
        val = m.group(1)
        digits = _digits(val)
        if 13 <= len(digits) <= 19 and luhn_check(digits):
            cards.append(val)
    if cards:
        findings["bank_card"] = _entry("bank_card", _unique_masked(cards), len(cards), True)

    # Bank account: contextual or repeated table-like values.
    accounts = []
    acct_global_ctx = _global_context(text, BANK_ACCOUNT_CONTEXT_RE)
    raw_accounts = list(BANK_ACCOUNT_RE.finditer(text))
    for m in raw_accounts:
        val = m.group(1)
        if _has_context(text, m.start(), m.end(), BANK_ACCOUNT_CONTEXT_RE) or (acct_global_ctx and len(raw_accounts) >= 2):
            accounts.append(val)
    if accounts:
        findings["bank_account"] = _entry("bank_account", _unique_masked(accounts), len(accounts), True)

    # Light/simple patterns.
    bik = [m.group(1) for m in BIK_RE.finditer(text)]
    if bik:
        findings["bik"] = _entry("bik", _unique_masked(bik), len(bik), False)

    phones = [m.group(0) for m in PHONE_RE.finditer(text)]
    if phones:
        findings["phone"] = _entry("phone", _unique_masked(phones), len(phones), False)

    emails = [m.group(0) for m in EMAIL_RE.finditer(text)]
    if emails:
        findings["email"] = _entry("email", _unique_masked(emails), len(emails), False)

    # Dates: only add if contextual, repeated, or there is other PII.
    date_matches = list(DATE_RE.finditer(text))
    dates = []
    dob_global_ctx = _global_context(text, DOB_CONTEXT_RE)
    for m in date_matches:
        if _has_context(text, m.start(), m.end(), DOB_CONTEXT_RE) or dob_global_ctx or len(date_matches) >= 5:
            dates.append(m.group(0))
    if dates:
        findings["dob"] = _entry("dob", _unique_masked(dates), len(dates), False)

    mrz = [m.group(0) for m in MRZ_RE.finditer(text)]
    if mrz:
        findings["mrz"] = _entry("mrz", _unique_masked(mrz), len(mrz), False)

    driver = [m.group(0) for m in DRIVER_LICENSE_RE.finditer(text)]
    if driver:
        findings["driver_license"] = _entry("driver_license", _unique_masked(driver), len(driver), False)

    addresses = []
    addr_global_ctx = _global_context(text, ADDRESS_CONTEXT_RE)
    for m in ADDRESS_RE.finditer(text):
        if _has_context(text, m.start(), m.end(), ADDRESS_CONTEXT_RE) or addr_global_ctx or len(list(ADDRESS_RE.finditer(text[:20_000]))) >= 2:
            addresses.append(m.group(0))
    if addresses:
        findings["address"] = _entry("address", _unique_masked(addresses), len(addresses), False)

    med_hits = [kw for kw in MEDICAL_KW if kw in text_lower]
    if med_hits:
        findings["medical_data"] = _entry("medical_data", med_hits[:3], len(med_hits), True)

    bio_hits = [kw for kw in BIOMETRIC_KW if kw in text_lower]
    if bio_hits:
        findings["biometric"] = _entry("biometric", bio_hits[:3], len(bio_hits), True)

    special_hits = [kw for kw in SPECIAL_KW if kw in text_lower]
    if special_hits:
        findings["special_category"] = _entry("special_category", special_hits[:3], len(special_hits), True)

    return findings


def pii_summary(findings: Dict) -> Tuple[List[str], int]:
    descriptions = [v["description"] for v in findings.values()]
    score = sum(v.get("weight", 0) for v in findings.values())
    return descriptions, score
