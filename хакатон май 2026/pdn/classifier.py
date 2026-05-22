"""
Contextual leak-risk classifier for PDN Scanner.

The classifier separates "file contains PII" from "file is a high-probability
leak / priority manual review item". It is intentionally tuned for the
hackathon metric where recall on planted leaks is critical, while obvious
business/public documents are still downweighted.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote
from typing import Dict, List, Tuple


IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".gif"}
STRUCTURED_EXTENSIONS = {".csv", ".tsv", ".json", ".parquet", ".xls", ".xlsx"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz"}

HIGH_RISK_CATEGORIES = {
    "passport_rf", "snils", "inn_personal", "bank_card", "bank_account",
    "mrz", "driver_license", "medical_data", "biometric", "special_category",
}
STRONG_ID_CATEGORIES = {
    "passport_rf", "snils", "inn_personal", "bank_card", "mrz", "driver_license",
}
LIGHT_CATEGORIES = {"phone", "email", "dob", "address", "full_name", "name_light", "bik", "inn_org"}

SUSPICIOUS_NAME_KW = {
    "паспорт", "passport", "снилс", "snils", "инн", "inn", "скан", "scan", "копия", "copy",
    "фото", "photo", "водительское", "driver", "license", "vu", "вод_уд",
    "дамп", "dump", "backup", "бэкап", "выгрузка", "export", "extract", "base", "база",
    "db", "database", "личное", "personal", "private", "анкета", "questionnaire", "карта",
    "card", "cvv", "pin", "медицин", "medical", "справка", "certificate", "temp", "tmp",
    "employee", "employees", "сотрудник", "сотрудники", "клиент", "клиенты", "client", "clients",
    "customer", "customers", "subscribers", "users", "пользователи", "физлица", "физ_лица",
    "personnel", "staff", "кадры", "hr", "payroll", "salary", "crm", "1c", "1с",
    "утечка", "leak", "слив", "backup", "dump", "all_users", "all_clients",
}

DUMP_NAME_KW = {
    "dump", "дамп", "export", "выгрузка", "backup", "бэкап", "base", "база", "db",
    "database", "crm", "1c", "1с", "users", "clients", "customers", "employees",
    "staff", "subscribers", "all_", "full_", "copy", "копия", "tmp", "temp",
}

LEGITIMATE_CONTENT_KW = [
    "настоящий договор", "предмет договора", "исполнитель обязуется", "заказчик обязуется",
    "публичная оферта", "товарная накладная", "транспортная накладная", "счёт-фактура",
    "счет-фактура", "акт выполненных работ", "акт приёма-передачи", "реквизиты сторон",
    "юридический адрес", "в лице директора", "именуемый в дальнейшем", "права и обязанности",
    "ответственность сторон", "порядок расчётов", "срок действия договора", "арбитражный суд",
    "общество с ограниченной ответственностью", "акционерное общество", "индивидуальный предприниматель",
    "purchase order", "invoice", "waybill",
]

PUBLIC_CONTENT_KW = [
    "федеральный закон", "постановление правительства", "указ президента", "распоряжение правительства",
    "приказ министерства", "государственная дума", "совет федерации", "конституционный суд",
    "верховный суд", "пресс-релиз", "официальный сайт", "официальное сообщение",
    "годовой отчёт", "annual report", "раскрытие информации", "проспект эмиссии",
    "финансовая отчётность", "аудиторское заключение", "вакансия", "требования к кандидату",
    "официальное трудоустройство", "заработная плата от",
]

# Strong suppressors for public/web/university documents. These files often contain
# names, contacts, income declarations or public contact data, but are not target
# leaks in the hackathon formulation unless they contain critical identifiers.
PUBLIC_NAME_KW = {
    "public", "публичн", "privacy", "privacy_policy", "terms", "terms_of_service",
    "политика", "конфиденциаль", "пользовательское", "соглашение", "оферта",
    "pravila", "правила", "приема", "приёма", "postupl", "admission",
    "protokol", "protocol", "протокол", "otchet", "отчет", "отчёт", "report",
    "annual", "disclosure", "self_disclosure", "mandatory_disclosure", "ugc", "aicte",
    "pfhd", "пфхд", "сведения о доходах", "sved_o_d", "sved_dohod", "декларация",
    "declaration", "goslicense", "license", "лиценз", "accreditation", "аккредитац",
    "program", "programma", "программа", "brochure", "каталог", "catalogue",
    "media-kit", "mediakit", "правила внутреннего", "распорядка", "ukaz", "указ",
    "polozhenie", "положение", "rasp", "приказ", "prikaz", "приём", "реестровая выписка",
    "выписка из реестра", "телефонный справочник", "telephone_directory", "requisites",
}

PUBLIC_TEXT_KW = {
    "публичный отчет", "публичный отчёт", "public self disclosure", "mandatory disclosure",
    "privacy policy", "terms of service", "политика конфиденциальности",
    "пользовательское соглашение", "правила приема", "правила приёма",
    "сведения о доходах", "финансово-хозяйственной деятельности", "пфхд",
    "протокол заседания", "годовой отчет", "годовой отчёт", "официальный сайт",
    "раскрытие информации", "реестровая выписка", "выписка из реестра",
    "образовательная программа", "рабочая программа дисциплины", "учебный план",
    "федеральный государственный образовательный стандарт", "средняя заработная плата",
}

SITE_PATH_KW = {"/выгрузки/саи", "/выгрузки/сай", "/sites/", "/site/", "/pages/"}
SITE_PAGE_RE = re.compile(r"^page_\d+\.html?$", re.IGNORECASE)
PUBLIC_DOC_EXT = {".pdf", ".doc", ".docx", ".rtf", ".html", ".htm"}

SUSPICIOUS_CONTENT_KW = [
    "серия и номер", "паспортные данные", "скан паспорта", "копия паспорта", "данные паспорта",
    "документ, удостоверяющий", "удостоверение личности", "свидетельство о рождении",
    "место рождения", "дата рождения", "прописан по адресу", "зарегистрирован по адресу",
    "снилс", "инн физического лица", "медицинская карта", "история болезни", "диагноз",
    "cvv", "cvc", "пин-код", "pin code", "секретный код", "водительское удостоверение",
    "номер карты", "личные данные", "персональные данные субъекта", "выгрузка клиентов",
    "база клиентов", "список сотрудников", "табель", "зарплат", "анкета", "личное дело",
]

STRUCTURED_COLUMN_KW = {
    "паспорт", "passport", "passp", "серия", "номер_паспорта", "passport_no",
    "снилс", "snils", "инн", "inn", "дата_рождения", "date_of_birth", "dob", "birthdate",
    "адрес", "address", "регистрация", "registration", "место_рождения",
    "bank_card", "card_number", "карта", "cvv", "pin", "счет", "account",
    "медицин", "диагноз", "болезн", "фио", "full_name", "phone", "email", "телефон",
}

DOC_TYPE_MAP = {
    "mrz": "Скан/фото документа с машиносчитываемой зоной",
    "bank_card": "Документ/таблица с данными банковской карты",
    "snils": "Документ/таблица со СНИЛС",
    "passport_rf": "Документ/таблица с паспортными данными РФ",
    "driver_license": "Водительское удостоверение или документ с его данными",
    "medical_data": "Медицинский документ / специальная категория ПДн",
    "biometric": "Документ с биометрическими данными",
    "special_category": "Документ со специальными категориями ПДн",
    "inn_personal": "Документ/таблица с ИНН физического лица",
    "bank_account": "Документ/таблица с банковскими реквизитами",
}


def _count(findings: Dict, key: str) -> int:
    return int(findings.get(key, {}).get("count", 0))


def _total_pii(findings: Dict) -> int:
    return sum(int(v.get("count", 0)) for v in findings.values())


def _categories(findings: Dict) -> set:
    return {k for k, v in findings.items() if int(v.get("count", 0)) > 0}


def _hits(words: List[str] | set, text: str) -> List[str]:
    return [w for w in words if w in text]


def _structured_column_hits(text: str) -> List[str]:
    # pandas.to_string/read_excel puts headers at the beginning; json keys also appear near top.
    header_area = text[:15_000].lower().replace("-", "_").replace(" ", "_")
    return [kw for kw in STRUCTURED_COLUMN_KW if kw in header_area]


def _pii_density(total: int, text_len: int) -> float:
    return total / max(text_len / 1000, 1)


# ---------------------------------------------------------------------------
# Document type inference
# ---------------------------------------------------------------------------

def infer_doc_type(path: Path, findings: Dict, text_snippet: str) -> str:
    suffix = path.suffix.lower()
    name_lower = path.stem.lower()
    cats = _categories(findings)

    if any(kw in name_lower for kw in DUMP_NAME_KW):
        return "Выгрузка / дамп / резервная копия данных"
    if suffix in STRUCTURED_EXTENSIONS:
        if cats & STRONG_ID_CATEGORIES:
            return "Структурированная таблица с чувствительными идентификаторами"
        return "Структурированная таблица с персональными данными"
    if suffix in IMAGE_EXTENSIONS and findings:
        return "Скан / фотография документа, содержащего персональные данные"

    for kw in ("паспорт", "passport"):
        if kw in name_lower:
            return "Скан / копия паспорта"
    for kw in ("снилс", "snils"):
        if kw in name_lower:
            return "Скан / копия СНИЛС"
    for kw in ("водительское", "driver", "license", "vu"):
        if kw in name_lower:
            return "Скан / копия водительского удостоверения"
    if "анкета" in name_lower or "questionnaire" in name_lower:
        return "Анкета / личная форма"

    for key, label in DOC_TYPE_MAP.items():
        if key in findings:
            return label

    if {"full_name", "phone", "email"} <= cats or {"name_light", "phone", "email"} <= cats:
        return "Список физических лиц / контактная база"

    return "Документ с персональными данными, требующий проверки"


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

def compute_risk(path: Path, findings: Dict, text: str, file_size: int) -> Tuple[int, str]:
    if not findings:
        return 0, "NOT_SUSPICIOUS"

    score = 0
    reasons: List[str] = []
    text_lower = (text or "").lower()
    decoded_path = unquote(str(path)).lower().replace("\\", "/")
    decoded_name = unquote(path.name).lower()
    name_lower = unquote(path.stem).lower()
    suffix = path.suffix.lower()
    cats = _categories(findings)
    total = _total_pii(findings)
    text_len = len(text or "")
    high_cats = cats & HIGH_RISK_CATEGORIES
    strong_ids = cats & STRONG_ID_CATEGORIES
    has_critical = bool(cats & {"passport_rf", "snils", "bank_card", "mrz", "driver_license", "medical_data", "biometric", "special_category"})
    has_table_leak_signal = suffix in STRUCTURED_EXTENSIONS and (has_critical or total >= 20 or _structured_column_hits(text))
    is_site_page = SITE_PAGE_RE.match(decoded_name) is not None or (suffix in {".html", ".htm"} and any(k in decoded_path for k in SITE_PATH_KW))
    is_public_name = any(k in decoded_name or k in decoded_path for k in PUBLIC_NAME_KW)
    is_public_text = any(k in text_lower for k in PUBLIC_TEXT_KW)

    # Fast suppression: crawled website pages and obvious public documents are not
    # target leaks unless they also expose critical identifiers. This attacks the
    # largest FP cluster in the current dataset.
    if is_site_page and not has_critical and total < 30:
        return 0, "NOT_SUSPICIOUS"

    # 1. Base category weights, with repeated-count saturation.
    for cat, data in findings.items():
        count = int(data.get("count", 0))
        weight = int(data.get("weight", 0))
        if count <= 0:
            continue
        score += weight
        # Repeated entities are important, but cap to avoid exploding on noisy dates/emails.
        if cat in HIGH_RISK_CATEGORIES:
            score += min(35, max(0, count - 1) * 4)
        elif cat in {"full_name", "name_light", "phone", "email", "address"}:
            score += min(25, max(0, count - 3))

    # 2. Dangerous combinations.
    combo_rules = [
        ({"full_name", "passport_rf"}, 50, "ФИО + паспорт"),
        ({"name_light", "passport_rf"}, 45, "имя + паспорт"),
        ({"full_name", "snils"}, 45, "ФИО + СНИЛС"),
        ({"name_light", "snils"}, 40, "имя + СНИЛС"),
        ({"full_name", "bank_card"}, 50, "ФИО + карта"),
        ({"passport_rf", "address"}, 35, "паспорт + адрес"),
        ({"passport_rf", "dob"}, 30, "паспорт + дата рождения"),
        ({"snils", "inn_personal"}, 35, "СНИЛС + ИНН"),
        ({"phone", "email", "full_name"}, 18, "ФИО + телефон + email"),
        ({"phone", "email", "name_light"}, 15, "имя + телефон + email"),
    ]
    for required, bonus, label in combo_rules:
        if required <= cats:
            score += bonus
            reasons.append(label)

    if len(strong_ids) >= 3:
        score += 55
        reasons.append("3+ чувствительных идентификатора")
    elif len(strong_ids) == 2:
        score += 35
        reasons.append("2 чувствительных идентификатора")
    elif len(strong_ids) == 1:
        score += 10

    # 3. Structured dumps and mass lists.
    col_hits = _structured_column_hits(text) if suffix in STRUCTURED_EXTENSIONS else []
    if suffix in STRUCTURED_EXTENSIONS:
        score += 15
        if col_hits:
            score += min(45, 10 + 7 * len(col_hits))
            reasons.append("PII-like table columns")
        if total >= 20:
            score += 20
            reasons.append("много ПДн в таблице")
        if total >= 80:
            score += 35
            reasons.append("массовая выгрузка ПДн")
        if high_cats and total >= 10:
            score += 25
            reasons.append("таблица с чувствительными идентификаторами")

    # Also mass leaks in non-structured text.
    if total >= 50:
        score += 25
    if total >= 200:
        score += 40

    if _count(findings, "full_name") + _count(findings, "name_light") >= 10:
        score += 20
    if _count(findings, "full_name") + _count(findings, "name_light") >= 50:
        score += 30

    # 4. Filename and content markers.
    suspicious_name_hits = _hits(SUSPICIOUS_NAME_KW, name_lower)
    dump_name_hits = _hits(DUMP_NAME_KW, name_lower)
    if suspicious_name_hits:
        score += 25
        reasons.append(f"подозрительное имя: {suspicious_name_hits[0]}")
    if dump_name_hits:
        score += 20
        reasons.append("имя похоже на дамп/выгрузку")

    suspicious_content_hits = _hits(SUSPICIOUS_CONTENT_KW, text_lower)
    if suspicious_content_hits:
        score += min(50, 12 * len(suspicious_content_hits))
        reasons.append("фразы-маркеры утечки")

    # 5. Image/OCR scans.
    if suffix in IMAGE_EXTENSIONS:
        if total > 0:
            score += 30
            reasons.append("изображение с ПДн")
        if suspicious_name_hits and (total > 0 or text_len < 50):
            score += 20
            reasons.append("изображение с подозрительным именем")
        # OCR on random scanned archives produces noisy names/dates. Keep only if
        # critical identifiers or strong density/combinations are present.
        if suffix in {".tif", ".tiff"} and not has_critical and total < 6:
            score -= 45
            reasons.append("TIFF OCR noise suppression")

    # 6. PII density.
    density = _pii_density(total, text_len)
    if total >= 5 and density >= 4:
        score += 30
        reasons.append("очень высокая плотность ПДн")
    elif total >= 5 and density >= 1.5:
        score += 18
        reasons.append("высокая плотность ПДн")
    elif total >= 10 and text_len < 8_000:
        score += 12

    # 7. Payments/CVV/PIN special handling.
    if "bank_card" in cats and re.search(r"\b(cvv|cvc|pin|пин|секретный код)\b", text_lower):
        score += 45
        reasons.append("карта + CVV/PIN")

    # 8. Conservative penalties, not hard exclusions.
    legit_hits = _hits(LEGITIMATE_CONTENT_KW, text_lower)
    public_hits = _hits(PUBLIC_CONTENT_KW, text_lower)

    # Business context is only a small penalty unless there are no strong IDs and the doc is long.
    if legit_hits:
        if not high_cats and total < 15:
            score -= min(25, 8 * len(legit_hits))
        else:
            score -= min(12, 4 * len(legit_hits))

    if public_hits:
        if not has_critical and total < 30:
            score -= min(55, 18 * len(public_hits))
        else:
            score -= min(18, 6 * len(public_hits))

    # Very strong public/website suppression. Do not suppress genuine database
    # exports or files with critical IDs.
    if (is_public_name or is_public_text) and not has_table_leak_signal:
        if not has_critical:
            if suffix in PUBLIC_DOC_EXT or text_len > 8_000:
                score -= 70
                reasons.append("public document suppression")
            else:
                score -= 40
                reasons.append("public-like file suppression")
        else:
            score -= 15
            reasons.append("public context with critical PII")

    if any(k in decoded_path for k in SITE_PATH_KW) and not has_critical and not has_table_leak_signal:
        score -= 55
        reasons.append("website dump public suppression")

    # Long docs with only light contacts are likely legitimate/public.
    if not high_cats and cats <= LIGHT_CATEGORIES and text_len > 15_000 and total < 20:
        score -= 25
    elif not high_cats and cats <= LIGHT_CATEGORIES and text_len > 5_000 and total < 10:
        score -= 12

    # A single email/phone/date should not be a leak.
    if not high_cats and total <= 2 and not suspicious_name_hits and not suspicious_content_hits:
        score -= 20

    # Final cap: obvious public docs without critical identifiers should not pass
    # MEDIUM even when they contain many public names/contacts.
    if (is_public_name or is_public_text) and not has_critical and not has_table_leak_signal:
        score = min(score, 18)

    score = max(0, int(score))

    if score >= 55:
        return score, "HIGH"
    if score >= 30:
        return score, "MEDIUM"
    return score, "NOT_SUSPICIOUS"


# ---------------------------------------------------------------------------
# Justification and recommendation
# ---------------------------------------------------------------------------

def build_justification(path: Path, findings: Dict, score: int, text: str) -> str:
    text_lower = (text or "").lower()
    decoded_path = unquote(str(path)).lower().replace("\\", "/")
    decoded_name = unquote(path.name).lower()
    name_lower = unquote(path.stem).lower()
    suffix = path.suffix.lower()
    cats = _categories(findings)
    total = _total_pii(findings)
    parts: List[str] = []

    descriptions = [d["description"] for d in findings.values()]
    parts.append(f"Обнаружены категории ПДн: {', '.join(descriptions)}.")

    high = cats & HIGH_RISK_CATEGORIES
    if len(high) >= 2:
        parts.append("Найдены несколько чувствительных идентификаторов одновременно.")
    elif len(high) == 1:
        parts.append(f"Найдена чувствительная категория: {next(iter(high))}.")

    if total >= 50:
        parts.append(f"Большое количество находок ПДн ({total}) — признак выгрузки/дампа.")
    elif total >= 10:
        parts.append(f"Повышенное количество находок ПДн ({total}).")

    if suffix in STRUCTURED_EXTENSIONS:
        hits = _structured_column_hits(text)
        if hits:
            parts.append("Структурированный файл содержит заголовки столбцов, похожие на поля ПДн.")
        else:
            parts.append("Структурированный файл с персональными данными требует проверки как возможная выгрузка.")

    if suffix in IMAGE_EXTENSIONS:
        parts.append("Файл является изображением; при наличии ПДн это похоже на скан/фотокопию документа.")

    for kw in SUSPICIOUS_NAME_KW:
        if kw in name_lower:
            parts.append(f"Имя файла содержит подозрительный маркер «{kw}».")
            break

    sus = _hits(SUSPICIOUS_CONTENT_KW, text_lower)
    if sus:
        parts.append(f"В тексте есть фразы-маркеры: {', '.join(sus[:3])}.")

    if score >= 55:
        parts.append("Итоговый балл превышает порог высокого риска.")
    else:
        parts.append("Файл включён как приоритетный объект ручной проверки.")

    return " ".join(parts)


def build_recommendation(findings: Dict, score: int) -> str:
    cats = _categories(findings)
    if cats & {"medical_data", "biometric", "special_category"}:
        return "Немедленная ручная проверка. Специальные/биометрические/медицинские ПДн требуют явного основания хранения."
    if cats & {"bank_card", "bank_account"}:
        return "Ручная проверка платёжных данных. При отсутствии основания — удалить или перенести в защищённый контур."
    if cats & {"mrz", "passport_rf", "driver_license", "snils", "inn_personal"}:
        return "Ручная проверка идентификаторов. Уточнить основание хранения, срок хранения и владельца бизнес-процесса."
    if score >= 55:
        return "Приоритетная ручная проверка. Высокая вероятность неуместного хранения ПДн."
    return "Ручная проверка. Уточнить назначение файла и минимизировать/обезличить ПДн при отсутствии необходимости хранения."
