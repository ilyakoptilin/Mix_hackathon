"""
Text extraction module for PDN Scanner.

Handles structured and unstructured files. The module is deliberately tolerant:
failed extraction returns an empty string plus an error instead of stopping the
whole scan.
"""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

MAX_TEXT_CHARS = 800_000
MAX_SAMPLE_ROWS = 20_000
CSV_CHUNK = 10_000


def _safe(func):
    def wrapper(path: Path) -> Tuple[str, Optional[str]]:
        try:
            text = func(path) or ""
            return text[:MAX_TEXT_CHARS], None
        except Exception as exc:
            return "", f"{type(exc).__name__}: {exc}"
    return wrapper


def _read_text_any_encoding(path: Path) -> str:
    for enc in ("utf-8", "utf-8-sig", "cp1251", "latin-1"):
        try:
            return path.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue
    return path.read_text(errors="replace")


@_safe
def _extract_txt(path: Path) -> str:
    return _read_text_any_encoding(path)


@_safe
def _extract_csv(path: Path) -> str:
    import pandas as pd

    parts = [f"[FILE_NAME] {path.name}"]
    total = 0
    # sep=None lets pandas infer comma/semicolon/tab; python engine is slower but better for mixed datasets.
    reader = pd.read_csv(
        path,
        chunksize=CSV_CHUNK,
        sep=None,
        engine="python",
        on_bad_lines="skip",
        encoding_errors="replace",
        dtype=str,
    )
    for chunk in reader:
        if total == 0:
            parts.append("[COLUMNS] " + " | ".join(map(str, chunk.columns)))
        parts.append(chunk.head(max(0, MAX_SAMPLE_ROWS - total)).to_string(index=False))
        total += len(chunk)
        if total >= MAX_SAMPLE_ROWS or sum(len(p) for p in parts) >= MAX_TEXT_CHARS:
            break
    parts.append(f"[SAMPLED_ROWS] {min(total, MAX_SAMPLE_ROWS)}")
    return "\n".join(parts)


@_safe
def _extract_json(path: Path) -> str:
    text = _read_text_any_encoding(path)
    try:
        data = json.loads(text)
        return f"[FILE_NAME] {path.name}\n" + json.dumps(data, ensure_ascii=False, indent=1)
    except Exception:
        return f"[FILE_NAME] {path.name}\n" + text


@_safe
def _extract_parquet(path: Path) -> str:
    import pandas as pd
    df = pd.read_parquet(path)
    sample = df.head(MAX_SAMPLE_ROWS)
    return "\n".join([
        f"[FILE_NAME] {path.name}",
        "[COLUMNS] " + " | ".join(map(str, sample.columns)),
        sample.to_string(index=False),
        f"[SAMPLED_ROWS] {len(sample)}",
    ])


@_safe
def _extract_pdf(path: Path) -> str:
    parts = [f"[FILE_NAME] {path.name}"]
    try:
        import pdfplumber
        with pdfplumber.open(str(path)) as pdf:
            for page in pdf.pages:
                t = page.extract_text(x_tolerance=1, y_tolerance=3)
                if t:
                    parts.append(t)
                if sum(len(p) for p in parts) >= MAX_TEXT_CHARS:
                    break
        if len(parts) > 1:
            return "\n".join(parts)
    except Exception as exc:
        logger.debug("pdfplumber failed for %s: %s", path, exc)

    try:
        import fitz  # PyMuPDF
        doc = fitz.open(str(path))
        for page in doc:
            parts.append(page.get_text())
            if sum(len(p) for p in parts) >= MAX_TEXT_CHARS:
                break
        doc.close()
    except Exception as exc:
        logger.debug("PyMuPDF failed for %s: %s", path, exc)
    return "\n".join(parts)


@_safe
def _extract_docx(path: Path) -> str:
    from docx import Document
    doc = Document(str(path))
    parts = [f"[FILE_NAME] {path.name}"]
    parts.extend(p.text for p in doc.paragraphs if p.text.strip())
    for table in doc.tables:
        for row in table.rows:
            vals = [c.text.strip() for c in row.cells]
            if any(vals):
                parts.append(" | ".join(vals))
    return "\n".join(parts)


@_safe
def _extract_doc_rtf(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".doc":
        commands = [["antiword", str(path)], ["catdoc", str(path)]]
    else:
        commands = [["unrtf", "--text", str(path)]]

    for cmd in commands:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=45, errors="replace")
            if result.returncode == 0 and result.stdout.strip():
                return f"[FILE_NAME] {path.name}\n" + result.stdout
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue

    try:
        import textract
        return f"[FILE_NAME] {path.name}\n" + textract.process(str(path)).decode("utf-8", errors="replace")
    except Exception:
        return f"[FILE_NAME] {path.name}\n"


@_safe
def _extract_xls(path: Path) -> str:
    import pandas as pd
    sheets = pd.read_excel(str(path), sheet_name=None, nrows=MAX_SAMPLE_ROWS, dtype=str)
    parts = [f"[FILE_NAME] {path.name}"]
    for name, df in sheets.items():
        parts.append(f"[SHEET] {name}")
        parts.append("[COLUMNS] " + " | ".join(map(str, df.columns)))
        parts.append(df.to_string(index=False))
        if sum(len(p) for p in parts) >= MAX_TEXT_CHARS:
            break
    return "\n".join(parts)


@_safe
def _extract_html(path: Path) -> str:
    from bs4 import BeautifulSoup
    html = _read_text_any_encoding(path)
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    return f"[FILE_NAME] {path.name}\n[TITLE] {title}\n" + soup.get_text(separator=" ", strip=True)


@_safe
def _extract_image_ocr(path: Path) -> str:
    try:
        import pytesseract
        from PIL import Image, ImageOps
        img = Image.open(str(path))
        if img.mode not in ("RGB", "L"):
            img = img.convert("RGB")
        # Mild preprocessing helps scans/screenshots without adding heavy dependencies.
        gray = ImageOps.grayscale(img)
        text = pytesseract.image_to_string(gray, lang="rus+eng", config="--psm 6")
        if len(text.strip()) < 20:
            text = pytesseract.image_to_string(gray, lang="rus+eng", config="--psm 11")
        return f"[FILE_NAME] {path.name}\n" + text
    except Exception as exc:
        logger.debug("OCR failed for %s: %s", path, exc)
        return f"[FILE_NAME] {path.name}\n"


@_safe
def _extract_video_meta(path: Path) -> str:
    try:
        result = subprocess.run(
            ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", str(path)],
            capture_output=True,
            text=True,
            timeout=20,
            errors="replace",
        )
        if result.returncode == 0:
            return f"[FILE_NAME] {path.name}\n" + result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return f"[FILE_NAME] {path.name}\n"


EXTRACTORS = {
    ".txt": _extract_txt,
    ".log": _extract_txt,
    ".csv": _extract_csv,
    ".tsv": _extract_csv,
    ".json": _extract_json,
    ".jsonl": _extract_txt,
    ".parquet": _extract_parquet,
    ".pdf": _extract_pdf,
    ".docx": _extract_docx,
    ".doc": _extract_doc_rtf,
    ".rtf": _extract_doc_rtf,
    ".xls": _extract_xls,
    ".xlsx": _extract_xls,
    ".htm": _extract_html,
    ".html": _extract_html,
    ".jpg": _extract_image_ocr,
    ".jpeg": _extract_image_ocr,
    ".png": _extract_image_ocr,
    ".tif": _extract_image_ocr,
    ".tiff": _extract_image_ocr,
    ".gif": _extract_image_ocr,
    ".mp4": _extract_video_meta,
}

SUPPORTED_EXTENSIONS = set(EXTRACTORS.keys())


def extract_text(path: Path) -> Tuple[str, Optional[str]]:
    extractor = EXTRACTORS.get(path.suffix.lower())
    if extractor is None:
        return "", f"Unsupported extension: {path.suffix.lower()}"
    return extractor(path)


def is_supported(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS
