#!/usr/bin/env python3
"""CLI entry point for PDN Scanner."""

from __future__ import annotations

import argparse
import csv
import logging
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).parent))

from pdn.extractor import SUPPORTED_EXTENSIONS, extract_text, is_supported
from pdn.detector import detect_pii, pii_summary
from pdn.classifier import compute_risk, infer_doc_type, build_justification, build_recommendation
from pdn.reporter import write_all_reports

logging.basicConfig(format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S", level=logging.INFO)
logger = logging.getLogger(__name__)

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".gif"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".idea", ".vscode", "__MACOSX"}


def _counts_str(findings: Dict) -> str:
    return "; ".join(f"{d['description']}: {d['count']}" for d in findings.values())


def _process_file(args: Tuple[str, int, bool, bool]) -> Tuple[Optional[Dict], Optional[Dict]]:
    """
    Process one file in a worker.
    Returns: (reported_result_or_None, full_log_record_or_None)
    """
    file_path_str, threshold, skip_ocr, keep_full_log = args
    path = Path(file_path_str)

    if skip_ocr and path.suffix.lower() in IMAGE_EXTENSIONS:
        return None, None

    try:
        file_size = path.stat().st_size
        text, error = extract_text(path)
        if error and not text:
            if keep_full_log:
                return None, {
                    "path": str(path), "status": "extract_error", "error": error,
                    "risk_score": 0, "risk_level": "NOT_SUSPICIOUS",
                }
            return None, None

        findings = detect_pii(text)
        if not findings:
            if keep_full_log:
                return None, {
                    "path": str(path), "status": "no_pii", "error": error or "",
                    "risk_score": 0, "risk_level": "NOT_SUSPICIOUS",
                }
            return None, None

        score, risk_level = compute_risk(path, findings, text, file_size)
        categories, _ = pii_summary(findings)
        base_record = {
            "path": str(path),
            "file_format": path.suffix.lower().lstrip(".").upper(),
            "pii_categories": "; ".join(categories),
            "pii_counts": _counts_str(findings),
            "risk_level": risk_level,
            "risk_score": score,
            "extraction_error": error or "",
        }

        full_record = dict(base_record, status="pii_found") if keep_full_log else None

        if score < threshold or risk_level == "NOT_SUSPICIOUS":
            return None, full_record

        doc_type = infer_doc_type(path, findings, text[:3000])
        result = dict(
            base_record,
            document_type=doc_type,
            justification=build_justification(path, findings, score, text),
            recommendation=build_recommendation(findings, score),
        )
        return result, full_record

    except Exception as exc:
        logger.debug("Error processing %s: %s", path, exc)
        if keep_full_log:
            return None, {
                "path": str(path), "status": "worker_error", "error": f"{type(exc).__name__}: {exc}",
                "risk_score": 0, "risk_level": "NOT_SUSPICIOUS",
            }
        return None, None


def collect_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS]
        for fname in filenames:
            if fname.startswith("."):
                continue
            p = Path(dirpath) / fname
            if is_supported(p):
                files.append(p)
    return files


def _write_full_log(records: List[Dict], output_dir: Path) -> None:
    if not records:
        return
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"full_scan_log_{time.strftime('%Y%m%d_%H%M%S')}.csv"
    fieldnames = sorted({k for r in records for k in r.keys()})
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, quoting=csv.QUOTE_ALL)
        writer.writeheader()
        writer.writerows(records)
    logger.info("Full technical log saved: %s", path)


def run_scan(
    root: Path,
    output_dir: Path,
    workers: int,
    threshold: int,
    skip_ocr: bool,
    full_log: bool,
    max_results: int,
) -> None:
    start = time.time()
    logger.info("📂 Scanning: %s", root)
    logger.info("   Supported extensions: %s", ", ".join(sorted(SUPPORTED_EXTENSIONS)))
    logger.info("   Threshold: %s | Workers: %s | OCR: %s", threshold, workers, "off" if skip_ocr else "on")

    files = collect_files(root)
    total = len(files)
    logger.info("   Found %s files to analyse", total)
    if total == 0:
        logger.warning("No supported files found. Check the path and try again.")
        return

    results: List[Dict] = []
    full_records: List[Dict] = []
    tasks = [(str(f), threshold, skip_ocr, full_log) for f in files]

    done = 0
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_process_file, task): task[0] for task in tasks}
        for future in as_completed(futures):
            done += 1
            if done % 100 == 0 or done == total:
                elapsed = time.time() - start
                rate = done / elapsed if elapsed > 0 else 0
                eta = (total - done) / rate if rate > 0 else 0
                logger.info(
                    "   Progress: %s/%s (%s%%) | %.1f f/s | ETA %.0fs | Reported: %s",
                    done, total, 100 * done // total, rate, eta, len(results),
                )
            try:
                result, full_record = future.result(timeout=180)
                if result:
                    results.append(result)
                if full_record:
                    full_records.append(full_record)
            except Exception as exc:
                logger.debug("Worker error: %s: %s", futures[future], exc)

    rank = {"HIGH": 2, "MEDIUM": 1, "NOT_SUSPICIOUS": 0}
    results.sort(key=lambda r: (-rank.get(r["risk_level"], 0), -int(r["risk_score"]), r["path"]))

    if max_results and max_results > 0:
        before = len(results)
        results = results[:max_results]
        logger.info("   Applied --max-results: kept %s of %s reported files", len(results), before)

    elapsed = time.time() - start
    logger.info(
        "\n✅ Scan complete in %.1fs | Scanned: %s | Reported: %s (HIGH: %s, MEDIUM: %s)",
        elapsed,
        total,
        len(results),
        sum(1 for r in results if r["risk_level"] == "HIGH"),
        sum(1 for r in results if r["risk_level"] == "MEDIUM"),
    )

    if full_log:
        _write_full_log(full_records, output_dir)

    if not results:
        logger.info("No suspicious files found above threshold. Try --threshold 20 for recall-oriented search.")
        return

    write_all_reports(results, output_dir, str(root), total_scanned=total)


def main() -> None:
    parser = argparse.ArgumentParser(description="PDN Scanner — detect high-probability personal data leaks")
    parser.add_argument("root", help="Root directory to scan")
    parser.add_argument("--output", default="./reports", help="Output directory for reports")
    parser.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 1), help="Parallel worker processes")
    parser.add_argument("--threshold", type=int, default=30, help="Minimum risk score to include in report (default: 30)")
    parser.add_argument("--max-results", type=int, default=0, help="Keep only top N results in reports/submission; 0 = no limit")
    parser.add_argument("--no-ocr", action="store_true", help="Skip OCR on images")
    parser.add_argument("--full-log", action="store_true", help="Save full technical scan log")
    parser.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING"], help="Logging verbosity")
    args = parser.parse_args()

    logging.getLogger().setLevel(getattr(logging, args.log_level))

    root = Path(args.root).resolve()
    if not root.exists():
        logger.error("Path does not exist: %s", root)
        sys.exit(1)
    if not root.is_dir():
        logger.error("Not a directory: %s", root)
        sys.exit(1)

    workers = max(1, int(args.workers))
    run_scan(
        root=root,
        output_dir=Path(args.output).resolve(),
        workers=workers,
        threshold=int(args.threshold),
        skip_ocr=bool(args.no_ocr),
        full_log=bool(args.full_log),
        max_results=int(args.max_results),
    )


if __name__ == "__main__":
    main()
