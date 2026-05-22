#!/usr/bin/env python3
"""Create an objective hackathon submission from an existing pdn_report_*.json."""

from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from pdn.reporter import build_submission_variants, filter_clean_submission


def main() -> None:
    parser = argparse.ArgumentParser(description="Build clean hackathon submission from JSON report")
    parser.add_argument("json_report", help="Path to pdn_report_*.json")
    parser.add_argument("scan_root", help="Path to share directory used during scan")
    parser.add_argument("--output", default=".", help="Output directory")
    parser.add_argument("--limit", type=int, default=70, help="Maximum number of paths for objective clean variant")
    parser.add_argument(
        "--variant",
        default="objective_clean",
        choices=["objective_clean", "submission_objective_top50", "submission_objective_top70", "submission_objective_top90", "submission_objective_no_archive_scans"],
        help="Which objective strategy to write",
    )
    args = parser.parse_args()

    report_path = Path(args.json_report)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    results = data.get("files", [])

    if args.variant == "objective_clean":
        lines = filter_clean_submission(results, args.scan_root, max_clean=args.limit)
    else:
        lines = build_submission_variants(results, args.scan_root)[args.variant]

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{args.variant}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    print(f"input candidates: {len(results)}")
    print(f"variant: {args.variant}")
    print(f"submission paths: {len(lines)}")
    print(f"written: {out_path}")


if __name__ == "__main__":
    main()
