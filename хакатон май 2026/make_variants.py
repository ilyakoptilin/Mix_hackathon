#!/usr/bin/env python3
"""Generate objective submission variants from a pdn_report_*.json.

The variants are produced by the same reusable bucket/quota rules as the main
reporter. No previous validation paths are embedded here.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from pdn.reporter import build_submission_variants


def main() -> None:
    parser = argparse.ArgumentParser(description="Build objective submission variants from JSON report")
    parser.add_argument("json_report", help="Path to pdn_report_*.json")
    parser.add_argument("scan_root", help="Path to share directory used during scan")
    parser.add_argument("--output", default="variants", help="Output directory")
    args = parser.parse_args()

    report_path = Path(args.json_report)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    results = data.get("files", [])

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    variants = build_submission_variants(results, args.scan_root)
    for name, lines in variants.items():
        out = out_dir / f"{name}_{ts}.txt"
        out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        print(f"{name:36s} {len(lines):4d} -> {out}")

    print("\nRecommended check order:")
    print("1) submission_objective_top70")
    print("2) submission_objective_top50")
    print("3) submission_objective_no_archive_scans")
    print("4) submission_objective_top90")


if __name__ == "__main__":
    main()
