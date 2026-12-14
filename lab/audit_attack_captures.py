"""Audit lab attack captures before they are used for model training."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


MIN_SOURCE_IPS = 2
MIN_ROWS = 50


def audit_capture(output: Path) -> dict:
    manifest_path = output / "manifest.json"
    features_path = output / "ton_features_with_times.csv"
    if not manifest_path.is_file():
        raise ValueError(f"Missing manifest: {manifest_path}")
    if not features_path.is_file():
        raise ValueError(f"Missing converted features: {features_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    intent = manifest.get("intent")
    if intent not in {
        "authorised lab XSS validation",
        "authorised lab password validation",
    }:
        raise ValueError("Capture intent is not authorised attack validation")

    with features_path.open(newline="", encoding="utf-8") as source:
        rows = list(csv.DictReader(source))
    source_ips = sorted({
        row["src_ip"]
        for row in rows
        if row.get("src_ip")
    })
    passed = len(rows) >= MIN_ROWS and len(source_ips) >= MIN_SOURCE_IPS
    return {
        "capture": output.name,
        "category": manifest.get("category"),
        "row_count": len(rows),
        "source_ips": source_ips,
        "passed": passed,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", nargs="+", type=Path)
    args = parser.parse_args()
    results = [audit_capture(path) for path in args.captures]
    print(json.dumps(results, indent=2))
    if not all(result["passed"] for result in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
