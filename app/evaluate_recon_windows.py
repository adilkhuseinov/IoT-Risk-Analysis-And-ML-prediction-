"""Evaluate fixed window indicators on documented benign and scan captures."""

import argparse
import json
from pathlib import Path

from app.audit_additional_datasets import sha256
from app.recon_window_features import (
    MIN_FAILED_FRACTION,
    MIN_PORTS_PER_TARGET,
    MIN_TARGETS_PER_PORT,
    WINDOW_SECONDS,
    extract_windows,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--capture", nargs=4, action="append", metavar=("ID", "PHASE", "SCENARIO", "CSV"),
        required=True,
        help="PHASE is baseline or validation; SCENARIO is benign or authorized_recon",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)

    names = set()
    captures = []
    for name, phase, scenario, filename in args.capture:
        if name in names:
            raise ValueError(f"Duplicate capture ID: {name}")
        names.add(name)
        if phase not in {"baseline", "validation"}:
            raise ValueError(f"Unknown phase: {phase}")
        if scenario not in {"benign", "authorized_recon"}:
            raise ValueError(f"Unknown scenario: {scenario}")
        path = Path(filename)
        windows = extract_windows(
            path, source_ip="172.28.0.1", target_network="172.28.0.0/24",
        )
        if not windows:
            raise ValueError(f"No lab source windows in {path}")
        marked = sum(window["scan_like_pattern"] != "none" for window in windows)
        captures.append({
            "capture_id": name,
            "phase": phase,
            "scenario_ground_truth": scenario,
            "source_file": filename,
            "source_sha256": sha256(path),
            "window_count": len(windows),
            "scan_like_windows": marked,
            "windows": windows,
        })

    if {capture["phase"] for capture in captures} != {"baseline", "validation"}:
        raise ValueError("Both baseline and validation captures are required")
    report = {
        "task": "lab recon pattern smoke validation",
        "thresholds_set_before_validation": {
            "window_seconds": WINDOW_SECONDS,
            "minimum_failed_fraction": MIN_FAILED_FRACTION,
            "minimum_ports_per_target": MIN_PORTS_PER_TARGET,
            "minimum_targets_per_port": MIN_TARGETS_PER_PORT,
        },
        "captures": captures,
        "interpretation": (
            "These windows are from one isolated Docker network. The thresholds "
            "were fixed before the fresh captures using the earlier benign "
            "and multi-port comparison and the planned lab target count. They "
            "were not learned or validated on independent real devices. A scan-like pattern does "
            "not establish malicious intent or a device risk level."
        ),
    }
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    for capture in captures:
        print(
            f"{capture['capture_id']}: {capture['scan_like_windows']}/"
            f"{capture['window_count']} scan-like windows"
        )
    print(f"Saved {args.output}")


if __name__ == "__main__":
    main()
