"""Compare documented benign web and authorised scan lab windows.

Three or more distinct destination ports on one target is a scan-like
indicator for this small controlled example. It does not establish intent.
"""

import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


REQUIRED = {"uid", "start_time_utc", "src_ip", "dst_ip", "dst_port", "conn_state"}


def load_window(path: Path, targets: set[str]) -> dict[str, dict]:
    grouped = defaultdict(list)
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or REQUIRED - set(reader.fieldnames):
            raise ValueError(f"{path} lacks required Zeek traceability columns")
        for row in reader:
            if row["dst_ip"] in targets:
                if not row["start_time_utc"]:
                    raise ValueError(f"{path} has a flow without a start time")
                datetime.fromisoformat(row["start_time_utc"])
                grouped[row["dst_ip"]].append(row)

    if set(grouped) != targets:
        raise ValueError(f"{path}: missing target flows: {sorted(targets - set(grouped))}")
    result = {}
    for target, flows in sorted(grouped.items()):
        ports = sorted({int(flow["dst_port"]) for flow in flows})
        times = sorted(flow["start_time_utc"] for flow in flows)
        result[target] = {
            "flows": len(flows),
            "source_ips": sorted({flow["src_ip"] for flow in flows}),
            "destination_ports": ports,
            "distinct_port_count": len(ports),
            "connection_states": dict(sorted(Counter(
                flow["conn_state"] for flow in flows
            ).items())),
            "first_flow_utc": times[0],
            "last_flow_utc": times[-1],
            "scan_like_at_three_ports": len(ports) >= 3,
        }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benign-features", type=Path, required=True)
    parser.add_argument("--scan-features", type=Path, required=True)
    parser.add_argument("--targets", nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    targets = set(args.targets)
    if not targets or len(targets) != len(args.targets):
        raise ValueError("Target IPs must be unique")

    benign = load_window(args.benign_features, targets)
    scan = load_window(args.scan_features, targets)
    report = {
        "benign_file": str(args.benign_features),
        "scan_file": str(args.scan_features),
        "scenario_labels": {
            "benign": "documented benign web requests",
            "scan": "authorised Nmap SYN scan",
        },
        "threshold_distinct_ports": 3,
        "benign_by_target": benign,
        "scan_by_target": scan,
        "benign_scan_like_targets": sum(
            row["scan_like_at_three_ports"] for row in benign.values()
        ),
        "scan_scan_like_targets": sum(
            row["scan_like_at_three_ports"] for row in scan.values()
        ),
        "interpretation": (
            "A six-target-window smoke comparison of connection patterns. "
            "The Nmap scan was authorised. Port diversity detects scan-like "
            "activity here but cannot determine malicious intent or general "
            "detection accuracy."
        ),
    }
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(f"Benign scan-like targets: {report['benign_scan_like_targets']}/{len(targets)}")
    print(f"Nmap scan-like targets: {report['scan_scan_like_targets']}/{len(targets)}")
    for target in sorted(targets):
        print(
            f"{target}: benign ports={benign[target]['destination_ports']}, "
            f"Nmap ports={scan[target]['destination_ports']}"
        )
    print(f"Report: {args.output}")


if __name__ == "__main__":
    main()
