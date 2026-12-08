"""Check a dual-source Docker capture against its scripted ground truth."""

import argparse
import csv
import json
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from app.audit_additional_datasets import sha256
from app.recon_window_features import extract_windows


SOURCES = {
    "172.28.0.241": ("benign_http", "normal", "benign_requests.csv"),
    "172.28.0.240": ("recon_probe", "controlled_recon", "recon_probes.csv"),
}


def rows(path: Path, required: set[str]) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or required - set(reader.fieldnames):
            raise ValueError(f"{path}: missing required fields")
        return list(reader)


def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError(f"Timestamp lacks timezone: {value}")
    return parsed


def summarize(capture_dir: Path) -> dict:
    manifest_path = capture_dir / "manifest.csv"
    features_path = capture_dir / "ton_features_with_times.csv"
    manifest = rows(manifest_path, {
        "scenario", "source_role", "source_ip", "intent", "started_utc",
        "finished_utc", "targets",
    })
    if len(manifest) != 2 or {r["source_ip"] for r in manifest} != set(SOURCES):
        raise ValueError("Expected one manifest row per fixed lab source")
    by_source = {r["source_ip"]: r for r in manifest}
    features = rows(features_path, {
        "uid", "start_time_utc", "src_ip", "dst_ip", "dst_port",
        "proto", "service", "conn_state", "http_status_code",
    })
    if len({flow["uid"] for flow in features}) != len(features):
        raise ValueError("Duplicate Zeek flow UID")
    if {flow["src_ip"] for flow in features} != set(SOURCES):
        raise ValueError("Unexpected or missing connection source")

    source_reports = []
    for source_ip, (scenario, intent, operation_file) in SOURCES.items():
        source_manifest = by_source[source_ip]
        if source_manifest["scenario"] != scenario or source_manifest["intent"] != intent:
            raise ValueError(f"Manifest role mismatch for {source_ip}")
        start = timestamp(source_manifest["started_utc"])
        end = timestamp(source_manifest["finished_utc"]) + timedelta(seconds=1)
        if start >= end:
            raise ValueError("Invalid capture interval")
        operation_path = capture_dir / operation_file
        operation_time_field = "request_utc" if scenario == "benign_http" else "probe_utc"
        operations = rows(operation_path, {
            "source_ip", "target_ip", "target_port", "exit_code",
            operation_time_field,
        })
        source_flows = [flow for flow in features if flow["src_ip"] == source_ip]
        expected = Counter((r["target_ip"], r["target_port"]) for r in operations)
        observed = Counter((r["dst_ip"], r["dst_port"]) for r in source_flows)
        if expected != observed:
            raise ValueError(f"Operation/flow target-port counts differ for {source_ip}")
        if {r["source_ip"] for r in operations} != {source_ip}:
            raise ValueError(f"Operation source mismatch for {source_ip}")
        if any(not start <= timestamp(r[operation_time_field]) < end for r in operations):
            raise ValueError(f"Operation outside manifest interval for {source_ip}")
        if {r["target_ip"] for r in operations} != set(source_manifest["targets"].split(";")):
            raise ValueError(f"Operation targets differ from manifest for {source_ip}")
        if any(not start <= timestamp(flow["start_time_utc"]) < end for flow in source_flows):
            raise ValueError(f"Flow outside manifest interval for {source_ip}")
        if any(flow["proto"] != "tcp" for flow in source_flows):
            raise ValueError("This capture expects TCP only")
        if scenario == "benign_http":
            if len(operations) != 18 or any(r["exit_code"] != "0" for r in operations):
                raise ValueError("Expected 18 successful benign HTTP requests")
            if expected != Counter({
                ("172.28.0.90", "80"): 6,
                ("172.28.0.150", "8080"): 6,
                ("172.28.0.180", "80"): 6,
            }):
                raise ValueError("Unexpected benign service selection")
            if any(
                flow["service"] != "http"
                or flow["http_status_code"] != "200"
                or flow["conn_state"] != "SF"
                for flow in source_flows
            ):
                raise ValueError("Benign flow did not match a successful HTTP request")
        else:
            if len(operations) != 21 or len(expected) != 21:
                raise ValueError("Expected 21 distinct controlled port probes")
            if set(expected) != {
                (target, str(port))
                for target in ("172.28.0.80", "172.28.0.110", "172.28.0.130")
                for port in (21, 22, 23, 80, 443, 8080, 8443)
            }:
                raise ValueError("Unexpected controlled probe target/port selection")

        windows = extract_windows(
            features_path, source_ip=source_ip, target_network="172.28.0.0/24",
        )
        source_reports.append({
            "source_ip": source_ip,
            "source_role": source_manifest["source_role"],
            "scenario_ground_truth": scenario,
            "intent": intent,
            "operation_file": operation_path.relative_to(capture_dir).as_posix(),
            "operation_sha256": sha256(operation_path),
            "operation_count": len(operations),
            "flow_count": len(source_flows),
            "target_count": len({r["dst_ip"] for r in source_flows}),
            "connection_states": dict(sorted(Counter(r["conn_state"] for r in source_flows).items())),
            "scan_like_windows": sum(w["scan_like_pattern"] != "none" for w in windows),
            "windows": windows,
        })

    return {
        "capture_id": capture_dir.name,
        "capture_file": (capture_dir / "capture.pcap").as_posix(),
        "capture_sha256": sha256(capture_dir / "capture.pcap"),
        "feature_file": features_path.as_posix(),
        "feature_sha256": sha256(features_path),
        "manifest_sha256": sha256(manifest_path),
        "sources": source_reports,
        "interpretation": (
            "Both clients and targets were simulated on one isolated Docker "
            "bridge. Source role and scripted actions supply scenario ground "
            "truth; a scan-like window alone does not establish malicious "
            "intent, device compromise, or low/medium/high device risk. "
            "Selected ports and short traffic windows provide partial coverage."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    report = summarize(args.capture_dir)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    for source in report["sources"]:
        print(
            f"{source['source_ip']} {source['scenario_ground_truth']}: "
            f"{source['flow_count']} flows, "
            f"{source['scan_like_windows']}/{len(source['windows'])} scan-like windows"
        )


if __name__ == "__main__":
    main()
