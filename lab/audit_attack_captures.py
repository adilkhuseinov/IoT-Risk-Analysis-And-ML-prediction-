"""Audit controlled attack-probe captures as validation-only evidence."""

from __future__ import annotations

import argparse
import csv
import json
import hashlib
import re
from pathlib import Path


MIN_SOURCE_IPS = 2
MIN_ROWS = 50


def read_json_log(path: Path) -> list[dict]:
    if not path.is_file():
        raise ValueError(f"Missing Zeek protocol log: {path}")
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
               if line.strip()]
    if not all(isinstance(row, dict) and isinstance(row.get("uid"), str)
               for row in records):
        raise ValueError(f"Malformed Zeek protocol log: {path}")
    return records


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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

    category = manifest.get("category")
    if category not in {"xss", "password"}:
        raise ValueError("Unexpected attack validation category")
    pcap = output / "capture.pcap"
    if not pcap.is_file() or pcap.stat().st_size <= 24:
        raise ValueError("Missing or empty capture PCAP")
    if sha256(pcap) != manifest.get("pcap_sha256"):
        raise ValueError("Capture PCAP hash mismatch")
    drop_match = re.search(r"(\d+) packets dropped by kernel", manifest.get("tcpdump_stderr", ""))
    if drop_match is None or int(drop_match.group(1)) != 0:
        raise ValueError("Capture packet-drop count is missing or nonzero")
    connections = read_json_log(output / "zeek/conn.log")
    protocol_name = "http" if category == "xss" else "ssh"
    protocol = read_json_log(output / f"zeek/{protocol_name}.log")
    conn_by_uid = {row["uid"]: row for row in connections}
    if len(conn_by_uid) != len(connections):
        raise ValueError("Duplicate Zeek connection UID")
    protocol_uids = {row["uid"] for row in protocol}
    if len(protocol_uids) != len(protocol) or not protocol_uids <= set(conn_by_uid):
        raise ValueError("Protocol log UIDs are duplicate or absent from conn.log")

    with features_path.open(newline="", encoding="utf-8") as source:
        rows = list(csv.DictReader(source))
    if {row.get("uid") for row in rows} != set(conn_by_uid) or len(rows) != len(connections):
        raise ValueError("Converted features do not match Zeek connections")
    source_ips = sorted({
        row["src_ip"]
        for row in rows
        if row.get("src_ip")
    })
    targets = set(manifest.get("target_ips", []))
    sources = set(manifest.get("source_ips", []))
    expected_pairs = {(source, target) for source in sources for target in targets}
    observed_pairs = {(row.get("id.orig_h"), row.get("id.resp_h")) for row in protocol}
    pairs_match = observed_pairs == expected_pairs
    protocol_match = all(row.get("id.orig_h") in sources and row.get("id.resp_h") in targets
                         and row.get("uid") in conn_by_uid for row in protocol)
    if category == "xss":
        protocol_match = protocol_match and all(
            row.get("method") == "GET" and row.get("status_code") == 200
            and any(marker in row.get("uri", "") for marker in ("<script>", "<img", "<svg"))
            for row in protocol)
    else:
        protocol_match = protocol_match and all(
            row.get("auth_success") is False and row.get("auth_attempts", 0) >= 1
            for row in protocol)
    operations = manifest.get("operations", [])
    passed = (len(rows) >= MIN_ROWS and len(source_ips) >= MIN_SOURCE_IPS
              and set(source_ips) == sources and pairs_match and protocol_match
              and len(protocol) == len(operations) == len(rows))
    return {
        "capture": output.name,
        "category": category,
        "row_count": len(rows),
        "protocol_row_count": len(protocol),
        "source_ips": source_ips,
        "source_target_pairs": sorted([list(pair) for pair in observed_pairs]),
        "all_protocol_outcomes_valid": protocol_match,
        "packet_drops": int(drop_match.group(1)),
        "pcap_sha256": manifest["pcap_sha256"],
        "use": "validation_only",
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
