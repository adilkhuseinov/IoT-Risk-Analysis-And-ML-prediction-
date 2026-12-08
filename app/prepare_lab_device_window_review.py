"""Join one controlled benign lab capture to scan observations for review.

The scan labels remain separate proposals. This exporter never assigns a
combined risk class or treats a few normal requests as full traffic coverage.
"""

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


REVIEW_FIELDS = [
    "observation_id", "source_type", "device_key", "profile_id",
    "window_start_utc", "window_end_utc", "scan_observation_id",
    "exposure_label", "capture_id", "flow_uids", "traffic_ground_truth",
    "traffic_basis", "capture_coverage", "cve_evidence_ids",
    "vulnerability_status", "asset_context", "assessment_scope",
    "combined_risk_level", "label_reason", "review_status", "reviewer",
    "label_date_utc", "scan_date_utc", "scan_age_hours", "scan_age_minutes",
    "scan_observed_services",
]
FLOW_FIELDS = [
    "observation_id", "capture_id", "flow_uid", "start_time_utc",
    "src_ip", "dst_ip", "dst_port", "conn_state",
]


def read_csv(path: Path, required: set[str]) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or required - set(reader.fieldnames):
            raise ValueError(f"Missing required columns in {path}: {sorted(required - set(reader.fieldnames or []))}")
        return list(reader)


def utc(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        raise ValueError(f"Timestamp lacks timezone: {value}")
    return timestamp


def prepare(
    scan_csv: Path,
    profile_csv: Path,
    capture_dir: Path,
    *,
    max_scan_age_minutes: float = 30,
) -> tuple[list[dict], list[dict]]:
    if max_scan_age_minutes <= 0:
        raise ValueError("Maximum scan age must be positive")
    profiles = read_csv(profile_csv, {
        "profile_id", "container_name", "ip_address", "expected_ports", "note",
    })
    by_container = {row["container_name"]: row for row in profiles}
    scans = read_csv(scan_csv, {
        "observation_id", "ip_address", "scan_date", "risk_level",
        "observed_services", "source_type", "target_range",
    })
    by_ip = {row["ip_address"]: row for row in scans}
    manifest = read_csv(capture_dir / "manifest.csv", {"scenario", "intent", "started_utc", "finished_utc"})
    if len(manifest) != 1 or manifest[0]["scenario"] != "broad_https_benign" or manifest[0]["intent"] != "authorized":
        raise ValueError("Expected one authorized broad HTTPS benign manifest")
    start, end = utc(manifest[0]["started_utc"]), utc(manifest[0]["finished_utc"])
    if end < start:
        raise ValueError("Invalid capture interval")
    # Capture manifests use second-resolution shell timestamps. An entire
    # fast lab run can begin and finish in the same second.
    end_exclusive = end + timedelta(seconds=1)
    requests = read_csv(capture_dir / "requests.csv", {"container_name", "ip_address", "request_utc", "method", "path", "http_status"})
    requested = defaultdict(list)
    for request in requests:
        profile = by_container.get(request["container_name"])
        if profile is None or profile["ip_address"] != request["ip_address"]:
            raise ValueError(f"Request profile/IP mismatch: {request}")
        if not start <= utc(request["request_utc"]) < end_exclusive:
            raise ValueError("Request falls outside capture interval")
        if request["method"] != "GET" or request["http_status"] not in {"200", "404"}:
            raise ValueError("Unexpected benign request record")
        requested[request["ip_address"]].append(request)
    if len(requested) < 8 or any(len(rows) != 3 for rows in requested.values()):
        raise ValueError("Expected three recorded HTTPS requests to at least eight profiles")

    features = read_csv(
        capture_dir / "ton_features_with_times.csv",
        {"uid", "start_time_utc", "src_ip", "dst_ip", "dst_port", "conn_state", "ssl_version"},
    )
    flows = defaultdict(list)
    seen_uids = set()
    for flow in features:
        if flow["src_ip"] != "172.28.0.1" or flow["dst_ip"] not in requested:
            continue
        if flow["uid"] in seen_uids:
            raise ValueError(f"Duplicate flow UID: {flow['uid']}")
        seen_uids.add(flow["uid"])
        flow_time = utc(flow["start_time_utc"])
        if not start <= flow_time < end_exclusive:
            raise ValueError(f"Flow falls outside capture interval: {flow['uid']}")
        if flow["dst_port"] != "443" or flow["conn_state"] != "SF" or not flow["ssl_version"].startswith("TLS"):
            raise ValueError(f"Expected successful TLS connection: {flow['uid']}")
        flows[flow["dst_ip"]].append(flow)
    if any(len(flows[ip]) != len(rows) for ip, rows in requested.items()):
        raise ValueError(f"Request/flow counts differ: { {ip: len(flows[ip]) for ip in requested} }")

    capture_id = capture_dir.name
    reviews, flow_links = [], []
    for ip in sorted(requested, key=lambda value: tuple(map(int, value.split(".")))):
        profile = by_container[requested[ip][0]["container_name"]]
        scan = by_ip.get(ip)
        if scan is None:
            raise ValueError(f"No scan observation for {ip}")
        if scan["source_type"] != "simulated" or scan["target_range"] != "172.28.0.0/24":
            raise ValueError(f"Scan source or network mismatch for {ip}")
        expected_ports = set(profile["expected_ports"].split(";"))
        observed_ports = {
            service.strip().split(" ", 1)[0]
            for service in scan["observed_services"].split(";")
            if service.strip()
        }
        if observed_ports != expected_ports:
            raise ValueError(
                f"Open ports for {ip} differ from profile {profile['profile_id']}: "
                f"observed={sorted(observed_ports)}, expected={sorted(expected_ports)}"
            )
        scan_time = utc(scan["scan_date"])
        age_hours = (start - scan_time).total_seconds() / 3600
        if age_hours < 0:
            raise ValueError(f"Scan observation is later than capture for {ip}")
        age_minutes = age_hours * 60
        contemporaneous = age_minutes <= max_scan_age_minutes
        if contemporaneous:
            label_reason = (
                f"Scan completed {age_minutes:.1f} minutes before capture. "
                "Three controlled benign HTTPS requests provide partial traffic "
                "coverage; asset impact and combined risk await human review."
            )
        else:
            label_reason = (
                f"Prior scan is {age_hours:.1f} hours older than the capture; "
                "exposure label is a separate proposal. Three benign TLS requests "
                "provide partial traffic coverage; no combined risk decision."
            )
        observation_id = f"{capture_id}-{profile['profile_id']}"
        device_flows = sorted(flows[ip], key=lambda row: row["start_time_utc"])
        reviews.append({
            "observation_id": observation_id,
            "source_type": "simulated",
            "device_key": profile["profile_id"],
            "profile_id": profile["profile_id"],
            "window_start_utc": (
                scan_time.isoformat() if contemporaneous
                else manifest[0]["started_utc"]
            ),
            "window_end_utc": end_exclusive.isoformat(),
            "scan_observation_id": scan["observation_id"],
            "exposure_label": scan["risk_level"],
            "capture_id": capture_id,
            "flow_uids": ";".join(flow["uid"] for flow in device_flows),
            "traffic_ground_truth": "normal",
            "traffic_basis": "three controlled HTTPS GET requests; requests.csv",
            "capture_coverage": "partial",
            "cve_evidence_ids": "",
            "vulnerability_status": "not_applicable_lab",
            "asset_context": f"isolated Docker bridge; {profile['note']}; impact unknown",
            "assessment_scope": "combined" if contemporaneous else "exposure_only",
            "combined_risk_level": "",
            "label_reason": label_reason,
            "review_status": "draft",
            "reviewer": "",
            "label_date_utc": "",
            "scan_date_utc": scan["scan_date"],
            "scan_age_hours": f"{age_hours:.2f}",
            "scan_age_minutes": f"{age_minutes:.2f}",
            "scan_observed_services": scan["observed_services"],
        })
        for flow in device_flows:
            flow_links.append({
                "observation_id": observation_id,
                "capture_id": capture_id,
                "flow_uid": flow["uid"],
                "start_time_utc": flow["start_time_utc"],
                "src_ip": flow["src_ip"],
                "dst_ip": flow["dst_ip"],
                "dst_port": flow["dst_port"],
                "conn_state": flow["conn_state"],
            })
    return reviews, flow_links


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-csv", type=Path, required=True)
    parser.add_argument("--profiles", type=Path, required=True)
    parser.add_argument("--capture-dir", type=Path, required=True)
    parser.add_argument("--max-scan-age-minutes", type=float, default=30)
    parser.add_argument("--review-output", type=Path, required=True)
    parser.add_argument("--flows-output", type=Path, required=True)
    args = parser.parse_args()
    for path in (args.review_output, args.flows_output):
        if path.exists():
            raise FileExistsError(path)
    reviews, flows = prepare(
        args.scan_csv, args.profiles, args.capture_dir,
        max_scan_age_minutes=args.max_scan_age_minutes,
    )
    for path, fields, rows in (
        (args.review_output, REVIEW_FIELDS, reviews),
        (args.flows_output, FLOW_FIELDS, flows),
    ):
        with path.open("x", newline="", encoding="utf-8") as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
    print(f"Saved {len(reviews)} draft device reviews and {len(flows)} linked flows")


if __name__ == "__main__":
    main()
