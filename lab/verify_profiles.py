"""Verify new Docker profiles against an Nmap XML scan and export inventory."""

import csv
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.features import extract_features  # noqa: E402
from app.nmap_parser import parse_nmap_xml  # noqa: E402


LAB_DIR = Path(__file__).resolve().parent
XML_PATH = PROJECT_ROOT / "lab-scans" / "stage1-profiles-2026-12-06.xml"
OUTPUT_PATH = PROJECT_ROOT / "lab-scans" / "stage1-new-profiles.csv"
SERVICE_BY_PORT = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "https",
    8080: "http",
    8443: "https",
}
FEATURE_COLUMNS = (
    "open_port_count",
    "service_count",
    "has_telnet",
    "has_ftp",
    "has_http",
    "has_https",
    "has_remote_admin",
    "insecure_service_count",
    "unknown_service_count",
)


def main() -> None:
    devices = {device["ip_address"]: device for device in parse_nmap_xml(XML_PATH)}
    with (LAB_DIR / "profiles.csv").open(newline="", encoding="utf-8") as source:
        profiles = list(csv.DictReader(source))

    rows = []
    signatures = set()
    for profile in profiles:
        ip_address = profile["ip_address"]
        if ip_address not in devices:
            continue

        device = devices[ip_address]
        observed = {
            service["port"]: service["service_name"]
            for service in device["services"]
        }
        expected = {
            int(item.split("/")[0]): SERVICE_BY_PORT[int(item.split("/")[0])]
            for item in profile["expected_ports"].split(";")
        }
        if observed != expected:
            raise ValueError(
                f"{profile['profile_id']}: expected {expected}, observed {observed}"
            )

        features = extract_features(device)
        signatures.add(tuple(features[column] for column in FEATURE_COLUMNS))
        rows.append(
            {
                "profile_id": profile["profile_id"],
                "container_name": profile["container_name"],
                "source_type": "simulated",
                "scan_file": XML_PATH.name,
                "ip_address": ip_address,
                "observed_services": "; ".join(
                    f"{port}/tcp {name}" for port, name in sorted(observed.items())
                ),
                **{column: features[column] for column in FEATURE_COLUMNS},
            }
        )

    if len(rows) != 13:
        raise ValueError(f"Expected 13 new profiles, found {len(rows)}")

    with OUTPUT_PATH.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=[
            "profile_id",
            "container_name",
            "source_type",
            "scan_file",
            "ip_address",
            "observed_services",
            *FEATURE_COLUMNS,
        ])
        writer.writeheader()
        writer.writerows(rows)

    print(f"Verified {len(rows)} new profiles against Nmap XML.")
    print(f"Distinct feature signatures: {len(signatures)}")
    print(f"Inventory: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
