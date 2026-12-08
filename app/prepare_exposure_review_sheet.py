"""Make a human review worksheet for a fresh scan of the same Docker profiles.

Prior labels are shown as historical context. Current risk, rationale, date,
and reviewer fields stay empty until a person reviews the new observation.
"""

import argparse
import csv
from collections import Counter
from pathlib import Path


CONTEXT_FIELDS = (
    "profile_id", "profile_note", "expected_ports", "access_boundary",
    "asset_role", "impact_if_affected", "prior_scan_observation_id",
    "prior_risk_level", "prior_label_reason", "prior_label_date",
    "prior_reviewer", "prior_label_status", "prior_service_match",
)


def read_rows(path: Path, required: set[str]) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        fields = reader.fieldnames or []
        missing = required - set(fields)
        if missing:
            raise ValueError(f"{path}: missing columns {sorted(missing)}")
        rows = list(reader)
    return fields, rows


def unique_by_ip(rows: list[dict[str, str]], path: Path) -> dict[str, dict[str, str]]:
    indexed = {row["ip_address"]: row for row in rows}
    if len(indexed) != len(rows):
        raise ValueError(f"{path}: duplicate IP address")
    return indexed


def observed_ports(services: str) -> set[str]:
    return {
        entry.strip().split(" ", 1)[0]
        for entry in services.split(";")
        if entry.strip()
    }


def prepare(
    current_csv: Path,
    prior_csv: Path,
    profiles_csv: Path,
) -> tuple[list[str], list[dict[str, str]]]:
    current_fields, current_rows = read_rows(current_csv, {
        "observation_id", "scan_id", "source_type", "ip_address",
        "observed_services", "risk_level", "label_reason", "label_date",
        "reviewer", "target_range",
    })
    _, prior_rows = read_rows(prior_csv, {
        "observation_id", "scan_id", "source_type", "ip_address",
        "observed_services", "risk_level", "label_reason", "label_date",
        "reviewer",
    })
    _, profiles = read_rows(profiles_csv, {
        "profile_id", "ip_address", "expected_ports", "note",
    })
    by_current = unique_by_ip(current_rows, current_csv)
    by_prior = unique_by_ip(prior_rows, prior_csv)
    by_profile = unique_by_ip(profiles, profiles_csv)
    if not current_rows or set(by_current) != set(by_prior) or set(by_current) != set(by_profile):
        raise ValueError("Current scan, prior scan, and lab profiles must have identical IP sets")
    if len({row["observation_id"] for row in current_rows}) != len(current_rows):
        raise ValueError("Current scan contains duplicate observation IDs")
    if len({row["scan_id"] for row in current_rows}) != 1:
        raise ValueError("Current worksheet must describe one scan")
    if {row["scan_id"] for row in current_rows} == {row["scan_id"] for row in prior_rows}:
        raise ValueError("The prior and current scans must be different")

    worksheet = []
    for row in current_rows:
        ip = row["ip_address"]
        prior, profile = by_prior[ip], by_profile[ip]
        if row["source_type"] != "simulated" or prior["source_type"] != "simulated":
            raise ValueError(f"Expected simulated lab scan for {ip}")
        if row["target_range"] != "172.28.0.0/24":
            raise ValueError(f"Unexpected scan range for {ip}")
        if any(row[field] for field in ("risk_level", "label_reason", "label_date", "reviewer")):
            raise ValueError(f"Current observation is already labelled: {row['observation_id']}")
        expected = set(profile["expected_ports"].split(";"))
        if observed_ports(row["observed_services"]) != expected:
            raise ValueError(f"Observed ports differ from profile expectation for {ip}")
        if prior["observed_services"] != row["observed_services"]:
            raise ValueError(f"Prior and current service evidence differs for {ip}")

        reviewer = prior["reviewer"].strip()
        if not prior["risk_level"]:
            status = "excluded_prior_scan"
        elif "human review pending" in reviewer.lower():
            status = "proposal_pending"
        elif reviewer:
            status = "reviewed_prior_scan"
        else:
            status = "provenance_missing"
        worksheet.append({
            **row,
            "profile_id": profile["profile_id"],
            "profile_note": profile["note"],
            "expected_ports": profile["expected_ports"],
            "access_boundary": "isolated iot-lab Docker bridge (172.28.0.0/24)",
            "asset_role": "",
            "impact_if_affected": "",
            "prior_scan_observation_id": prior["observation_id"],
            "prior_risk_level": prior["risk_level"],
            "prior_label_reason": prior["label_reason"],
            "prior_label_date": prior["label_date"],
            "prior_reviewer": prior["reviewer"],
            "prior_label_status": status,
            "prior_service_match": "yes",
        })
    return current_fields + list(CONTEXT_FIELDS), worksheet


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current-scan", type=Path, required=True)
    parser.add_argument("--prior-scan", type=Path, required=True)
    parser.add_argument("--profiles", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    fields, rows = prepare(args.current_scan, args.prior_scan, args.profiles)
    with args.output.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    statuses = Counter(row["prior_label_status"] for row in rows)
    print(f"Saved {len(rows)} unlabeled review rows to {args.output}")
    print(f"Prior scan context: {dict(statuses)}")


if __name__ == "__main__":
    main()
