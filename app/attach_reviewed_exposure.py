"""Attach reviewed scan exposure labels to draft combined device/window rows.

This joins separate evidence. It never assigns a combined device-risk label.
"""

import argparse
import csv
from pathlib import Path


ADDED_FIELDS = (
    "exposure_review_observation_id", "exposure_review_date",
    "exposure_reviewer", "exposure_label_reason",
)


def read_rows(path: Path, required: set[str]) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        fields = reader.fieldnames or []
        missing = required - set(fields)
        if missing:
            raise ValueError(f"{path}: missing columns {sorted(missing)}")
        return fields, list(reader)


def attach(combined_path: Path, exposure_path: Path) -> tuple[list[str], list[dict[str, str]]]:
    combined_fields, combined_rows = read_rows(combined_path, {
        "observation_id", "source_type", "profile_id", "scan_observation_id",
        "scan_observed_services", "exposure_label", "combined_risk_level",
        "review_status",
    })
    _, exposure_rows = read_rows(exposure_path, {
        "observation_id", "source_type", "profile_id", "observed_services",
        "risk_level", "label_reason", "label_date", "reviewer",
    })
    if set(ADDED_FIELDS) & set(combined_fields):
        raise ValueError("Combined input already has exposure-review columns")
    by_id = {row["observation_id"]: row for row in exposure_rows}
    if len(by_id) != len(exposure_rows):
        raise ValueError("Duplicate exposure observation IDs")
    if len({row["observation_id"] for row in combined_rows}) != len(combined_rows):
        raise ValueError("Duplicate combined observation IDs")

    output_rows = []
    for row in combined_rows:
        exposure = by_id.get(row["scan_observation_id"])
        if exposure is None:
            raise ValueError(f"No reviewed exposure for {row['scan_observation_id']}")
        if row["source_type"] != "simulated" or exposure["source_type"] != "simulated":
            raise ValueError("Source types do not match the simulated lab")
        if row["profile_id"] != exposure["profile_id"]:
            raise ValueError(f"Profile mismatch for {row['observation_id']}")
        if row["scan_observed_services"] != exposure["observed_services"]:
            raise ValueError(f"Service evidence mismatch for {row['observation_id']}")
        if row["exposure_label"] or row["combined_risk_level"] or row["review_status"] != "draft":
            raise ValueError(f"Combined input was already labelled: {row['observation_id']}")
        if exposure["risk_level"] not in {"low", "medium", "high"}:
            raise ValueError(f"Exposure label missing for {row['observation_id']}")
        reviewer = exposure["reviewer"].strip()
        if not reviewer or any(marker in reviewer.lower() for marker in (
            "human review pending", "codex", "ai-assisted",
        )):
            raise ValueError(f"Exposure review is pending for {row['observation_id']}")
        if not exposure["label_date"] or not exposure["label_reason"].strip():
            raise ValueError(f"Exposure review provenance missing for {row['observation_id']}")
        output_rows.append({
            **row,
            "exposure_label": exposure["risk_level"],
            "exposure_review_observation_id": exposure["observation_id"],
            "exposure_review_date": exposure["label_date"],
            "exposure_reviewer": reviewer,
            "exposure_label_reason": exposure["label_reason"],
        })
    return combined_fields + list(ADDED_FIELDS), output_rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--combined-review", type=Path, required=True)
    parser.add_argument("--reviewed-exposure", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    fields, rows = attach(args.combined_review, args.reviewed_exposure)
    with args.output.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Attached reviewed exposure labels to {len(rows)} draft combined rows")


if __name__ == "__main__":
    main()
