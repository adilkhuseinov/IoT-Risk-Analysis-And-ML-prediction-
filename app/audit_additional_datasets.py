"""Audit downloaded external attack-flow datasets without inventing risk labels.

The output is a reproducible inventory of source files, schemas, and publisher
labels. Raw files stay in data/external/ and are not committed to Git.
"""

import argparse
import csv
import hashlib
import io
import json
import re
import zipfile
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "data" / "additional_dataset_audit.json"
IOT23_ROOT = ROOT / "data" / "external" / "iot23"
KAGGLE_ZIP = ROOT / "data" / "external" / "kaggle_iot_intrusion_v1.zip"
EDGE_ZIP = ROOT / "data" / "external" / "edge_iiotset_ml_v5.zip"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def zeek_fields(line: str) -> list[str]:
    # Three IoT-23 files use three spaces for the final two separators.
    return re.split(r"\t| {3,}", line.removeprefix("#fields\t").rstrip("\n"))


def iter_iot23_rows(path: Path):
    fields = None
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if line.startswith("#fields\t"):
                fields = zeek_fields(line)
                continue
            if line.startswith("#"):
                continue
            if fields is None:
                raise ValueError(f"{path}: missing #fields header")
            values = re.split(r"\t| {3,}", line.rstrip("\n"))
            if len(values) != len(fields):
                raise ValueError(f"{path}:{line_number}: expected {len(fields)} columns, got {len(values)}")
            yield dict(zip(fields, values))


def audit_iot23_file(path: Path) -> dict:
    labels = Counter()
    details = Counter()
    scan_destinations = set()
    scan_ports = set()
    rows = 0
    for row in iter_iot23_rows(path):
        label = row["label"].lower()
        detail = row.get("det_label", row.get("detailed-label", "-"))
        labels[label] += 1
        details[detail] += 1
        if "PartOfAHorizontalPortScan" in detail:
            scan_destinations.add(row["id.resp_h"])
            scan_ports.add(row["id.resp_p"])
        rows += 1
    return {
        "source_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/"
        + path.parent.name + "/bro/conn.log.labeled",
        "sha256": sha256(path),
        "rows": rows,
        "labels": dict(sorted(labels.items())),
        "detailed_labels": dict(sorted(details.items())),
        "horizontal_port_scan_destinations": len(scan_destinations),
        "horizontal_port_scan_destination_ports": len(scan_ports),
    }


def audit_csv_zip(path: Path, member: str, label_columns: list[str]) -> dict:
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != [member]:
            raise ValueError(f"Unexpected archive contents in {path}: {archive.namelist()}")
        with archive.open(member) as binary:
            rows = csv.DictReader(io.TextIOWrapper(binary, encoding="utf-8-sig"))
            columns = rows.fieldnames
            if columns is None or any(label not in columns for label in label_columns):
                raise ValueError(f"Missing label column in {path}")
            counts = Counter()
            total = 0
            for row in rows:
                if None in row:
                    raise ValueError(f"Malformed CSV row {total + 2} in {path}")
                counts[tuple(row[label] for label in label_columns)] += 1
                total += 1
    return {
        "sha256": sha256(path),
        "member": member,
        "rows": total,
        "columns": columns,
        "label_counts": {
            " | ".join(key): value for key, value in sorted(counts.items())
        },
    }


def build_audit() -> dict:
    scenarios = sorted(IOT23_ROOT.glob("*/conn.log.labeled"))
    if not scenarios:
        raise FileNotFoundError(f"No IoT-23 scenarios found in {IOT23_ROOT}")
    return {
        "iot23": {
            "publisher": "Stratosphere Laboratory / CTU",
            "unit": "Zeek connection flow",
            "scenarios": {path.parent.name: audit_iot23_file(path) for path in scenarios},
        },
        "kaggle_iot_intrusion": {
            "publisher_page": "https://www.kaggle.com/datasets/subhajournal/iotintrusion",
            "declared_upstream": "CICIoT2023",
            "independent_of_existing_ciciot2023": False,
            "unit": "traffic feature row",
            **audit_csv_zip(KAGGLE_ZIP, "IoT_Intrusion.csv", ["label"]),
        },
        "edge_iiotset_ml": {
            "publisher_page": "https://www.kaggle.com/datasets/mohamedamineferrag/edgeiiotset-cyber-security-dataset-of-iot-iiot",
            "unit": "selected traffic feature row",
            **audit_csv_zip(EDGE_ZIP, "ML-EdgeIIoT-dataset.csv", ["Attack_label", "Attack_type"]),
        },
        "interpretation": "Publisher traffic labels are not device low/medium/high risk labels.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    audit = build_audit()
    with args.output.open("x", encoding="utf-8") as target:
        json.dump(audit, target, indent=2, sort_keys=True)
        target.write("\n")
    print(f"Created {args.output}")
    print(f"IoT-23 scenarios: {len(audit['iot23']['scenarios'])}")
    print(f"Edge-IIoTset ML rows: {audit['edge_iiotset_ml']['rows']}")
    print(f"Kaggle CICIoT2023 derivative rows: {audit['kaggle_iot_intrusion']['rows']}")


if __name__ == "__main__":
    main()
