"""Join the IoT CAPEC dataset to NVD CVSS v3 scores for label review.

This prepares vulnerability-severity evidence. It does not assign device
exposure labels or train a model.
"""

import argparse
import csv
import gzip
import json
from collections import Counter
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = (
    PROJECT_ROOT / "data" / "external" / "iot_cwe_capec" / "DS_V575.5.csv"
)
NVD_FIELDS = (
    "nvd_status",
    "nvd_last_modified",
    "cvss_v3_version",
    "cvss_v3_score",
    "cvss_v3_severity",
    "cvss_v3_source",
)


def select_cvss_v3(cve: dict) -> dict:
    """Prefer CVSS v3.1, then v3.0; never mix in CVSS v2 or v4."""
    result = {
        "nvd_status": cve.get("vulnStatus", ""),
        "nvd_last_modified": cve.get("lastModified", ""),
        "cvss_v3_version": "",
        "cvss_v3_score": "",
        "cvss_v3_severity": "",
        "cvss_v3_source": "",
    }
    if result["nvd_status"].lower() == "rejected":
        return result

    for version, metric_key in (("3.1", "cvssMetricV31"), ("3.0", "cvssMetricV30")):
        assessments = [
            item for item in cve.get("metrics", {}).get(metric_key, [])
            if item.get("cvssData", {}).get("baseScore") is not None
        ]
        if not assessments:
            continue

        selected = max(
            assessments,
            key=lambda item: (
                item.get("source") == "nvd@nist.gov",
                item.get("type") == "Primary",
            ),
        )
        cvss = selected["cvssData"]
        result["cvss_v3_version"] = version
        result["cvss_v3_score"] = cvss["baseScore"]
        result["cvss_v3_severity"] = cvss.get("baseSeverity", "")
        result["cvss_v3_source"] = selected.get("source", "")
        break
    return result


def load_nvd_matches(paths: list[Path], wanted_ids: set[str]) -> dict[str, dict]:
    matches = {}
    for path in paths:
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8") as source:
            payload = json.load(source)
        if not isinstance(payload.get("vulnerabilities"), list):
            raise ValueError(f"{path} is not an NVD CVE 2.0 JSON feed/response")

        for item in payload["vulnerabilities"]:
            cve = item.get("cve", {})
            cve_id = cve.get("id")
            if cve_id in wanted_ids:
                if cve_id in matches:
                    raise ValueError(f"CVE {cve_id} appears in more than one feed")
                matches[cve_id] = select_cvss_v3(cve)
    return matches


def prepare_review(dataset_path: Path, nvd_paths: list[Path]) -> tuple[list[str], list[dict], dict]:
    with dataset_path.open(newline="", encoding="latin1") as source:
        reader = csv.DictReader(source)
        fields = reader.fieldnames
        if not fields or "Vuln_ID" not in fields:
            raise ValueError("The dataset must contain a Vuln_ID column")
        rows = list(reader)

    wanted_ids = {row["Vuln_ID"].strip() for row in rows if row["Vuln_ID"].strip()}
    matches = load_nvd_matches(nvd_paths, wanted_ids)
    if not matches:
        raise ValueError("No dataset CVE IDs matched the supplied NVD files")

    for row in rows:
        row.update(matches.get(row["Vuln_ID"].strip(), dict.fromkeys(NVD_FIELDS, "")))

    score_ids = {
        cve_id for cve_id, match in matches.items()
        if match["cvss_v3_score"] != ""
    }
    severity_counts = Counter(
        matches[cve_id]["cvss_v3_severity"] for cve_id in score_ids
    )
    version_counts = Counter(
        matches[cve_id]["cvss_v3_version"] for cve_id in score_ids
    )
    summary = {
        "dataset_rows": len(rows),
        "unique_cve_ids": len(wanted_ids),
        "matched_cve_ids": len(matches),
        "scored_cve_ids": len(score_ids),
        "missing_cve_ids": len(wanted_ids - matches.keys()),
        "missing_v3_scores": len(matches) - len(score_ids),
        "version_counts": dict(sorted(version_counts.items())),
        "severity_counts": dict(sorted(severity_counts.items())),
    }
    return [*fields, *NVD_FIELDS], rows, summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    parser.add_argument("--nvd-json", type=Path, nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    fields, rows, summary = prepare_review(args.dataset, args.nvd_json)
    with args.output.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Created {args.output}")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
