import csv
import gzip
import json

from app.prepare_iot_cvss_review import prepare_review, select_cvss_v3


def test_prefers_nvd_v31_and_does_not_fall_back_to_v2():
    cve = {
        "vulnStatus": "Modified",
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "other@example.org",
                    "type": "Primary",
                    "cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"},
                },
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"},
                },
            ],
            "cvssMetricV2": [
                {"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}
            ],
        },
    }

    result = select_cvss_v3(cve)
    assert result["cvss_v3_version"] == "3.1"
    assert result["cvss_v3_score"] == 7.5
    assert result["cvss_v3_severity"] == "HIGH"
    assert result["cvss_v3_source"] == "nvd@nist.gov"


def test_uses_v30_when_v31_is_absent():
    result = select_cvss_v3(
        {
            "metrics": {
                "cvssMetricV30": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {"baseScore": 5.3, "baseSeverity": "MEDIUM"},
                    }
                ],
                "cvssMetricV2": [
                    {"cvssData": {"baseScore": 10.0}, "baseSeverity": "HIGH"}
                ],
            }
        }
    )
    assert result["cvss_v3_version"] == "3.0"
    assert result["cvss_v3_score"] == 5.3
    assert result["cvss_v3_severity"] == "MEDIUM"


def test_review_preserves_rows_and_leaves_unmatched_or_rejected_unscored(tmp_path):
    dataset = tmp_path / "dataset.csv"
    with dataset.open("w", newline="", encoding="latin1") as output:
        writer = csv.DictWriter(output, fieldnames=["Vuln_ID", "Brand"])
        writer.writeheader()
        writer.writerows(
            [
                {"Vuln_ID": "CVE-2020-0001", "Brand": "Example"},
                {"Vuln_ID": "CVE-2020-0001", "Brand": "Example"},
                {"Vuln_ID": "CVE-2020-0002", "Brand": "Other"},
                {"Vuln_ID": "CVE-2020-0003", "Brand": "Missing"},
            ]
        )

    feed = tmp_path / "feed.json.gz"
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2020-0001",
                    "vulnStatus": "Analyzed",
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "baseScore": 4.3,
                                    "baseSeverity": "MEDIUM",
                                },
                            }
                        ]
                    },
                }
            },
            {
                "cve": {
                    "id": "CVE-2020-0002",
                    "vulnStatus": "Rejected",
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                }
            },
        ]
    }
    with gzip.open(feed, "wt", encoding="utf-8") as output:
        json.dump(payload, output)

    fields, rows, summary = prepare_review(dataset, [feed])

    assert "cvss_v3_score" in fields
    assert [row["Brand"] for row in rows] == ["Example", "Example", "Other", "Missing"]
    assert [row["cvss_v3_score"] for row in rows] == [4.3, 4.3, "", ""]
    assert summary == {
        "dataset_rows": 4,
        "unique_cve_ids": 3,
        "matched_cve_ids": 2,
        "scored_cve_ids": 1,
        "missing_cve_ids": 1,
        "missing_v3_scores": 1,
        "version_counts": {"3.1": 1},
        "severity_counts": {"MEDIUM": 1},
    }
