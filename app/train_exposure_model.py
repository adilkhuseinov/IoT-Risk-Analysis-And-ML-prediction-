"""Train a provisional scan-exposure model from one lab scan.

This experiment measures agreement with the labelling policy. It does not
estimate real-world IoT vulnerability detection accuracy. Use
--require-human-reviewed with --raw-scan-csv for a reviewed input sheet.
"""

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import date
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import LeaveOneOut, cross_val_predict


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.risk_engine import assess_device  # noqa: E402


REVIEW_PATH = PROJECT_ROOT / "data" / "exposure_review_scan_13_labeled.csv"
PROFILES_PATH = PROJECT_ROOT / "lab" / "profiles.csv"
MODEL_PATH = PROJECT_ROOT / "data" / "exposure_model_v2.joblib"
METRICS_PATH = PROJECT_ROOT / "data" / "exposure_model_v2_metrics.json"
PREDICTIONS_PATH = PROJECT_ROOT / "data" / "exposure_model_v2_cv_predictions.csv"

LABELS = ("low", "medium", "high")
FEATURE_COLUMNS = (
    "service_count",
    "has_telnet",
    "has_ftp",
    "has_http",
    "has_https",
    "has_mqtts",
    "has_remote_admin",
)


def load_review(
    review_path: Path = REVIEW_PATH,
    *,
    expected_scan_id: int = 13,
    raw_scan_path: Path | None = None,
    require_human_reviewed: bool = False,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    frame = pd.read_csv(review_path, keep_default_na=False)
    if len(frame) != 23 or set(frame["scan_id"]) != {expected_scan_id}:
        raise ValueError(f"Expected exactly 23 observations from scan {expected_scan_id}")
    if set(frame["source_type"]) != {"simulated"}:
        raise ValueError("This experiment accepts simulated lab data only")
    if frame["observation_id"].duplicated().any():
        raise ValueError("Duplicate observation IDs are not allowed")
    if require_human_reviewed and raw_scan_path is None:
        raise ValueError("A raw scan export is required for reviewed training")
    if raw_scan_path is not None:
        raw = pd.read_csv(raw_scan_path, keep_default_na=False)
        if len(raw) != len(frame) or raw["observation_id"].duplicated().any():
            raise ValueError("Raw scan observation count or IDs differ")
        evidence_columns = [
            column for column in raw.columns
            if column not in {"risk_level", "label_reason", "label_date", "reviewer"}
        ]
        if set(evidence_columns) - set(frame.columns):
            raise ValueError("Reviewed sheet is missing raw evidence columns")
        raw_evidence = raw.sort_values("observation_id")[evidence_columns].reset_index(drop=True)
        reviewed_evidence = frame.sort_values("observation_id")[evidence_columns].reset_index(drop=True)
        if not raw_evidence.equals(reviewed_evidence):
            raise ValueError("Reviewed sheet changed raw scan evidence")

    unknown_labels = set(frame["risk_level"]) - {"", *LABELS}
    if unknown_labels:
        raise ValueError(f"Unexpected risk labels: {sorted(unknown_labels)}")

    labelled = frame.loc[frame["risk_level"].isin(LABELS)].copy()
    excluded = frame.loc[frame["risk_level"] == ""].copy()
    if len(labelled) != 21 or len(excluded) != 2:
        raise ValueError("Expected 21 labelled and 2 excluded observations")
    if not labelled["label_reason"].astype(str).str.strip().all():
        raise ValueError("Each training label needs an evidence reason")
    if not labelled["reviewer"].astype(str).str.strip().all():
        raise ValueError("Each training label needs reviewer provenance")
    if require_human_reviewed:
        for row in labelled.itertuples():
            reviewer = str(row.reviewer).strip()
            if any(marker in reviewer.lower() for marker in (
                "human review pending", "codex", "ai-assisted",
            )):
                raise ValueError(f"Human review is pending for {row.observation_id}")
            try:
                date.fromisoformat(str(row.label_date))
            except ValueError as error:
                raise ValueError(f"Invalid label date for {row.observation_id}") from error

    with PROFILES_PATH.open(newline="", encoding="utf-8") as source:
        profile_by_ip = {
            row["ip_address"]: row["profile_id"]
            for row in csv.DictReader(source)
        }
    labelled["profile_id"] = labelled["ip_address"].map(profile_by_ip)
    if labelled["profile_id"].isna().any():
        raise ValueError("Every training row must map to a lab profile")
    if labelled["profile_id"].duplicated().any():
        raise ValueError("Repeated profiles would leak across validation folds")

    if "identity_confidence" in FEATURE_COLUMNS:
        raise ValueError("The simulated identity placeholder must not be a feature")
    features = labelled.loc[:, list(FEATURE_COLUMNS)].apply(
        pd.to_numeric, errors="raise",
    )
    if features.isna().any().any():
        raise ValueError("Training features must be complete")
    if (features["service_count"] < 1).any() or (
        features["service_count"] % 1 != 0
    ).any():
        raise ValueError("Service counts must be positive integers")
    for column in FEATURE_COLUMNS[1:]:
        if not set(features[column]).issubset({0, 1}):
            raise ValueError(f"{column} must be binary")
    patterns = labelled.assign(_pattern=list(map(tuple, features.to_numpy())))
    if (patterns.groupby("_pattern")["risk_level"].nunique() > 1).any():
        raise ValueError("Identical feature patterns have conflicting labels")
    for label in LABELS:
        if (labelled["risk_level"] == label).sum() < 2:
            raise ValueError(f"Not enough independent profiles for {label}")
    return labelled, excluded


def make_model() -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=200,
        max_depth=4,
        class_weight="balanced",
        random_state=42,
        n_jobs=1,
    )


def rule_prediction(observed_services: str) -> str:
    services = []
    for observation in observed_services.split(";"):
        parts = observation.strip().split(maxsplit=2)
        if len(parts) < 2:
            raise ValueError(f"Invalid service evidence: {observation}")
        services.append({"service_name": parts[1]})
    return assess_device({"identity_confidence": None}, services)["risk_level"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-csv", type=Path, default=REVIEW_PATH)
    parser.add_argument("--expected-scan-id", type=int, default=13)
    parser.add_argument("--raw-scan-csv", type=Path)
    parser.add_argument("--require-human-reviewed", action="store_true")
    parser.add_argument("--model-output", type=Path, default=MODEL_PATH)
    parser.add_argument("--metrics-output", type=Path, default=METRICS_PATH)
    parser.add_argument("--predictions-output", type=Path, default=PREDICTIONS_PATH)
    parser.add_argument("--model-version", default="scan-exposure-rf-v2-provisional")
    args = parser.parse_args()
    for output in (args.model_output, args.metrics_output, args.predictions_output):
        if output.exists():
            raise FileExistsError(f"Refusing to replace existing result: {output}")

    labelled, excluded = load_review(
        args.review_csv,
        expected_scan_id=args.expected_scan_id,
        raw_scan_path=args.raw_scan_csv,
        require_human_reviewed=args.require_human_reviewed,
    )
    x = labelled.loc[:, list(FEATURE_COLUMNS)].astype(int)
    y = labelled["risk_level"]
    reviewer_counts = Counter(labelled["reviewer"])
    pending_review_count = sum(
        count for reviewer, count in reviewer_counts.items()
        if "human review pending" in reviewer.lower()
    )
    human_reviewed_count = len(labelled) - pending_review_count
    if pending_review_count == len(labelled):
        review_status = "provisional_human_review_pending"
    elif pending_review_count:
        review_status = "provisional_partial_human_review"
    else:
        review_status = "human_review_complete"

    predictions = cross_val_predict(make_model(), x, y, cv=LeaveOneOut())
    rule_predictions = labelled["observed_services"].map(rule_prediction).to_numpy()
    report = classification_report(
        y, predictions, labels=LABELS, output_dict=True, zero_division=0,
    )
    metrics = {
        "status": review_status,
        "source_file": args.review_csv.resolve().relative_to(PROJECT_ROOT).as_posix(),
        "source_sha256": hashlib.sha256(args.review_csv.read_bytes()).hexdigest(),
        "raw_scan_file": (
            args.raw_scan_csv.resolve().relative_to(PROJECT_ROOT).as_posix()
            if args.raw_scan_csv else None
        ),
        "raw_scan_sha256": (
            hashlib.sha256(args.raw_scan_csv.read_bytes()).hexdigest()
            if args.raw_scan_csv else None
        ),
        "scan_id": args.expected_scan_id,
        "source_type": "simulated",
        "profile_count": len(labelled),
        "excluded_observation_ids": excluded["observation_id"].tolist(),
        "class_counts": dict(Counter(y)),
        "reviewer_counts": dict(reviewer_counts),
        "human_reviewed_profiles": human_reviewed_count,
        "pending_human_review_profiles": pending_review_count,
        "feature_columns": list(FEATURE_COLUMNS),
        "validation": "leave_one_profile_out",
        "accuracy": float(accuracy_score(y, predictions)),
        "balanced_accuracy": float(balanced_accuracy_score(y, predictions)),
        "classification_report": report,
        "confusion_matrix_labels": list(LABELS),
        "confusion_matrix": confusion_matrix(y, predictions, labels=LABELS).tolist(),
        "rule_policy_agreement": float(accuracy_score(y, rule_predictions)),
        "rule_confusion_matrix": confusion_matrix(
            y, rule_predictions, labels=LABELS,
        ).tolist(),
        "scikit_learn_version": sklearn.__version__,
        "dashboard_ready": False,
        "unsupported_training_cases": [
            "plaintext MQTT", "unrecognized services", "non-lab devices",
        ],
        "interpretation": (
            "Internal policy-reproduction check on one simulated Docker lab. "
            "The reviewed labels use the same observed service indicators as "
            "the model features. Repeated scans of these profiles are not "
            "independent examples. This is not a real-world accuracy estimate."
        ),
    }

    final_model = make_model()
    final_model.fit(x, y)
    joblib.dump({
        "model": final_model,
        "feature_columns": list(FEATURE_COLUMNS),
        "model_version": args.model_version,
        "training_scan_id": args.expected_scan_id,
        "review_status": review_status,
        "human_reviewed_profiles": human_reviewed_count,
        "pending_human_review_profiles": pending_review_count,
    }, args.model_output)

    with args.predictions_output.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=(
            "observation_id", "profile_id", "ip_address", "risk_level",
            "cv_prediction", "rule_prediction",
        ), lineterminator="\n")
        writer.writeheader()
        for (_, row), prediction, rule_result in zip(
            labelled.iterrows(), predictions, rule_predictions, strict=True,
        ):
            writer.writerow({
                "observation_id": row["observation_id"],
                "profile_id": row["profile_id"],
                "ip_address": row["ip_address"],
                "risk_level": row["risk_level"],
                "cv_prediction": prediction,
                "rule_prediction": rule_result,
            })

    args.metrics_output.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"Trained on {len(labelled)} unique lab profiles; {len(excluded)} excluded.")
    print(f"Leave-one-profile-out accuracy: {metrics['accuracy']:.3f}")
    print(f"Balanced accuracy: {metrics['balanced_accuracy']:.3f}")
    print("Confusion matrix (low, medium, high):")
    print(metrics["confusion_matrix"])
    print(f"Model: {args.model_output}")
    print(f"Metrics: {args.metrics_output}")
    print(f"Fold predictions: {args.predictions_output}")


if __name__ == "__main__":
    main()
