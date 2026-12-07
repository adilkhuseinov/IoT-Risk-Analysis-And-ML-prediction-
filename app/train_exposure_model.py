"""Train a provisional scan-exposure model from one reviewed lab scan.

This experiment measures agreement with the labelling policy. It does not
estimate real-world IoT vulnerability detection accuracy.
"""

import csv
import hashlib
import json
import sys
from collections import Counter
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


def load_review() -> tuple[pd.DataFrame, pd.DataFrame]:
    frame = pd.read_csv(REVIEW_PATH, keep_default_na=False)
    if len(frame) != 23 or set(frame["scan_id"]) != {13}:
        raise ValueError("Expected exactly 23 observations from scan 13")
    if set(frame["source_type"]) != {"simulated"}:
        raise ValueError("This experiment accepts simulated lab data only")
    if frame["observation_id"].duplicated().any():
        raise ValueError("Duplicate observation IDs are not allowed")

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
    for output in (MODEL_PATH, METRICS_PATH, PREDICTIONS_PATH):
        if output.exists():
            raise FileExistsError(f"Refusing to replace existing result: {output}")

    labelled, excluded = load_review()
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
        "source_file": REVIEW_PATH.relative_to(PROJECT_ROOT).as_posix(),
        "source_sha256": hashlib.sha256(REVIEW_PATH.read_bytes()).hexdigest(),
        "scan_id": 13,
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
            "Labels were proposed from the same observed service indicators. "
            "This is not an independent or real-world accuracy estimate."
        ),
    }

    final_model = make_model()
    final_model.fit(x, y)
    joblib.dump({
        "model": final_model,
        "feature_columns": list(FEATURE_COLUMNS),
        "model_version": "scan-exposure-rf-v2-provisional",
        "training_scan_id": 13,
        "review_status": review_status,
        "human_reviewed_profiles": human_reviewed_count,
        "pending_human_review_profiles": pending_review_count,
    }, MODEL_PATH)

    with PREDICTIONS_PATH.open("x", newline="", encoding="utf-8") as output:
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

    METRICS_PATH.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"Trained on {len(labelled)} unique lab profiles; {len(excluded)} excluded.")
    print(f"Leave-one-profile-out accuracy: {metrics['accuracy']:.3f}")
    print(f"Balanced accuracy: {metrics['balanced_accuracy']:.3f}")
    print("Confusion matrix (low, medium, high):")
    print(metrics["confusion_matrix"])
    print(f"Model: {MODEL_PATH}")
    print(f"Metrics: {METRICS_PATH}")
    print(f"Fold predictions: {PREDICTIONS_PATH}")


if __name__ == "__main__":
    main()
