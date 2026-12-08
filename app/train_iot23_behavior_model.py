"""Exploratory IoT-23 flow classifier with whole-scenario holdouts.

Publisher flow labels become benign/recon/other_attack traffic classes. This
model does not estimate device low/medium/high risk or malicious intent.
"""

import argparse
import csv
import json
import math
import random
from collections import Counter
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from app.audit_additional_datasets import IOT23_ROOT, iter_iot23_rows, sha256


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
MODEL_PATH = DATA / "iot23_behavior_model.joblib"
METRICS_PATH = DATA / "iot23_behavior_metrics.json"

# The 1-1 and 34-1 captures are kept entirely out of training. Honeypot 5-1
# supplies a benign capture unseen during training.
TRAIN_SCENARIOS = (
    "CTU-Honeypot-Capture-4-1",
    "CTU-IoT-Malware-Capture-20-1",
    "CTU-IoT-Malware-Capture-3-1",
)
TEST_SCENARIOS = (
    "CTU-Honeypot-Capture-5-1",
    "CTU-IoT-Malware-Capture-1-1",
    "CTU-IoT-Malware-Capture-34-1",
)
LABELS = ("benign", "recon", "other_attack")
NUMERIC_FIELDS = {
    "duration": "duration",
    "src_bytes": "orig_bytes",
    "dst_bytes": "resp_bytes",
    "missed_bytes": "missed_bytes",
    "src_pkts": "orig_pkts",
    "src_ip_bytes": "orig_ip_bytes",
    "dst_pkts": "resp_pkts",
    "dst_ip_bytes": "resp_ip_bytes",
}
CATEGORICAL_FIELDS = ("proto", "service", "conn_state")
FEATURES = (*NUMERIC_FIELDS, *CATEGORICAL_FIELDS)
TRAIN_CAP_PER_SCENARIO_CLASS = 6000
TEST_CAP_PER_SCENARIO_CLASS = 2500
LAB_TARGETS = {"172.28.0.90", "172.28.0.100", "172.28.0.150"}
BENIGN_LAB = DATA / "external/lab-captures/zeek-benign-web-mix-v2/ton_features_with_times.csv"
RECON_LAB = DATA / "external/lab-captures/zeek-authorized-nmap-20261208-v2/ton_features_with_times.csv"


def traffic_label(row: dict) -> str:
    if row["label"].lower() == "benign":
        return "benign"
    detail = row.get("det_label", row.get("detailed-label", "-"))
    if detail == "PartOfAHorizontalPortScan":
        return "recon"
    return "other_attack"


def finite_number(value: str | int | float, *, field: str) -> float:
    if value in ("-", "(empty)", ""):
        return 0.0
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"Non-finite {field}: {value!r}")
    return number


def iot23_features(row: dict) -> dict:
    features = {
        target: finite_number(row[source], field=source)
        for target, source in NUMERIC_FIELDS.items()
    }
    features.update({
        field: row[field] if row[field] not in ("", "-") else "unknown"
        for field in CATEGORICAL_FIELDS
    })
    return features


def sample_scenario(name: str, limit: int, seed: int) -> tuple[list[dict], list[str], dict]:
    path = IOT23_ROOT / name / "conn.log.labeled"
    rng = random.Random(seed)
    buckets = {label: [] for label in LABELS}
    seen = Counter()
    for row in iter_iot23_rows(path):
        label = traffic_label(row)
        seen[label] += 1
        bucket = buckets[label]
        if len(bucket) < limit:
            bucket.append(iot23_features(row))
        else:
            replacement = rng.randrange(seen[label])
            if replacement < limit:
                bucket[replacement] = iot23_features(row)
    rows = []
    labels = []
    for label in LABELS:
        rows.extend(buckets[label])
        labels.extend([label] * len(buckets[label]))
    summary = {
        "sha256": sha256(path),
        "available_counts": dict(seen),
        "sampled_counts": {label: len(buckets[label]) for label in LABELS},
    }
    return rows, labels, summary


def make_pipeline() -> Pipeline:
    prep = ColumnTransformer([
        ("numeric", "passthrough", list(NUMERIC_FIELDS)),
        ("categorical", OneHotEncoder(handle_unknown="ignore"), list(CATEGORICAL_FIELDS)),
    ])
    model = RandomForestClassifier(
        n_estimators=120,
        max_depth=12,
        min_samples_leaf=3,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    return Pipeline([("features", prep), ("classifier", model)])


def summarize_predictions(truth: list[str], predicted: list[str]) -> dict:
    return {
        "true_counts": dict(Counter(truth)),
        "predicted_counts": dict(Counter(predicted)),
        "classification_report": classification_report(
            truth, predicted, labels=LABELS, output_dict=True, zero_division=0,
        ),
        "confusion_matrix": confusion_matrix(truth, predicted, labels=LABELS).tolist(),
    }


def lab_features(row: dict) -> dict:
    features = {
        field: finite_number(row[field], field=field)
        for field in NUMERIC_FIELDS
    }
    features.update({
        field: row[field] if row[field] not in ("", "-") else "unknown"
        for field in CATEGORICAL_FIELDS
    })
    return features


def check_lab_capture(model: Pipeline, path: Path, expected_scenario: str) -> dict:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        rows = [row for row in reader if row["dst_ip"] in LAB_TARGETS]
    if not rows:
        raise ValueError(f"No flows for common lab targets in {path}")
    features = pd.DataFrame([lab_features(row) for row in rows], columns=FEATURES)
    predicted = model.predict(features).tolist()
    return {
        "source_sha256": sha256(path),
        "expected_scenario": expected_scenario,
        "target_ips": sorted(LAB_TARGETS),
        "flow_count": len(rows),
        "predicted_flow_counts": dict(Counter(predicted)),
        "interpretation": (
            "Small out-of-domain smoke check. IoT-23 horizontal scanning and "
            "the authorised lab multi-port Nmap scan are different activities; "
            "scenario labels are not flow-level ground truth for every packet."
        ),
    }


def run() -> tuple[Pipeline, dict]:
    training_rows = []
    training_labels = []
    sources = {}
    for index, name in enumerate(TRAIN_SCENARIOS):
        rows, labels, summary = sample_scenario(
            name, TRAIN_CAP_PER_SCENARIO_CLASS, seed=42 + index,
        )
        training_rows.extend(rows)
        training_labels.extend(labels)
        sources[name] = summary
    if set(training_labels) != set(LABELS):
        raise ValueError("Training data lacks a traffic class")

    model = make_pipeline()
    model.fit(pd.DataFrame(training_rows, columns=FEATURES), training_labels)

    test_rows = []
    test_labels = []
    per_scenario = {}
    for index, name in enumerate(TEST_SCENARIOS):
        rows, labels, summary = sample_scenario(
            name, TEST_CAP_PER_SCENARIO_CLASS, seed=142 + index,
        )
        sources[name] = summary
        predicted = model.predict(pd.DataFrame(rows, columns=FEATURES)).tolist()
        per_scenario[name] = summarize_predictions(labels, predicted)
        test_rows.extend(rows)
        test_labels.extend(labels)
    predicted = model.predict(pd.DataFrame(test_rows, columns=FEATURES)).tolist()

    metrics = {
        "model_version": "iot23-flow-rf-v1-exploratory",
        "publisher": "Stratosphere Laboratory IoT-23",
        "task": "per-flow benign/recon/other_attack classification",
        "training_scenarios": list(TRAIN_SCENARIOS),
        "held_out_scenarios": list(TEST_SCENARIOS),
        "sampling": {
            "method": "seeded uniform reservoir within each scenario and publisher label group",
            "training_cap_per_scenario_class": TRAIN_CAP_PER_SCENARIO_CLASS,
            "test_cap_per_scenario_class": TEST_CAP_PER_SCENARIO_CLASS,
        },
        "source_files": sources,
        "features": list(FEATURES),
        "excluded_identifiers": ["uid", "ts", "id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p"],
        "training_counts": dict(Counter(training_labels)),
        "held_out_results": summarize_predictions(test_labels, predicted),
        "held_out_by_scenario": per_scenario,
        "lab_checks": {
            "benign_web": check_lab_capture(model, BENIGN_LAB, "documented benign web requests"),
            "authorized_recon": check_lab_capture(model, RECON_LAB, "authorised Nmap SYN scan"),
        },
        "scikit_learn_version": sklearn.__version__,
        "dashboard_ready": False,
        "limitations": [
            "Only three publisher scenarios supply training flows.",
            "IoT-23 scan labels describe horizontal scanning across destinations; "
            "the lab capture is a multi-port scan of three targets.",
            "Per-flow features omit destination fanout and port diversity, "
            "which are important for recognizing reconnaissance.",
            "Publisher attack-flow labels are not device low/medium/high risk labels.",
            "No evidence of real-world accuracy or vulnerability detection is claimed.",
        ],
    }
    return model, metrics


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    parser.add_argument("--metrics", type=Path, default=METRICS_PATH)
    args = parser.parse_args()
    for path in (args.model, args.metrics):
        if path.exists():
            raise FileExistsError(f"Refusing to replace existing result: {path}")
    model, metrics = run()
    joblib.dump({
        "model": model,
        "feature_columns": list(FEATURES),
        "model_version": metrics["model_version"],
        "dashboard_ready": False,
    }, args.model)
    args.metrics.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"Saved model to {args.model}")
    print(f"Saved metrics to {args.metrics}")
    print("Held-out scenario confusion matrix (benign, recon, other_attack):")
    print(metrics["held_out_results"]["confusion_matrix"])
    for name, result in metrics["lab_checks"].items():
        print(f"{name}: {result['predicted_flow_counts']}")


if __name__ == "__main__":
    main()
