"""Compare Decision Tree, Random Forest and the rule baseline (Objective 4).

All three methods are evaluated on the same 21 human-reviewed scan-14 lab
profiles with the same leave-one-profile-out validation and the same seven
service-exposure features used by the saved v3 model. Reports per-class
precision/recall/F1, confusion matrices, prediction time, training time,
memory and model size.

This is an internal lab policy-reproduction comparison, not real-device
accuracy. Usage:
    python lab/compare_exposure_models.py [--output data/model_comparison_v1.json]
"""

import argparse
import csv
import io
import json
import resource
import statistics
import sys
import time
import tracemalloc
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
from sklearn.model_selection import LeaveOneOut
from sklearn.tree import DecisionTreeClassifier, export_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.risk_engine import assess_device  # noqa: E402

DATA_PATH = PROJECT_ROOT / "data" / "exposure_review_scan_14_working.csv"
PROFILES_PATH = PROJECT_ROOT / "lab" / "profiles.csv"
LABELS = ("low", "medium", "high")
FEATURES = (
    "service_count", "has_telnet", "has_ftp", "has_http",
    "has_https", "has_mqtts", "has_remote_admin",
)
TIMING_REPEATS = 200


def make_decision_tree() -> DecisionTreeClassifier:
    return DecisionTreeClassifier(
        max_depth=4, class_weight="balanced", random_state=42,
    )


def make_random_forest() -> RandomForestClassifier:
    # Same hyper-parameters as the saved v3 model's training script.
    return RandomForestClassifier(
        n_estimators=200, max_depth=4, class_weight="balanced",
        random_state=42, n_jobs=1,
    )


def rule_prediction(observed_services: str) -> str:
    services = []
    for observation in observed_services.split(";"):
        parts = observation.strip().split(maxsplit=2)
        services.append({"service_name": parts[1]})
    return assess_device({"identity_confidence": None}, services)["risk_level"]


def load_profiles() -> pd.DataFrame:
    frame = pd.read_csv(DATA_PATH, keep_default_na=False)
    frame = frame.loc[frame["risk_level"].isin(LABELS)].copy()
    with PROFILES_PATH.open(newline="", encoding="utf-8") as source:
        profile_by_ip = {r["ip_address"]: r["profile_id"] for r in csv.DictReader(source)}
    frame["profile_id"] = frame["ip_address"].map(profile_by_ip)
    if frame["profile_id"].isna().any() or frame["profile_id"].duplicated().any():
        raise ValueError("Each row must map to one unique lab profile")
    return frame


def loo_predict(factory, x: pd.DataFrame, y: pd.Series) -> list[str]:
    predictions = []
    for train_idx, test_idx in LeaveOneOut().split(x):
        model = factory()
        model.fit(x.iloc[train_idx], y.iloc[train_idx])
        predictions.append(model.predict(x.iloc[test_idx])[0])
    return predictions


def score(y, predictions) -> dict:
    report = classification_report(
        y, predictions, labels=LABELS, output_dict=True, zero_division=0,
    )
    return {
        "accuracy": accuracy_score(y, predictions),
        "balanced_accuracy": balanced_accuracy_score(y, predictions),
        "macro_f1": report["macro avg"]["f1-score"],
        "per_class": {
            label: {
                "precision": report[label]["precision"],
                "recall": report[label]["recall"],
                "f1": report[label]["f1-score"],
                "support": int(report[label]["support"]),
            } for label in LABELS
        },
        "confusion_matrix": confusion_matrix(y, predictions, labels=LABELS).tolist(),
    }


def time_per_prediction_ms(predict, repeats: int = TIMING_REPEATS) -> dict:
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        predict()
        samples.append((time.perf_counter() - start) * 1000)
    return {
        "median_ms": statistics.median(samples),
        "p95_ms": sorted(samples)[int(0.95 * len(samples)) - 1],
    }


def resource_profile(factory, x, y) -> dict:
    """Train once on all profiles, measuring time, Python memory and file size."""
    tracemalloc.start()
    start = time.perf_counter()
    model = factory()
    model.fit(x, y)
    train_s = time.perf_counter() - start
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    buffer = io.BytesIO()
    joblib.dump(model, buffer)
    sample = x.iloc[[0]]
    return model, {
        "training_time_ms": train_s * 1000,
        "peak_training_memory_kib": peak / 1024,
        "serialised_size_kib": buffer.getbuffer().nbytes / 1024,
        "single_prediction": time_per_prediction_ms(lambda: model.predict(sample)),
    }


FEATURE_SETS = {
    "v3_7_features": FEATURES,
    "v4_8_features": FEATURES + ("insecure_service_count",),
}


def evaluate(frame, features) -> tuple[dict, dict, dict]:
    x = frame.loc[:, list(features)].astype(int).reset_index(drop=True)
    y = frame["risk_level"].reset_index(drop=True)
    results, predictions, fitted = {}, {}, {}
    for name, factory in (("decision_tree", make_decision_tree),
                          ("random_forest", make_random_forest)):
        predictions[name] = loo_predict(factory, x, y)
        results[name] = score(y, predictions[name])
        fitted[name], results[name]["resources"] = resource_profile(factory, x, y)
    tree = fitted["decision_tree"]
    results["decision_tree"]["structure"] = {
        "depth": int(tree.get_depth()),
        "leaves": int(tree.get_n_leaves()),
        "rules_text": export_text(tree, feature_names=list(features)),
        "feature_importance": dict(zip(features, map(float, tree.feature_importances_))),
    }
    results["random_forest"]["structure"] = {
        "trees": len(fitted["random_forest"].estimators_),
        "feature_importance": dict(zip(
            features, map(float, fitted["random_forest"].feature_importances_))),
    }
    return results, predictions, fitted


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=PROJECT_ROOT / "data" / "model_comparison_v2.json")
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"Refusing to replace {args.output}")

    frame = load_profiles().reset_index(drop=True)
    y = frame["risk_level"]
    observed = frame["observed_services"]

    rule_predictions = [rule_prediction(s) for s in observed]
    rules = score(y, rule_predictions)
    rules["resources"] = {
        "training_time_ms": 0.0, "peak_training_memory_kib": 0.0,
        "serialised_size_kib": 0.0,
        "single_prediction": time_per_prediction_ms(
            lambda: rule_prediction(observed.iloc[0])),
    }

    sets, per_profile = {}, [
        {"profile_id": p, "label": t, "rule_baseline": r}
        for p, t, r in zip(frame["profile_id"], y, rule_predictions)
    ]
    for set_name, features in FEATURE_SETS.items():
        results, predictions, _ = evaluate(frame, features)
        sets[set_name] = {"features": list(features), "results": results}
        for i, row in enumerate(per_profile):
            for model, values in predictions.items():
                row[f"{model}_{set_name}"] = values[i]

    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    output = {
        "experiment": "exposure-model-comparison-v2",
        "data_file": DATA_PATH.relative_to(PROJECT_ROOT).as_posix(),
        "profiles": len(frame),
        "class_counts": y.value_counts().to_dict(),
        "validation": "leave_one_profile_out",
        "scikit_learn_version": sklearn.__version__,
        "process_peak_rss_mib": peak_rss / (1024 * 1024 if sys.platform == "darwin" else 1024),
        "timing_repeats": TIMING_REPEATS,
        "rule_baseline": rules,
        "feature_sets": sets,
        "per_profile_predictions": per_profile,
        "interpretation": (
            "Internal lab policy-reproduction comparison on 21 profiles. Labels "
            "and features derive from the same observed service indicators, so "
            "the rule baseline is expected to score highly; insecure_service_count "
            "summarises the same indicators the labels use. Differences of two or "
            "three profiles are within noise. Not a real-device accuracy estimate."
        ),
    }
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")

    def show(name, r):
        print(f"== {name}: acc {r['accuracy']:.3f}  bal-acc {r['balanced_accuracy']:.3f}  "
              f"macro-F1 {r['macro_f1']:.3f}")
        for label in LABELS:
            c = r["per_class"][label]
            print(f"   {label:6} P {c['precision']:.2f} R {c['recall']:.2f} "
                  f"F1 {c['f1']:.2f} n={c['support']}")
        print(f"   confusion (rows low/med/high): {r['confusion_matrix']}")
        res = r["resources"]
        print(f"   predict {res['single_prediction']['median_ms']:.4f} ms  "
              f"train {res['training_time_ms']:.1f} ms  "
              f"mem {res['peak_training_memory_kib']:.0f} KiB  "
              f"size {res['serialised_size_kib']:.1f} KiB")

    print(f"{len(frame)} profiles, leave-one-profile-out, sklearn {sklearn.__version__}\n")
    show("rule_baseline", rules)
    for set_name, data in sets.items():
        for model, r in data["results"].items():
            show(f"{model} [{set_name}]", r)
        print(f"\nDecision Tree rules [{set_name}]:\n"
              + data["results"]["decision_tree"]["structure"]["rules_text"])
    print(f"Saved: {args.output}")


if __name__ == "__main__":
    main()
