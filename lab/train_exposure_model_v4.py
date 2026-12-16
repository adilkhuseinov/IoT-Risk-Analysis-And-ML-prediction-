"""Train and save the v4 scan-exposure model (Random Forest, 8 features).

v4 adds ``insecure_service_count`` to the seven v3 features. It uses the same
21 human-reviewed scan-14 lab profiles and the same forest hyper-parameters.
The result is an internal lab policy-reproduction check, not a real-device
accuracy estimate. Refuses to overwrite an existing artifact.
"""
import hashlib
import json
import sys
from pathlib import Path

import joblib
import sklearn
from sklearn.metrics import (accuracy_score, balanced_accuracy_score,
                             classification_report, confusion_matrix)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import compare_exposure_models as cmp  # noqa: E402

MODEL_VERSION = "scan-exposure-rf-v4-reviewed"
FEATURES = cmp.FEATURE_SETS["v4_8_features"]
ARTIFACT = ROOT / "data/exposure_model_v4.joblib"
METRICS = ROOT / "data/exposure_model_v4_metrics.json"


def main() -> None:
    for path in (ARTIFACT, METRICS):
        if path.exists():
            raise FileExistsError(f"Refusing to replace {path}")
    frame = cmp.load_profiles().reset_index(drop=True)
    x = frame.loc[:, list(FEATURES)].astype(int)
    y = frame["risk_level"]
    predictions = cmp.loo_predict(cmp.make_random_forest, x, y)
    report = classification_report(y, predictions, labels=cmp.LABELS,
                                   output_dict=True, zero_division=0)
    model = cmp.make_random_forest().fit(x, y)
    joblib.dump({
        "model": model, "feature_columns": list(FEATURES),
        "model_version": MODEL_VERSION, "training_scan_id": 14,
        "review_status": "human_review_complete",
        "human_reviewed_profiles": len(frame),
        "pending_human_review_profiles": 0,
    }, ARTIFACT)
    metrics = {
        "status": "human_review_complete",
        "model_version": MODEL_VERSION,
        "artifact_sha256": hashlib.sha256(ARTIFACT.read_bytes()).hexdigest(),
        "source_file": cmp.DATA_PATH.relative_to(ROOT).as_posix(),
        "source_sha256": hashlib.sha256(cmp.DATA_PATH.read_bytes()).hexdigest(),
        "scan_id": 14, "source_type": "simulated",
        "profile_count": len(frame),
        "class_counts": y.value_counts().to_dict(),
        "feature_columns": list(FEATURES),
        "validation": "leave_one_profile_out",
        "accuracy": float(accuracy_score(y, predictions)),
        "balanced_accuracy": float(balanced_accuracy_score(y, predictions)),
        "classification_report": report,
        "confusion_matrix_labels": list(cmp.LABELS),
        "confusion_matrix": confusion_matrix(y, predictions, labels=cmp.LABELS).tolist(),
        "scikit_learn_version": sklearn.__version__,
        "comparison_file": "data/model_comparison_v2.json",
        "interpretation": (
            "Internal policy-reproduction check on one simulated Docker lab. "
            "insecure_service_count summarises the same indicators the labels "
            "use, so this is not a real-device accuracy estimate."
        ),
    }
    METRICS.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"v4 trained on {len(frame)} profiles; LOO accuracy {metrics['accuracy']:.3f}")
    print("confusion (low/medium/high):", metrics["confusion_matrix"])


if __name__ == "__main__":
    main()
