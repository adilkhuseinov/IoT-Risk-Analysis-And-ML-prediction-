import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = PROJECT_ROOT / "data" / "training_data.csv"
MODEL_PATH = PROJECT_ROOT / "data" / "risk_model.joblib"
METRICS_PATH = PROJECT_ROOT / "data" / "model_metrics.json"

FEATURE_COLUMNS = [
    "identity_confidence",
    "open_port_count",
    "service_count",
    "has_telnet",
    "has_ftp",
    "has_http",
    "has_https",
    "has_remote_admin",
    "insecure_service_count",
    "unknown_service_count",
]

TARGET_COLUMN = "risk_level"


def main():
    dataframe = pd.read_csv(DATASET_PATH)

    x = dataframe[FEATURE_COLUMNS]
    y = dataframe[TARGET_COLUMN]

    x_train, x_test, y_train, y_test = train_test_split(
        x,
        y,
        test_size=0.25,
        random_state=42,
        stratify=y,
    )

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        class_weight="balanced",
    )

    model.fit(x_train, y_train)

    predictions = model.predict(x_test)

    labels = ["low", "medium", "high"]

    report = classification_report(
        y_test,
        predictions,
        labels=labels,
        output_dict=True,
        zero_division=0,
    )

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=labels,
    )

    metrics = {
        "accuracy": accuracy_score(y_test, predictions),
        "classification_report": report,
        "confusion_matrix": matrix.tolist(),
        "labels": labels,
        "feature_columns": FEATURE_COLUMNS,
        "training_rows": len(x_train),
        "testing_rows": len(x_test),
    }

    joblib.dump(
        {
            "model": model,
            "feature_columns": FEATURE_COLUMNS,
            "model_version": "random-forest-v1",
        },
        MODEL_PATH,
    )

    METRICS_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    print("Model trained successfully.")
    print(f"Model saved to: {MODEL_PATH}")
    print(f"Metrics saved to: {METRICS_PATH}")
    print()
    print(classification_report(y_test, predictions, zero_division=0))
    print("Confusion matrix:")
    print(matrix)


if __name__ == "__main__":
    main()
