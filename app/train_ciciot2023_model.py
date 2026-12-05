import numpy as np
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = PROJECT_ROOT / "data" / "ciciot2023_balanced.csv"
MODEL_PATH = PROJECT_ROOT / "data" / "ciciot2023_behavior_model.joblib"
METRICS_PATH = PROJECT_ROOT / "data" / "ciciot2023_behavior_metrics.json"

METADATA_COLUMNS = {
    "behaviour_label",
    "scenario",
    "source_file",
}


def main():
    dataframe = pd.read_csv(DATASET_PATH)

    feature_columns = [
        column
        for column in dataframe.columns
        if column not in METADATA_COLUMNS
    ]

    x = dataframe[feature_columns].apply(
        pd.to_numeric,
        errors="coerce",
    )

    x = x.replace(
        [np.inf, -np.inf],
        np.nan,
    )

    x = x.fillna(0)
    x = x.clip(
        -1_000_000_000_000,
        1_000_000_000_000,
    )

    y = dataframe["behaviour_label"]
    groups = dataframe["source_file"]

    splitter = GroupShuffleSplit(
        n_splits=50,
        test_size=0.25,
        random_state=42,
    )

    selected_split = None

    for train_indexes, test_indexes in splitter.split(
        x,
        y,
        groups=groups,
    ):
        if (
            y.iloc[train_indexes].nunique() == 2
            and y.iloc[test_indexes].nunique() == 2
        ):
            selected_split = train_indexes, test_indexes
            break

    if selected_split is None:
        raise RuntimeError(
            "Could not find a file-grouped split containing both classes."
        )

    train_indexes, test_indexes = selected_split

    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=20,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )

    model.fit(
        x.iloc[train_indexes],
        y.iloc[train_indexes],
    )

    predictions = model.predict(x.iloc[test_indexes])

    report = classification_report(
        y.iloc[test_indexes],
        predictions,
        output_dict=True,
        zero_division=0,
    )

    matrix = confusion_matrix(
        y.iloc[test_indexes],
        predictions,
    ).tolist()

    metrics = {
        "dataset": "CICIoT2023 balanced sample",
        "target": "benign versus attack",
        "feature_columns": feature_columns,
        "training_rows": len(train_indexes),
        "testing_rows": len(test_indexes),
        "training_files": int(
            groups.iloc[train_indexes].nunique()
        ),
        "testing_files": int(
            groups.iloc[test_indexes].nunique()
        ),
        "classification_report": report,
        "confusion_matrix": matrix,
    }

    joblib.dump(
        {
            "model": model,
            "feature_columns": feature_columns,
            "model_version": "ciciot2023-rf-v1",
        },
        MODEL_PATH,
    )

    METRICS_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    print("CICIoT2023 model trained.")
    print(f"Training rows: {len(train_indexes)}")
    print(f"Testing rows: {len(test_indexes)}")
    print()
    print(classification_report(
        y.iloc[test_indexes],
        predictions,
    ))
    print("Confusion matrix:")
    print(matrix)


if __name__ == "__main__":
    main()
