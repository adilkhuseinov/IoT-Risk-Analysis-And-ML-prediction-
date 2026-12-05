import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = (
    PROJECT_ROOT
    / "data"
    / "external"
    / "ton_iot"
    / "Train_Test_Network_dataset"
    / "train_test_network.csv"
)
MODEL_PATH = PROJECT_ROOT / "data" / "ton_iot_behavior_model.joblib"
METRICS_PATH = PROJECT_ROOT / "data" / "ton_iot_behavior_metrics.json"

NUMERIC_FEATURES = [
    "src_port",
    "dst_port",
    "duration",
    "src_bytes",
    "dst_bytes",
    "missed_bytes",
    "src_pkts",
    "src_ip_bytes",
    "dst_pkts",
    "dst_ip_bytes",
    "dns_qclass",
    "dns_qtype",
    "dns_rcode",
    "http_request_body_len",
    "http_response_body_len",
    "http_status_code",
]

CATEGORICAL_FEATURES = [
    "proto",
    "service",
    "conn_state",
    "ssl_version",
    "http_method",
    "http_version",
]

FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES


def main():
    dataframe = pd.read_csv(DATASET_PATH)

    dataframe = dataframe[FEATURES + ["label", "src_ip"]].copy()
    dataframe = dataframe.fillna(
        {
            column: 0
            for column in NUMERIC_FEATURES
        }
        | {
            column: "-"
            for column in CATEGORICAL_FEATURES
        }
    )

    splitter = GroupShuffleSplit(
        n_splits=50,
        test_size=0.20,
        random_state=42,
    )

    selected_split = None

    for train_indexes, test_indexes in splitter.split(
        dataframe[FEATURES],
        dataframe["label"],
        groups=dataframe["src_ip"],
    ):
        train_labels = dataframe.iloc[train_indexes]["label"]
        test_labels = dataframe.iloc[test_indexes]["label"]

        if train_labels.nunique() == 2 and test_labels.nunique() == 2:
            selected_split = train_indexes, test_indexes
            break

    if selected_split is None:
        raise RuntimeError(
            "Could not find a source-grouped split containing both classes."
        )

    train_indexes, test_indexes = selected_split

    x_train = dataframe.iloc[train_indexes][FEATURES]
    x_test = dataframe.iloc[test_indexes][FEATURES]
    y_train = dataframe.iloc[train_indexes]["label"]
    y_test = dataframe.iloc[test_indexes]["label"]

    preprocessor = ColumnTransformer(
        transformers=[
            (
                "numeric",
                "passthrough",
                NUMERIC_FEATURES,
            ),
            (
                "categorical",
                OneHotEncoder(
                    handle_unknown="ignore",
                    sparse_output=False,
                ),
                CATEGORICAL_FEATURES,
            ),
        ]
    )

    pipeline = Pipeline(
        steps=[
            ("preprocessor", preprocessor),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=150,
                    max_depth=20,
                    random_state=42,
                    class_weight="balanced",
                    n_jobs=-1,
                ),
            ),
        ]
    )

    pipeline.fit(x_train, y_train)
    predictions = pipeline.predict(x_test)

    report = classification_report(
        y_test,
        predictions,
        output_dict=True,
        zero_division=0,
    )

    matrix = confusion_matrix(y_test, predictions).tolist()

    metrics = {
        "dataset": "ToN_IoT train_test_network.csv",
        "features": FEATURES,
        "target": "label",
        "split": "source-grouped",
        "training_rows": len(x_train),
        "testing_rows": len(x_test),
        "training_sources": int(dataframe.iloc[train_indexes]["src_ip"].nunique()),
        "testing_sources": int(dataframe.iloc[test_indexes]["src_ip"].nunique()),
        "classification_report": report,
        "confusion_matrix": matrix,
    }

    joblib.dump(
        {
            "pipeline": pipeline,
            "features": FEATURES,
            "model_version": "ton-iot-behaviour-rf-v1",
            "target_meaning": {
                "0": "normal",
                "1": "attack",
            },
        },
        MODEL_PATH,
    )

    METRICS_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    print("ToN_IoT behaviour model trained.")
    print(f"Training rows: {len(x_train)}")
    print(f"Testing rows: {len(x_test)}")
    print(f"Training sources: {dataframe.iloc[train_indexes]['src_ip'].nunique()}")
    print(f"Testing sources: {dataframe.iloc[test_indexes]['src_ip'].nunique()}")
    print()
    print(classification_report(y_test, predictions))
    print("Confusion matrix:")
    print(matrix)


if __name__ == "__main__":
    main()
