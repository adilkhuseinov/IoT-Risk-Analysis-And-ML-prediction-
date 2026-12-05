import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_ROOT = (
    PROJECT_ROOT
    / "data"
    / "external"
    / "unsw_nb15"
    / "Training and Testing Sets"
)

TRAIN_PATH = DATA_ROOT / "UNSW_NB15_training-set.csv"
TEST_PATH = DATA_ROOT / "UNSW_NB15_testing-set.csv"

MODEL_PATH = PROJECT_ROOT / "data" / "unsw_behavior_model.joblib"
METRICS_PATH = PROJECT_ROOT / "data" / "unsw_behavior_metrics.json"

EXCLUDED_COLUMNS = {
    "id",
    "attack_cat",
    "label",
}


def prepare_dataframe(dataframe):
    dataframe = dataframe.drop(
        columns=[
            column
            for column in EXCLUDED_COLUMNS
            if column in dataframe.columns
        ]
    )

    numeric_columns = dataframe.select_dtypes(
        include=["number"]
    ).columns.tolist()

    categorical_columns = dataframe.select_dtypes(
        include=["object"]
    ).columns.tolist()

    dataframe[numeric_columns] = dataframe[numeric_columns].fillna(0)
    dataframe[categorical_columns] = (
        dataframe[categorical_columns].fillna("-")
    )

    return dataframe, numeric_columns, categorical_columns


def main():
    train_data = pd.read_csv(TRAIN_PATH)
    test_data = pd.read_csv(TEST_PATH)

    y_train = train_data["label"]
    y_test = test_data["label"]

    x_train, numeric_columns, categorical_columns = prepare_dataframe(
        train_data.drop(columns=["label"])
    )
    x_test, _, _ = prepare_dataframe(
        test_data.drop(columns=["label"])
    )

    feature_columns = numeric_columns + categorical_columns

    preprocessor = ColumnTransformer(
        transformers=[
            (
                "numeric",
                "passthrough",
                numeric_columns,
            ),
            (
                "categorical",
                OneHotEncoder(
                    handle_unknown="ignore",
                    sparse_output=False,
                ),
                categorical_columns,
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
                    class_weight="balanced",
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )

    pipeline.fit(x_train[feature_columns], y_train)

    predictions = pipeline.predict(x_test[feature_columns])

    report = classification_report(
        y_test,
        predictions,
        output_dict=True,
        zero_division=0,
    )

    matrix = confusion_matrix(y_test, predictions).tolist()

    metrics = {
        "dataset": "UNSW-NB15",
        "target": "normal versus attack",
        "training_rows": len(x_train),
        "testing_rows": len(x_test),
        "feature_columns": feature_columns,
        "classification_report": report,
        "confusion_matrix": matrix,
    }

    joblib.dump(
        {
            "pipeline": pipeline,
            "feature_columns": feature_columns,
            "model_version": "unsw-nb15-rf-v1",
        },
        MODEL_PATH,
    )

    METRICS_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    print("UNSW-NB15 model trained.")
    print(classification_report(y_test, predictions))
    print("Confusion matrix:")
    print(matrix)


if __name__ == "__main__":
    main()
