from pathlib import Path

import joblib
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = PROJECT_ROOT / "data" / "risk_model.joblib"


def predict_risk(features: dict) -> dict:
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained model not found. Run app/train_model.py first."
        )

    model_package = joblib.load(MODEL_PATH)
    model = model_package["model"]
    feature_columns = model_package["feature_columns"]
    model_version = model_package["model_version"]

    input_data = pd.DataFrame(
        [
            {
                column: features.get(column, 0)
                for column in feature_columns
            }
        ]
    )

    prediction = model.predict(input_data)[0]
    probabilities = model.predict_proba(input_data)[0]

    confidence = float(max(probabilities))

    probability_by_class = {
        class_name: float(probability)
        for class_name, probability in zip(
            model.classes_,
            probabilities,
        )
    }

    return {
        "risk_level": prediction,
        "confidence": confidence,
        "probabilities": probability_by_class,
        "model_version": model_version,
    }
