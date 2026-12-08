"""Train an exploratory benign/recon/other-attack CICIoT2023 model.

Whole attack scenarios and benign capture files are held out before sampling.
This model uses CICIoT2023 features, not the live Zeek adapter's feature set.
"""

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline


ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "data" / "ciciot2023_sample.csv"
MODEL = ROOT / "data" / "ciciot2023_recon_model.joblib"
METRICS = ROOT / "data" / "ciciot2023_recon_metrics.json"
LABELS = ["benign", "recon", "other_attack"]
METADATA = {"behaviour_label", "scenario", "source_file"}
SEED = 42


def target(scenario: pd.Series) -> pd.Series:
    return pd.Series(
        np.select(
            [
                scenario.eq("Benign_Final"),
                scenario.str.startswith("Recon-") | scenario.eq("VulnerabilityScan"),
            ],
            ["benign", "recon"],
            default="other_attack",
        ),
        index=scenario.index,
    )


def split_groups(frame: pd.DataFrame, labels: pd.Series) -> tuple[pd.Series, dict]:
    benign_files = sorted(frame.loc[labels.eq("benign"), "source_file"].unique())
    recon_scenarios = sorted(frame.loc[labels.eq("recon"), "scenario"].unique())
    other_scenarios = sorted(frame.loc[labels.eq("other_attack"), "scenario"].unique())
    if len(benign_files) < 3 or len(recon_scenarios) < 3 or len(other_scenarios) < 3:
        raise ValueError("Need at least three independent groups per class")

    _, held_benign = train_test_split(
        benign_files, test_size=0.25, random_state=SEED,
    )
    _, held_recon = train_test_split(
        recon_scenarios, test_size=0.40, random_state=SEED,
    )
    _, held_other = train_test_split(
        other_scenarios, test_size=0.25, random_state=SEED,
    )
    test_mask = (
        (labels.eq("benign") & frame["source_file"].isin(held_benign))
        | (labels.eq("recon") & frame["scenario"].isin(held_recon))
        | (labels.eq("other_attack") & frame["scenario"].isin(held_other))
    )
    if set(labels[test_mask]) != set(LABELS) or set(labels[~test_mask]) != set(LABELS):
        raise ValueError("Both partitions need all three classes")
    return test_mask, {
        "benign_files": sorted(held_benign),
        "recon_scenarios": sorted(held_recon),
        "other_attack_scenarios": sorted(held_other),
    }


def main() -> None:
    for output in (MODEL, METRICS):
        if output.exists():
            raise FileExistsError(f"Refusing to replace existing result: {output}")

    frame = pd.read_csv(SOURCE)
    required = {"behaviour_label", "scenario", "source_file"}
    if missing := required - set(frame.columns):
        raise ValueError(f"Missing metadata: {sorted(missing)}")
    labels = target(frame["scenario"])
    expected_binary = labels.ne("benign").astype(int)
    if not frame["behaviour_label"].eq(expected_binary).all():
        raise ValueError("Scenario groups disagree with the original binary labels")
    if frame["source_file"].isna().any() or frame["scenario"].isna().any():
        raise ValueError("Missing capture provenance")

    test_mask, held_out = split_groups(frame, labels)
    train_mask = ~test_mask
    training_counts = labels[train_mask].value_counts()
    per_class = int(training_counts.min())
    selected = []
    for label in LABELS:
        candidates = frame.index[train_mask & labels.eq(label)]
        selected.extend(
            pd.Series(candidates).sample(n=per_class, random_state=SEED).tolist()
        )
    selected = sorted(selected)

    feature_columns = [col for col in frame.columns if col not in METADATA]
    features = frame[feature_columns].apply(pd.to_numeric, errors="coerce")
    features = features.replace([np.inf, -np.inf], np.nan)
    features = features.clip(-1_000_000_000_000, 1_000_000_000_000)
    model = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("classifier", RandomForestClassifier(
            n_estimators=150,
            max_depth=20,
            random_state=SEED,
            n_jobs=-1,
        )),
    ])
    model.fit(features.loc[selected], labels.loc[selected])
    predictions = model.predict(features.loc[test_mask])
    truth = labels.loc[test_mask]
    report = classification_report(
        truth, predictions, labels=LABELS, output_dict=True, zero_division=0,
    )
    held_scenario_results = {}
    for scenario in sorted(frame.loc[test_mask, "scenario"].unique()):
        positions = frame.loc[test_mask, "scenario"].eq(scenario).to_numpy()
        held_scenario_results[scenario] = {
            "rows": int(positions.sum()),
            "correct": int((predictions[positions] == truth.to_numpy()[positions]).sum()),
        }

    metrics = {
        "status": "exploratory_separate_behavior_model",
        "source_file": SOURCE.relative_to(ROOT).as_posix(),
        "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        "target": "benign / recon / other_attack",
        "class_mapping": {
            "benign": ["Benign_Final"],
            "recon": sorted(frame.loc[labels.eq("recon"), "scenario"].unique()),
            "other_attack": "all remaining attack scenarios",
        },
        "split": "hold out benign source files and whole attack scenarios before balancing",
        "seed": SEED,
        "held_out": held_out,
        "source_class_counts": labels.value_counts().to_dict(),
        "available_training_counts": training_counts.to_dict(),
        "sampled_training_counts": labels.loc[selected].value_counts().to_dict(),
        "test_counts": truth.value_counts().to_dict(),
        "feature_columns": feature_columns,
        "classification_report": report,
        "confusion_matrix_labels": LABELS,
        "confusion_matrix": confusion_matrix(truth, predictions, labels=LABELS).tolist(),
        "held_out_scenario_results": held_scenario_results,
        "scikit_learn_version": sklearn.__version__,
        "dashboard_ready": False,
        "interpretation": (
            "Evaluation holds out complete source files or attack scenarios. "
            "These are flow-behaviour classes, not device risk levels. "
            "The feature schema is not produced by the live Zeek adapter."
        ),
    }
    joblib.dump({
        "pipeline": model,
        "feature_columns": feature_columns,
        "classes": LABELS,
        "model_version": "ciciot2023-recon-rf-v1-exploratory",
    }, MODEL)
    with METRICS.open("x", encoding="utf-8") as output:
        json.dump(metrics, output, indent=2)
        output.write("\n")
    print(f"Training rows: {len(selected)}; held-out rows: {len(truth)}")
    print(f"Held-out Recon scenarios: {held_out['recon_scenarios']}")
    print(classification_report(truth, predictions, labels=LABELS, zero_division=0))
    print("Confusion matrix (benign, recon, other_attack):")
    print(metrics["confusion_matrix"])


if __name__ == "__main__":
    main()
