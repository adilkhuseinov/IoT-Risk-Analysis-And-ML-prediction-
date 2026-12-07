"""Probe the saved ToN_IoT model by swapping only HTTP destination ports.

The altered rows are hypothetical feature vectors, not captured connections.
This test isolates model sensitivity to dst_port; it does not measure accuracy.
"""

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

import joblib
import pandas as pd


ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "data" / "ton_iot_behavior_model.joblib"
PORT_SWAP = {80: 8080, 8080: 80}


def count_source_labels(dataset_path: Path) -> dict:
    source = pd.read_csv(
        dataset_path,
        usecols=["service", "dst_port", "label"],
        low_memory=False,
    )
    source["dst_port"] = pd.to_numeric(source["dst_port"], errors="coerce")

    def label_counts(rows: pd.DataFrame) -> dict:
        return {
            str(label): int(count)
            for label, count in sorted(rows["label"].value_counts().items())
        }

    counts = {
        "all_ports": {
            "all_services": label_counts(source),
            "http_only": label_counts(source[source["service"] == "http"]),
        }
    }
    source = source[source["dst_port"].isin(PORT_SWAP)]
    for port in PORT_SWAP:
        on_port = source[source["dst_port"] == port]
        http = on_port[on_port["service"] == "http"]
        counts[str(port)] = {
            "all_services": label_counts(on_port),
            "http_only": label_counts(http),
        }
    return counts


def analyze(features_path: Path, dataset_path: Path) -> tuple[list[dict], dict]:
    package = joblib.load(MODEL_PATH)
    frame = pd.read_csv(features_path, keep_default_na=False)
    required = {"uid", "src_ip", "dst_ip", *package["features"]}
    if missing := required - set(frame.columns):
        raise ValueError(f"Missing lab columns: {sorted(missing)}")
    if frame["uid"].duplicated().any():
        raise ValueError("Connection UIDs must be unique")
    http = frame[
        frame["service"].eq("http") & frame["dst_port"].isin(PORT_SWAP)
    ].copy()
    if http.empty or set(http["dst_port"]) != set(PORT_SWAP):
        raise ValueError("Need captured HTTP flows on both ports 80 and 8080")

    original = http[package["features"]].copy()
    altered = original.copy()
    altered["dst_port"] = altered["dst_port"].map(PORT_SWAP)
    model = package["pipeline"]
    classes = list(model.classes_)
    if set(classes) != {0, 1}:
        raise ValueError(f"Expected binary normal/attack model, got {classes}")
    attack_index = classes.index(1)
    original_labels = model.predict(original)
    altered_labels = model.predict(altered)
    original_scores = model.predict_proba(original)[:, attack_index]
    altered_scores = model.predict_proba(altered)[:, attack_index]
    meaning = package["target_meaning"]

    rows = []
    by_port = defaultdict(Counter)
    for (_, flow), old_label, new_label, old_score, new_score in zip(
        http.iterrows(), original_labels, altered_labels,
        original_scores, altered_scores, strict=True,
    ):
        old_port = int(flow["dst_port"])
        old_name = meaning[str(int(old_label))]
        new_name = meaning[str(int(new_label))]
        changed = old_name != new_name
        by_port[old_port]["flows"] += 1
        by_port[old_port]["prediction_flips"] += changed
        by_port[old_port][f"original_{old_name}"] += 1
        by_port[old_port][f"altered_{new_name}"] += 1
        rows.append({
            "uid": flow["uid"],
            "dst_ip": flow["dst_ip"],
            "original_dst_port": old_port,
            "altered_dst_port": PORT_SWAP[old_port],
            "http_method": flow["http_method"],
            "http_status_code": int(flow["http_status_code"]),
            "original_prediction": old_name,
            "altered_prediction": new_name,
            "prediction_flipped": changed,
            "original_attack_score_uncalibrated": round(float(old_score), 6),
            "altered_attack_score_uncalibrated": round(float(new_score), 6),
        })

    summary = {
        "model_version": package["model_version"],
        "lab_feature_file": str(features_path),
        "source_dataset_file": str(dataset_path),
        "flow_count": len(rows),
        "prediction_flips": sum(row["prediction_flipped"] for row in rows),
        "by_original_port": {
            str(port): dict(sorted(counts.items()))
            for port, counts in sorted(by_port.items())
        },
        "source_dataset_label_counts": count_source_labels(dataset_path),
        "interpretation": (
            "Only dst_port was changed in the hypothetical feature vectors. "
            "This is model sensitivity evidence, not an accuracy estimate or "
            "a valid real-world counterfactual connection."
        ),
    }
    return rows, summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", type=Path, required=True)
    parser.add_argument("--source-dataset", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not args.output_dir.is_dir():
        raise NotADirectoryError(args.output_dir)
    predictions_path = args.output_dir / "port_swaps.csv"
    summary_path = args.output_dir / "summary.json"
    if predictions_path.exists() or summary_path.exists():
        raise FileExistsError("Refusing to replace existing port sensitivity analysis")

    rows, summary = analyze(args.features, args.source_dataset)
    with predictions_path.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(
            output, fieldnames=list(rows[0]), lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)
    with summary_path.open("x", encoding="utf-8") as output:
        json.dump(summary, output, indent=2)
        output.write("\n")
    print(f"HTTP flows checked: {summary['flow_count']}")
    print(f"Prediction flips: {summary['prediction_flips']}")
    for port, counts in summary["by_original_port"].items():
        print(f"Original port {port}: {counts}")
    print(f"Summary: {summary_path}")


if __name__ == "__main__":
    main()
