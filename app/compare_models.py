import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"

METRIC_FILES = [
    DATA_DIR / "ton_iot_behavior_metrics.json",
    DATA_DIR / "n_baiot_behavior_metrics.json",
    DATA_DIR / "unsw_behavior_metrics.json",
    DATA_DIR / "ciciot2023_behavior_metrics.json",
]


def main():
    print(
        f"{'Dataset':<20}"
        f"{'Accuracy':>12}"
        f"{'Macro F1':>12}"
        f"{'Rows':>12}"
    )
    print("-" * 56)

    for path in METRIC_FILES:
        if not path.exists():
            print(f"{path.name}: missing")
            continue

        metrics = json.loads(
            path.read_text(encoding="utf-8")
        )

        report = metrics["classification_report"]

        accuracy = report.get("accuracy", 0)
        macro_f1 = report["macro avg"]["f1-score"]

        rows = (
            metrics.get("testing_rows")
            or metrics.get("test_rows")
            or "-"
        )

        dataset_name = metrics.get(
            "dataset",
            path.stem,
        )

        print(
            f"{dataset_name[:20]:<20}"
            f"{accuracy:>12.3f}"
            f"{macro_f1:>12.3f}"
            f"{str(rows):>12}"
        )


if __name__ == "__main__":
    main()
