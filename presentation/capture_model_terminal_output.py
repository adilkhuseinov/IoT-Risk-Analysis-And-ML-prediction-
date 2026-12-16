"""Read saved v4 metrics and scan evidence for Chapter 4 terminal figures."""

from __future__ import annotations

import csv
import json
import sqlite3
import sys
from pathlib import Path


APP_ROOT = Path("/home/parallels/Desktop/IoT-Risk")
REVIEW_ROOT = Path("/media/psf/Home/Desktop/Investigation/IoT-Risk-Future-Training/data")
sys.path.insert(0, str(APP_ROOT))


def metrics() -> None:
    path = APP_ROOT / "data/exposure_model_v4_metrics.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    comparison = json.loads((APP_ROOT / "data/model_comparison_v2.json").read_text(encoding="utf-8"))
    count = report["profile_count"]
    correct = round(report["accuracy"] * count)
    high = report["classification_report"]["high"]
    print("source: saved v4 evaluation; simulated Docker profiles")
    print(f"model: {report['model_version']}")
    print(f"validation: {report['validation']}")
    print(f"reviewed profiles: {count}")
    print(f"correct classifications: {correct}/{count} ({report['accuracy']:.1%})")
    print(f"macro F1: {report['classification_report']['macro avg']['f1-score']:.3f}")
    print(f"High recall: {round(high['recall'] * high['support'])}/{int(high['support'])} ({high['recall']:.1%})")
    print(f"feature columns: {len(report['feature_columns'])}")
    print(f"scikit-learn: {report['scikit_learn_version']}")
    v3_rf = comparison["feature_sets"]["v3_7_features"]["results"]["random_forest"]["accuracy"]
    v4_tree = comparison["feature_sets"]["v4_8_features"]["results"]["decision_tree"]["accuracy"]
    rule_baseline = comparison["rule_baseline"]["accuracy"]
    print(f"comparison v3 Random Forest: {round(v3_rf * count)}/{count}")
    print(f"comparison v4 Decision Tree: {round(v4_tree * count)}/{count}")
    print(f"comparison rule baseline: {round(rule_baseline * count)}/{count}")


def inference() -> None:
    from app.dashboard import load_devices
    from app.exposure_inference import experimental_exposure

    connection = sqlite3.connect(APP_ROOT / "data/iot_risk.db")
    connection.row_factory = sqlite3.Row
    devices = load_devices(connection, 14)
    connection.close()
    scan = {"target_range": "172.28.0.0/24", "scan_mode": "nmap"}
    print("source: live v4 inference from saved scan-14 service observations")
    for address in ("172.28.0.40", "172.28.0.20"):
        device = next(row for row in devices if row["ip_address"] == address)
        result = experimental_exposure(scan, device)
        print(f"{address}: status={result['status']}, class={result['prediction'] or 'Unavailable'}")
        print(f"  model={result['model_version'] or 'none'}, score={result['class_score'] if result['class_score'] is not None else 'none'}")
        print(f"  note={result['reason']}")


def review() -> None:
    review_path = REVIEW_ROOT / "SCENARIO_INTEGRATED_ASSISTANT_SUFFICIENCY_REVIEW_20261210.csv"
    queue_path = REVIEW_ROOT / "scenario_integrated_review_queue_20261209.csv"
    with review_path.open(newline="", encoding="utf-8") as handle:
        reviews = list(csv.DictReader(handle))
    with queue_path.open(newline="", encoding="utf-8") as handle:
        queue = list(csv.DictReader(handle))
    print("source: saved integrated sufficiency review and human queue")
    print(f"review rows: {len(reviews)}")
    print(f"assistant deferred: {sum(row['assistant_sufficiency_decision'] == 'defer_final_combined_label' for row in reviews)}")
    print(f"review final labels blank: {sum(not row['final_combined_label'] for row in reviews)}")
    print(f"human decisions blank: {sum(not row['human_decision'] for row in queue)}")
    print(f"queue final labels blank: {sum(not row['final_combined_label'] for row in queue)}")
    print("combined-risk model trained: no")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    print(f"$ python3 presentation/capture_model_terminal_output.py {mode}")
    if mode == "metrics":
        metrics()
    elif mode == "inference":
        inference()
    elif mode == "review":
        review()
    else:
        raise SystemExit("Usage: capture_model_terminal_output.py {metrics|inference|review}")
