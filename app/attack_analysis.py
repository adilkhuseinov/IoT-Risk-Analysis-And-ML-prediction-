"""Validated, read-only attack-family inference for saved Zeek lab captures."""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd
import sklearn

from app.database import DATA_DIR, get_connection

NUMERIC_FEATURES = ["src_port", "dst_port", "duration", "src_bytes", "dst_bytes",
                    "missed_bytes", "src_pkts", "src_ip_bytes", "dst_pkts", "dst_ip_bytes",
                    "dns_qclass", "dns_qtype", "dns_rcode", "http_request_body_len",
                    "http_response_body_len", "http_status_code"]
CATEGORICAL_FEATURES = ["proto", "service", "conn_state", "ssl_version",
                        "http_method", "http_version"]
FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES
ARTIFACT = DATA_DIR / "ton_iot_attack_multiclass_v4.joblib"
METRICS = DATA_DIR / "ton_iot_attack_multiclass_v4_metrics.json"


@lru_cache(maxsize=1)
def model_bundle() -> tuple[dict, dict]:
    metrics = json.loads(METRICS.read_text(encoding="utf-8"))
    if hashlib.sha256(ARTIFACT.read_bytes()).hexdigest() != metrics["artifact_sha256"]:
        raise ValueError("Attack model artifact hash mismatch")
    bundle = joblib.load(ARTIFACT)
    if (bundle["features"] != FEATURES or metrics["feature_columns"] != FEATURES
            or bundle["model_version"] != metrics["model_version"]
            or sklearn.__version__ != metrics["scikit_learn_version"]
            or set(bundle["pipeline"].classes_) != set(metrics["categories"])):
        raise ValueError("Attack model schema or category mismatch")
    return bundle, metrics


def capture_root(configured: str | None = None) -> Path:
    if configured:
        return Path(configured).expanduser().resolve()
    sibling = DATA_DIR.parent.parent / "IoT-Risk-Future-Training/data/external/lab-captures"
    shared = Path("/media/psf/Home/Desktop/Investigation/IoT-Risk-Future-Training/data/external/lab-captures")
    if sibling.is_dir():
        return sibling.resolve()
    if shared.is_dir():
        return shared.resolve()
    return (DATA_DIR.parent / "lab-captures").resolve()


def available_log_dirs(root: Path) -> list[str]:
    if not root.is_dir():
        return []
    found = []
    for path in root.rglob("conn.log"):
        if len(found) >= 1000:
            break
        if path.is_file():
            try:
                found.append(str(path.parent.resolve().relative_to(root.resolve())))
            except ValueError:
                continue
    return sorted(set(found))


def resolve_log_dir(root: Path, selection: str) -> Path:
    if not selection or Path(selection).is_absolute():
        raise ValueError("Select a saved Zeek log directory under the configured capture root")
    root = root.resolve()
    directory = (root / selection).resolve()
    if directory == root or not directory.is_relative_to(root) or not directory.is_dir():
        raise ValueError("Selected log directory is outside the configured capture root")
    if not (directory / "conn.log").is_file():
        raise ValueError("Selected directory has no conn.log")
    return directory


def capture_digest(directory: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(directory.glob("*.log")):
        name = path.name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Invalid {name}")
        digest.update(name.encode("ascii") + b"\0")
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
    return digest.hexdigest()


def infer_rows(rows: list[dict]) -> tuple[list[dict], str]:
    bundle, metrics = model_bundle()
    pipeline = bundle["pipeline"]
    confidence_threshold = float(metrics.get("confidence_threshold", 0.65))
    frame = pd.DataFrame(rows, columns=FEATURES)
    predictions = pipeline.predict(frame)
    scores = pipeline.predict_proba(frame)
    classes = list(pipeline.classes_)
    encoder = pipeline.named_steps["preprocessor"].named_transformers_["categorical"]
    known_values = {name: set(values) for name, values in
                    zip(CATEGORICAL_FEATURES, encoder.categories_)}
    results = []
    for row, prediction, probabilities in zip(rows, predictions, scores):
        category = str(prediction)
        compatible = all(row[name] in known_values[name] for name in CATEGORICAL_FEATURES)
        class_score = float(probabilities[classes.index(category)])
        supported = (
            compatible
            and class_score >= confidence_threshold
            and bool(metrics["per_category"][category]["supported"])
        )
        if supported:
            reason = "Internal evaluation gate passed; verify the suspected attack before acting."
        elif not compatible:
            reason = "Input has categorical values absent from training."
        elif class_score < confidence_threshold:
            reason = f"Class score below the {confidence_threshold:.2f} display threshold."
        else:
            reason = "This category did not pass the internal evaluation gate."
        results.append({
            "uid": row["uid"], "start_time_utc": row["start_time_utc"],
            "src_ip": row["src_ip"], "dst_ip": row["dst_ip"],
            "dst_port": int(row["dst_port"]), "service": row["service"],
            "raw_category": category, "category": category if supported else None,
            "status": "supported" if supported else "unavailable",
            "class_score": class_score,
            "reason": reason,
        })
    return results, bundle["model_version"]


def import_capture(root: Path, selection: str, user_id: int) -> int:
    from app.zeek_to_ton_features import convert

    directory = resolve_log_dir(root, selection)
    before = capture_digest(directory)
    rows = convert(directory)  # Full validation before any database write.
    results, version = infer_rows(rows)
    if capture_digest(directory) != before:
        raise ValueError("Capture changed during import")
    with get_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO attack_capture (relative_dir, capture_sha256, model_version, "
            "flow_count, imported_by) VALUES (?, ?, ?, ?, ?)",
            (str(directory.relative_to(root.resolve())), before, version, len(results), user_id),
        )
        capture_id = cursor.lastrowid
        connection.executemany(
            "INSERT INTO attack_flow (capture_id, uid, start_time_utc, src_ip, dst_ip, "
            "dst_port, service, raw_category, category, evaluation_status, class_score, reason) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(capture_id, item["uid"], item["start_time_utc"], item["src_ip"],
              item["dst_ip"], item["dst_port"], item["service"], item["raw_category"],
              item["category"], item["status"], item["class_score"], item["reason"])
             for item in results],
        )
    return capture_id
