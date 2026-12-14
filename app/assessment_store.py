"""Persist the experimental ML result for each newly scanned device."""

from __future__ import annotations

import json
from datetime import datetime, timezone


def record_assessment(connection, device_id: int, result: dict) -> None:
    assessed_at = datetime.now(timezone.utc).isoformat()
    connection.execute(
        """
        INSERT INTO exposure_assessment (
            device_id, status, prediction, model_version, class_score, baseline_score,
            profile_id, reason, features_json, path_features_json, assessed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (device_id, result["status"], result["prediction"], result["model_version"],
         result["class_score"], result.get("baseline_score"), result["profile_id"],
         result["reason"], json.dumps(result["features"] or {}, sort_keys=True),
         json.dumps(result["path_features"]), assessed_at),
    )


def read_assessment(connection, device_id: int) -> dict | None:
    row = connection.execute(
        "SELECT * FROM exposure_assessment WHERE device_id = ?", (device_id,),
    ).fetchone()
    if row is None:
        return None
    return {
        "status": row["status"], "prediction": row["prediction"],
        "model_version": row["model_version"], "class_score": row["class_score"],
        "baseline_score": row["baseline_score"], "profile_id": row["profile_id"],
        "reason": row["reason"], "features": json.loads(row["features_json"]),
        "path_features": json.loads(row["path_features_json"]),
        "assessed_at": row["assessed_at"], "assessment_source": "saved",
    }


def assessment_for_device(connection, scan: dict, device: dict) -> dict:
    saved = read_assessment(connection, device["device_id"])
    if saved is not None:
        return saved
    from app.exposure_inference import experimental_exposure

    result = experimental_exposure(scan, device)
    result["assessed_at"] = datetime.now(timezone.utc).isoformat()
    result["assessment_source"] = "recalculated"
    return result
