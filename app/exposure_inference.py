"""Experimental service-exposure inference with explicit evidence boundaries."""

from __future__ import annotations

import csv
import hashlib
import json
from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd
import sklearn

from app.features import extract_features


ROOT = Path(__file__).resolve().parent.parent
REVIEW = ROOT / "data/exposure_review_scan_14_working.csv"
METRICS = ROOT / "data/exposure_model_v4_metrics.json"
ARTIFACT = ROOT / "data/exposure_model_v4.joblib"
LAB_RANGE = "172.28.0.0/24"
SUPPORTED_SERVICES = frozenset({"telnet", "ftp", "http", "https", "mqtts", "ssh"})


def service_signature(services: list[dict]) -> tuple[tuple[int, str, str], ...]:
    return tuple(sorted(
        (int(service["port"]), str(service["protocol"]).lower(),
         str(service.get("service_name") or "").lower())
        for service in services
    ))


def reviewed_signature(text: str) -> tuple[tuple[int, str, str], ...]:
    services = []
    for observation in text.split(";"):
        fields = observation.strip().split(maxsplit=2)
        if len(fields) < 2:
            raise ValueError("Invalid reviewed service observation")
        port, protocol = fields[0].split("/", maxsplit=1)
        services.append({"port": int(port), "protocol": protocol,
                         "service_name": fields[1]})
    return service_signature(services)


@lru_cache(maxsize=1)
def reviewed_profiles() -> dict[str, tuple[str, tuple[tuple[int, str, str], ...]]]:
    with REVIEW.open(newline="", encoding="utf-8") as handle:
        return {
            row["ip_address"]: (row["profile_id"], reviewed_signature(row["observed_services"]))
            for row in csv.DictReader(handle) if row["risk_level"] in {"low", "medium", "high"}
        }


@lru_cache(maxsize=1)
def excluded_profiles() -> dict[str, tuple[tuple[int, str, str], ...]]:
    with REVIEW.open(newline="", encoding="utf-8") as handle:
        return {
            row["ip_address"]: reviewed_signature(row["observed_services"])
            for row in csv.DictReader(handle) if not row["risk_level"]
        }


@lru_cache(maxsize=1)
def model_bundle() -> dict:
    metrics = json.loads(METRICS.read_text(encoding="utf-8"))
    # Verify the pickle-based artifact before loading it.
    if hashlib.sha256(ARTIFACT.read_bytes()).hexdigest() != metrics.get("artifact_sha256"):
        raise ValueError("Reviewed v4 artifact hash mismatch")
    bundle = joblib.load(ARTIFACT)
    columns = bundle["feature_columns"]
    if (metrics["status"] != "human_review_complete"
            or hashlib.sha256(REVIEW.read_bytes()).hexdigest() != metrics["source_sha256"]
            or bundle["review_status"] != "human_review_complete"
            or bundle["model_version"] != "scan-exposure-rf-v4-reviewed"
            or bundle["training_scan_id"] != 14
            or bundle["human_reviewed_profiles"] != 21
            or columns != metrics["feature_columns"]
            or list(bundle["model"].feature_names_in_) != columns
            or sklearn.__version__ != metrics["scikit_learn_version"]):
        raise ValueError("Reviewed v4 artifact, schema, or scikit-learn version mismatch")
    return bundle


def experimental_exposure(scan: dict, device: dict) -> dict:
    """Classify supported service evidence, identifying unvalidated estimates."""
    result = {"status": "unavailable", "prediction": None, "model_version": None,
              "profile_id": None, "reason": "No usable service evidence was recorded.",
              "features": None, "class_score": None, "path_features": []}
    services = device.get("services") or []
    if not services:
        return result
    if any(str(service.get("protocol") or "").lower() != "tcp" or
           str(service.get("service_name") or "").lower() not in SUPPORTED_SERVICES
           for service in services):
        result["reason"] = "A recorded service or protocol is outside the exposure model's training features."
        return result
    try:
        observed = service_signature(services)
    except (KeyError, TypeError, ValueError):
        result["reason"] = "Service evidence is incomplete or malformed."
        return result
    in_lab = scan.get("target_range") == LAB_RANGE and scan.get("scan_mode") == "nmap"
    ip_address = device.get("ip_address")
    try:
        excluded_match = in_lab and excluded_profiles().get(ip_address) == observed
        profile = reviewed_profiles().get(ip_address) if in_lab else None
    except (OSError, ValueError, KeyError) as error:
        result["reason"] = f"Reviewed lab profile metadata is unavailable: {error}"
        return result
    if excluded_match:
        result["reason"] = "This exact lab observation was excluded during human label review."
        return result
    reviewed_match = profile is not None and observed == profile[1]
    if reviewed_match:
        result["profile_id"] = profile[0]
    features = extract_features({"services": services})
    try:
        bundle = model_bundle()
        frame = pd.DataFrame([{column: features[column] for column in bundle["feature_columns"]}],
                             columns=bundle["feature_columns"])
        prediction = str(bundle["model"].predict(frame)[0]).lower()
        if prediction not in {"low", "medium", "high"}:
            raise ValueError("Unexpected exposure class")
        explanation = explain_forest(bundle["model"], frame, prediction)
    except (OSError, KeyError, ValueError, TypeError, ImportError, AttributeError) as error:
        result["reason"] = f"Reviewed v4 model could not be loaded: {error}"
        return result
    result.update(status="available" if reviewed_match else "candidate", prediction=prediction,
                  model_version=bundle["model_version"],
                  features={column: features[column] for column in bundle["feature_columns"]},
                  **explanation, reason=(
                      "Matches a reviewed lab profile; internal experiment."
                      if reviewed_match else
                      "Experimental estimate outside the reviewed lab profiles; this model has not been validated for this device."
                  ))
    return result


def explain_forest(model, frame, predicted_class: str) -> dict:
    """Attribute the class score to split steps on each tree's actual path."""
    import numpy as np

    row = frame.to_numpy()[0]
    class_index = list(model.classes_).index(predicted_class)
    contributions = np.zeros(len(frame.columns), dtype=float)
    baselines = []
    for estimator in model.estimators_:
        tree = estimator.tree_
        node = 0
        baseline = tree.value[node, 0, class_index]
        baselines.append(float(baseline))
        while tree.feature[node] >= 0:
            index = int(tree.feature[node])
            child = (tree.children_left[node] if row[index] <= tree.threshold[node]
                     else tree.children_right[node])
            contributions[index] += (tree.value[child, 0, class_index]
                                     - tree.value[node, 0, class_index])
            node = child
    baseline = float(np.mean(baselines))
    contributions /= len(model.estimators_)
    score = float(model.predict_proba(frame)[0, class_index])
    if not np.isclose(baseline + contributions.sum(), score, atol=1e-9):
        raise ValueError("Forest path explanation does not reconstruct class score")
    ranked = sorted(((name, float(contributions[i])) for i, name in enumerate(frame.columns)
                     if contributions[i] != 0), key=lambda item: -abs(item[1]))
    return {"class_score": score, "baseline_score": baseline,
            "path_features": [{"name": name, "effect": effect} for name, effect in ranked]}
