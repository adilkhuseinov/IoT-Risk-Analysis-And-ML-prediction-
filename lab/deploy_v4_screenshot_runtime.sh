#!/usr/bin/env bash
# Sync the app and v4 exposure runtime for Chapter 4 screenshot capture.
set -euo pipefail

source_dir=/media/psf/Home/Desktop/Investigation/IoT-Risk-Analysis-And-ML-prediction-
target_dir=/home/parallels/Desktop/IoT-Risk

test -f "$target_dir/data/iot_risk.db"
test -f "$target_dir/data/.flask-secret-key"
before_db=$(sha256sum "$target_dir/data/iot_risk.db" | cut -d' ' -f1)
before_secret=$(sha256sum "$target_dir/data/.flask-secret-key" | cut -d' ' -f1)

rsync -a --exclude='__pycache__/' "$source_dir/app/" "$target_dir/app/"
install -m 0644 "$source_dir/data/exposure_model_v4.joblib" "$target_dir/data/exposure_model_v4.joblib"
install -m 0644 "$source_dir/data/exposure_model_v4_metrics.json" "$target_dir/data/exposure_model_v4_metrics.json"
install -m 0644 "$source_dir/data/exposure_review_scan_14_working.csv" "$target_dir/data/exposure_review_scan_14_working.csv"
install -m 0644 "$source_dir/data/recommendation_catalog_v2.json" "$target_dir/data/recommendation_catalog_v2.json"

test "$before_db" = "$(sha256sum "$target_dir/data/iot_risk.db" | cut -d' ' -f1)"
test "$before_secret" = "$(sha256sum "$target_dir/data/.flask-secret-key" | cut -d' ' -f1)"
