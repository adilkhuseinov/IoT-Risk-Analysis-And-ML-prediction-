#!/usr/bin/env bash
# Run inside Ubuntu with: prlctl exec 'Ubuntu 26.04 ARM64' --user parallels /bin/bash /media/psf/Home/Desktop/Investigation/IoT-Risk-Analysis-And-ML-prediction-/lab/deploy_flask_vm.sh
set -euo pipefail

source_dir=/media/psf/Home/Desktop/Investigation/IoT-Risk-Analysis-And-ML-prediction-
target_dir=/home/parallels/Desktop/IoT-Risk

test -f "$source_dir/app/web.py"
test -f "$target_dir/data/iot_risk.db"
test -f "$target_dir/data/exposure_model_v4.joblib"
test -f "$target_dir/data/.flask-secret-key"

before_db=$(sha256sum "$target_dir/data/iot_risk.db" | cut -d' ' -f1)
before_model=$(sha256sum "$target_dir/data/exposure_model_v4.joblib" | cut -d' ' -f1)
before_secret=$(sha256sum "$target_dir/data/.flask-secret-key" | cut -d' ' -f1)

rsync -a --exclude='__pycache__/' "$source_dir/app/" "$target_dir/app/"
rsync -a --exclude='__pycache__/' "$source_dir/tests/" "$target_dir/tests/"
install -m 0644 "$source_dir/requirements.txt" "$target_dir/requirements.txt"
install -m 0644 "$source_dir/data/exposure_review_scan_14_working.csv" "$target_dir/data/exposure_review_scan_14_working.csv"
install -m 0644 "$source_dir/data/exposure_model_v4_metrics.json" "$target_dir/data/exposure_model_v4_metrics.json"
install -m 0644 "$source_dir/data/ton_iot_attack_multiclass_v4.joblib" "$target_dir/data/ton_iot_attack_multiclass_v4.joblib"
install -m 0644 "$source_dir/data/ton_iot_attack_multiclass_v4_metrics.json" "$target_dir/data/ton_iot_attack_multiclass_v4_metrics.json"
mkdir -p "$target_dir/data/model_backups"
if test -f "$target_dir/data/ton_iot_attack_multiclass_v1.joblib"; then
  mv "$target_dir/data/ton_iot_attack_multiclass_v1.joblib" "$target_dir/data/model_backups/ton_iot_attack_multiclass_depth15_v3_unreproduced.joblib"
fi
if test -f "$target_dir/data/ton_iot_attack_multiclass_v1_metrics.json"; then
  mv "$target_dir/data/ton_iot_attack_multiclass_v1_metrics.json" "$target_dir/data/model_backups/ton_iot_attack_multiclass_depth15_v3_unreproduced_metrics.json"
fi
install -m 0644 "$source_dir/data/recommendation_catalog_v2.json" "$target_dir/data/recommendation_catalog_v2.json"
mkdir -p "$target_dir/presentation/screenshots"
install -m 0644 "$source_dir/presentation/DEMO.md" "$target_dir/presentation/DEMO.md"
install -m 0644 "$source_dir/lab/verify_flask_vm.py" "$target_dir/lab/verify_flask_vm.py"
install -m 0644 "$source_dir/lab/capture_presentation.py" "$target_dir/lab/capture_presentation.py"
install -m 0644 "$source_dir/lab/write_docker_check.py" "$target_dir/lab/write_docker_check.py"
install -m 0644 "$source_dir/lab/capture_xss_validation.py" "$target_dir/lab/capture_xss_validation.py"
install -m 0644 "$source_dir/lab/capture_password_validation.py" "$target_dir/lab/capture_password_validation.py"
install -m 0644 "$source_dir/lab/process_attack_capture.py" "$target_dir/lab/process_attack_capture.py"
install -m 0644 "$source_dir/lab/audit_attack_captures.py" "$target_dir/lab/audit_attack_captures.py"
rsync -a --exclude='*.html' "$source_dir/presentation/screenshots/" "$target_dir/presentation/screenshots/"

"$target_dir/.venv/bin/python" -m pip install 'Flask>=3.1,<4'

test "$before_db" = "$(sha256sum "$target_dir/data/iot_risk.db" | cut -d' ' -f1)"
test "$before_model" = "$(sha256sum "$target_dir/data/exposure_model_v4.joblib" | cut -d' ' -f1)"
test "$before_secret" = "$(sha256sum "$target_dir/data/.flask-secret-key" | cut -d' ' -f1)"

cd "$target_dir"
PYTHONPATH=. .venv/bin/python -m pytest -q
