# Working project handoff

The Mac project is `/Users/adil/Desktop/Investigation/IoT-Risk-Analysis-And-ML-prediction-`. The Ubuntu VM copy used for the presentation is `/home/parallels/Desktop/IoT-Risk`. The separate research and future training folder is `/Users/adil/Desktop/Investigation/IoT-Risk-Future-Training`. Its `PROJECT_HANDOFF.md` and `RESEARCH_HISTORY.md` preserve the detailed experiment history.

## Current behavior

- `app.main` starts Flask. Admins can scan authorized targets; viewers can inspect saved scans and export CSV. Accounts and scans use the local SQLite database.
- The selected scan has separate **Rule priorities** and **Experimental ML exposure** views. Each CSV contains only the selected result type.
- The separate **Attack analysis** view imports saved Zeek JSON captures through an admin-only form. It stores capture hashes, per-flow status, and the attack model version. Viewers can inspect and export results. The eight observed exposure inputs, forest-path score explanation, and evidence-gated advice appear only where the reviewed model applies.
- The reproducible, source-only ToN_IoT v4 attack-family model passes the internal support gates for backdoor, DDoS, DoS, injection, and ransomware. Normal, MITM, password, scanning, and XSS show Unavailable. A supported prediction is not an incident confirmation. Two held-out controlled captures contain 120 XSS requests and 60 failed SSH authentications; all 180 flows display Unavailable.
- The ML view uses the saved reviewed scan-14 v4 exposure model for unchanged, eligible Docker lab profiles. Excluded profiles, changed services, and non-lab hosts return Unavailable.
- New scans save rule results and service evidence. The older synthetic `risk_model.joblib` path is retired from the working app.
- The v4 model (8 features, Random Forest) has 21 reviewed simulated profiles and 17/21 correct (81.0%; v3 was 15/21) internal leave-one-profile-out predictions. Its result is not an estimate of performance on physical devices. No combined device-risk model has been trained.

## Files to retain

Keep `data/exposure_model_v4.joblib`, `data/exposure_model_v4_metrics.json`, and `data/exposure_review_scan_14_working.csv` together. The approved attack runtime pair is `data/ton_iot_attack_multiclass_v4.joblib` and its metrics JSON; the advice catalog is `data/recommendation_catalog_v2.json`. The retired depth15-v3 attack artifact is archived in Future Training because its 355 extra fitting rows lack a source manifest. The Mac `data/iot_risk.db` contains local accounts and scan history; `data/.flask-secret-key` holds the local Flask session secret. The Ubuntu VM has its own database. Training inputs, raw captures, other models, and research scripts are in the sibling training folder.

## Continue

Run `PYTHONPATH=. .venv/bin/python -m pytest -q` in this folder before a demo. The demo material is kept outside this folder. For new model training, start with the sibling folder's `README.md` and the reviewed label provenance in `data/EXPOSURE_SCAN14_REVIEW_AND_MODEL.md`. Keep draft combined labels out of supervised training until they receive final review.

On the Ubuntu VM, set `IOT_CAPTURE_ROOT` to the folder of saved Zeek captures if the sibling training folder is not present.
