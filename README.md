# IoT Risk: working Flask project

This folder runs the service exposure dashboard. It keeps the Flask app, rule engine, reviewed v4 lab exposure model (v3 retained for comparison), local scan database, Docker lab scripts, and presentation materials. Research datasets and training scripts are in the sibling [IoT-Risk-Future-Training](../IoT-Risk-Future-Training/README.md) folder.

## Run locally

From this folder:

```sh
python3 -m venv .venv          # skip if .venv already exists
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m app.setup_admin  # only if no admin account exists
.venv/bin/python -m app.main
```

Open `http://127.0.0.1:5000/`. The existing Mac database and account hashes are in `data/iot_risk.db`. Keep that file and `data/.flask-secret-key` private. The default scan allowlist is the isolated `172.28.0.0/24` Docker lab; configure `SCAN_ALLOWED_CIDRS` only for other explicitly authorized private ranges.

## Dashboard results

Choose **Rule priorities** (`?mode=rules`), **Experimental ML exposure** (`?mode=ml`), or **Attack analysis** (`?mode=attack`). Each view and CSV contains only its selected result type. A new scan records observed services and rule assessments. The ML exposure view explains its seven model inputs, uncalibrated class score, and decision path feature effects for unchanged, eligible Docker lab service profiles. Excluded profiles, changed signatures, and non-lab hosts show **Unavailable**.

Attack analysis imports saved Zeek JSON log directories through an admin-only form. Set `LAB_CAPTURE_ROOT` to the directory containing those saved captures; on Mac the default is the sibling Future Training lab-capture directory. Viewers can inspect imported flows. The active `ton-iot-attack-rf-v4-source-only` model is reproduced from the ToN_IoT CSV with disjoint source-IP groups; 427 documented benign and authorised-scan lab flows are held out. A raw class-score cutoff of 0.65 and per-category gates limit display. Only backdoor, DDoS, DoS, injection, and ransomware pass the current internal gates; normal, MITM, password, scanning, and XSS show **Unavailable**. Controlled XSS-request and failed-SSH captures are validation-only and also display Unavailable. These categories are experimental flow classifications, not confirmed incidents or real-device accuracy claims. Advice is tied to observed evidence and supported results; the app never applies changes. The reproducible training recipe and validation report are in the sibling [Future Training folder](../IoT-Risk-Future-Training/data/ATTACK_V4_PROVENANCE.md).

The v4 model was trained on 21 human-reviewed simulated profiles. Its internal leave-one-profile-out result was 17/21 correct (81.0%; the 7-feature v3 scored 15/21, 71.4%). Decision Tree, Random Forest and rule-baseline results are in `data/model_comparison_v2.json`. This is not a real-device accuracy estimate or a trained combined device-risk model. [The presentation runbook](presentation/DEMO.md) gives the Ubuntu demo sequence and evidence wording.

## Contents

- `app/`: Flask routes, authentication, dashboard queries, scanner, rules, and v4 inference.
- `data/`: reviewed exposure and attack runtime artifacts, recommendation catalog, Mac SQLite database, and local session secret.
- `lab/` and `lab-scans/`: scripts and saved scan evidence used for the isolated Docker demo.
- `presentation/`: demo instructions and screenshots.
- `tests/`: focused tests for the working app.

Run the local checks with `PYTHONPATH=. .venv/bin/python -m pytest -q`. The Ubuntu VM has its own SQLite database and can be checked with `lab/run_vm_tests.sh` after syncing code using `lab/deploy_flask_vm.sh`. See [PROJECT_HANDOFF.md](PROJECT_HANDOFF.md) for the current scope and next steps.
