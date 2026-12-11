# IoT Risk: working Flask project

This folder runs the service exposure dashboard. It keeps the Flask app, rule engine, reviewed v3 lab exposure model, local scan database, Docker lab scripts, and presentation materials. Research datasets and training scripts are in the sibling [IoT-Risk-Future-Training](../IoT-Risk-Future-Training/README.md) folder.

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

Choose **Rule priorities** (`?mode=rules`) or **Experimental ML exposure** (`?mode=ml`). The selected view and its CSV show only that result type. A new scan records observed services and rule assessments. The ML view computes predictions from the saved reviewed v3 model for unchanged, eligible Docker lab service profiles; excluded profiles, changed signatures, and non-lab hosts show **Unavailable**.

The v3 model was trained on 21 human-reviewed simulated profiles. Its internal leave-one-profile-out result was 15/21 correct (71.4%). This is not a real-device accuracy estimate or a trained combined device-risk model. [The presentation runbook](presentation/DEMO.md) gives the Ubuntu demo sequence and evidence wording.

## Contents

- `app/`: Flask routes, authentication, dashboard queries, scanner, rules, and v3 inference.
- `data/`: the three v3 runtime files, Mac SQLite database, and local session secret.
- `lab/` and `lab-scans/`: scripts and saved scan evidence used for the isolated Docker demo.
- `presentation/`: demo instructions and screenshots.
- `tests/`: focused tests for the working app.

Run the local checks with `PYTHONPATH=. .venv/bin/python -m pytest -q`. The Ubuntu VM has its own SQLite database and can be checked with `lab/run_vm_tests.sh` after syncing code using `lab/deploy_flask_vm.sh`. See [PROJECT_HANDOFF.md](PROJECT_HANDOFF.md) for the current scope and next steps.
