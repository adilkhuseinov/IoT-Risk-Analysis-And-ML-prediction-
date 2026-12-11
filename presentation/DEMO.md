# Ubuntu presentation runbook

## Scope and wording

The Ubuntu 26.04 ARM64 VM runs Python, scikit-learn, Flask, and isolated Docker service profiles. Docker containers emulate network services; they are not physical IoT devices or the model-training environment. The saved `exposure_model_v3.joblib` came from 21 human-reviewed scan-14 lab profiles. Its internal leave-one-profile-out result was 15/21 correct (71.4%) with High recall 5/8. This does not estimate accuracy on real devices.

The Flask overview is a **service-exposure assessment prototype**. Choose **Rule priorities** or **Experimental ML exposure** above the selected scan. Each view and CSV contains only its selected result type. The integrated combined-risk drafts remain unsigned and are not shown as final labels.

## Before presenting

1. Start `Ubuntu 26.04 ARM64` in Parallels and open a terminal inside the VM.
2. Run `cd ~/Desktop/IoT-Risk` and `.venv/bin/python -m pytest -q tests/test_exposure_inference.py tests/test_web.py`.
3. Run `sudo docker ps --filter name=iot-` and `sudo docker network inspect iot-lab`. The password prompt is interactive; passwordless sudo is not required.
4. Run `curl -fsS http://172.29.10.15/status.json` to show the SH-05 synthetic status fixture. Explain that this is one simulated service check on an internal Docker network.
5. Run `.venv/bin/python -m app.main` and open `http://127.0.0.1:5000/login` in the VM browser. Use the existing account credentials; the application does not store them in this runbook.

## Five-minute path

1. Sign in as `admin`. The login page and role badge establish the local access context.
2. Select **Scan #14**, `172.28.0.0/24`, in the **Rule priorities** view. It has 23 Docker lab host observations.
3. Inspect `172.28.0.40`: the rule result is High and the service evidence is `23/tcp telnet`. Switch to **Experimental ML exposure** and inspect the same host. Its separate v3 result is High; read the `Seen lab profile; internal experiment` scope note and model version.
4. Inspect `172.28.0.20`: its echo services were excluded from reviewed training, so Experimental ML exposure is **Unavailable** even though a rule result can exist. Changed service signatures and non-lab hosts also abstain.
5. Export each view's scan-14 CSV. The ML file has `experimental_ml_exposure`, status, version and scope note, with no rule-result columns. The rule file has `rule_priority`, explanation and version, with no ML-result columns. Open History, then sign in as `viewer` if time permits to show read-only access and the 403 scan guard.

The Docker status fixture and scan-14 saved observations are the dependable fallback. A fresh scan is optional. Only after confirming the target is the isolated `172.28.0.0/24` lab and using interactive sudo, start the Flask process with `sudo ~/Desktop/IoT-Risk/.venv/bin/python -m app.main` and submit that CIDR through the admin scan form. The app's configured allowlist still limits the target. Stop the server with Ctrl+C afterward. Do not present a new scan as a new independent training example.

## Captures and verification

`presentation/screenshots/01-login.png` through `06-docker-service-check.png` contain the presentation captures. The Flask images were rendered from the Ubuntu application and saved scan 14 through its test client, then captured with headless Firefox. The authenticated views used an existing account session ID in the test client; they document the rendered interface and route permissions, while live password entry remains the manual presentation step. The Docker image renders actual `docker ps` and HTTP output collected in Ubuntu. The `05-unavailable-profile.png` capture documents the exclusion boundary.

The repeatable read-only route check is `lab/verify_flask_vm.py`. It loads the saved v3 artifact with Ubuntu's scikit-learn 1.9.1, checks scan 14 and both roles, and checks the CSV wording. The deployment script `lab/deploy_flask_vm.sh` syncs application code without replacing the VM SQLite database or saved model.
