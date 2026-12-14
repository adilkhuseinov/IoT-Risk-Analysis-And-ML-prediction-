# Ubuntu presentation runbook

## Scope and wording

The Ubuntu 26.04 ARM64 VM runs Python, scikit-learn, Flask, and isolated Docker service profiles. Docker containers emulate network services; they are not physical IoT devices or the model-training environment. The saved `exposure_model_v4.joblib` came from 21 human-reviewed scan-14 lab profiles. Its internal leave-one-profile-out result was 17/21 correct (81.0%) with High recall 6/8. This does not estimate accuracy on real devices.

The Flask overview has separate **Rule priorities**, **Experimental ML exposure**, and **Attack analysis** views. Each view and CSV contains only its selected result type. Attack analysis uses saved Zeek flows, not the Low/Medium/High exposure scale. The reproducible source-only ToN_IoT v4 evaluation currently supports only backdoor, DDoS, DoS, injection, and ransomware; the other categories display Unavailable. A raw class score below 0.65 also abstains. A supported category is still not an incident confirmation. The integrated combined-risk drafts remain unsigned and are not shown as final labels.

## Before presenting

1. Start `Ubuntu 26.04 ARM64` in Parallels and open a terminal inside the VM.
2. Run `cd ~/Desktop/IoT-Risk` and `.venv/bin/python -m pytest -q tests/test_exposure_inference.py tests/test_web.py`.
3. Run `sudo docker ps --filter name=iot-` and `sudo docker network inspect iot-lab`. The password prompt is interactive; passwordless sudo is not required.
4. Run `curl -fsS http://172.29.10.15/status.json` to show the SH-05 synthetic status fixture. Explain that this is one simulated service check on an internal Docker network.
5. Run `.venv/bin/python -m app.main` and open `http://127.0.0.1:5000/login` in the VM browser. Use the existing account credentials; the application does not store them in this runbook.

## Five-minute path

1. Sign in as `admin`. The login page and role badge establish the local access context.
2. Select **Scan #14**, `172.28.0.0/24`, in the **Rule priorities** view. It has 23 Docker lab host observations.
3. Inspect `172.28.0.40`: the rule result is High and the service evidence is `23/tcp telnet`. Switch to **Experimental ML exposure** and inspect the same host. Its separate v4 result is High; read the eight model inputs, uncalibrated class score, decision path feature effects, and evidence-linked advice. These explain a model calculation, not a proven vulnerability.
4. Inspect `172.28.0.20`: its echo services were excluded from reviewed training, so Experimental ML exposure is **Unavailable** even though a rule result can exist. Changed service signatures and non-lab hosts also abstain.
5. Open **Attack analysis**. If a saved Zeek log directory is available, an admin can import it; the capture hash, per-flow evaluation status, and version are recorded. A viewer can inspect but cannot import. Export its separate CSV. Export both scan-14 CSVs: ML has `experimental_ml_exposure`, while rules has `rule_priority`. Open History, then sign in as `viewer` if time permits to show read-only access and the 403 scan guard.

The Docker status fixture and scan-14 saved observations are the dependable fallback. A fresh scan is optional. Only after confirming the target is the isolated `172.28.0.0/24` lab and using interactive sudo, start the Flask process with `sudo ~/Desktop/IoT-Risk/.venv/bin/python -m app.main` and submit that CIDR through the admin scan form. The app's configured allowlist still limits the target. Stop the server with Ctrl+C afterward. Do not present a new scan as a new independent training example.

## Captures and verification

`presentation/screenshots/01-login.png` through `06-docker-service-check.png` contain the presentation captures. The Flask images were rendered from the Ubuntu application and saved scan 14 through its test client, then captured with headless Firefox. The authenticated views used an existing account session ID in the test client; they document the rendered interface and route permissions, while live password entry remains the manual presentation step. The Docker image renders actual `docker ps` and HTTP output collected in Ubuntu. The `05-unavailable-profile.png` capture documents the exclusion boundary.

The repeatable read-only route check is `lab/verify_flask_vm.py`. It loads the saved v4 artifact with Ubuntu's scikit-learn 1.9.1, checks scan 14 and both roles, and checks the CSV wording. The deployment script `lab/deploy_flask_vm.sh` syncs application code without replacing the VM SQLite database or saved model.
