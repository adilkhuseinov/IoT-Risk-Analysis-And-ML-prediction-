# Isolated Docker scan profiles

The lab uses the existing `iot-lab` Docker network (`172.28.0.0/24`).
`create-profiles.sh` adds thirteen containers with fixed IPs from `.80`
through `.200`. It does not publish host ports or alter existing containers.

Run as a user with Docker access:

```sh
sh lab/create-profiles.sh
```

The script skips container names that already exist. Check their state with
`docker ps -a` before counting a profile. Nmap results, rather than container
names or `expected_ports`, determine the observed services. The CSV records
profile provenance and does not supply risk labels.

`python3 lab/verify_profiles.py` checks the saved Stage 1 Nmap XML against the
thirteen new profiles and writes `lab-scans/stage1-new-profiles.csv`.
`python3 lab/record_lab_scan.py` runs a fresh application scan of the isolated
network and exports unlabeled observations to `data/exposure_review_scan_N.csv`.
It uses the existing active admin account to record the scan.

These containers emulate network service exposure. They are not independent
physical IoT devices or evidence of confirmed vulnerabilities.

## Stage 2: protected MQTT profiles

Run `sh lab/create-secure-profiles.sh` to add three more containers at
`.210`, `.220`, and `.230`. They run MQTT over TLS on port 8883 with
anonymous connections disabled. The latter two also run HTTPS. The app
scanner now includes MQTT ports 1883 and 8883 and exports separate `has_mqtt`
and `has_mqtts` features.

The saved Nmap evidence is `lab-scans/stage2-secure-mqtt-2026-12-07.xml`.
Inside Ubuntu, `python3 lab/verify_secure_profiles.py --live` checks the
parsed service names, TLS handshakes, and rejection of an anonymous MQTT
connection. It writes `lab-scans/stage2-secure-profiles.csv`.

The lab certificates are self-signed. The live check confirms an encrypted
connection and anonymous rejection, but it does not establish certificate
trust for external clients. The profiles remain simulated service-exposure
examples; their labels require review before supervised training.
The existing saved ML model still uses its earlier feature set. The new MQTT
features are collected for the next exposure-model training step.

Application scan 13 recorded all 23 containers in
`data/exposure_review_scan_13.csv`. Its proposed review file is
`data/exposure_review_scan_13_labeled.csv`: five low, eight medium, eight
high, and two unlabeled observations. The first twenty profiles also occur
in scan 12, so these repeated rows must not be counted as independent
training examples.

## Offline ToN_IoT feature check

The ToN_IoT behaviour model takes 22 connection, DNS, HTTP, and TLS fields.
`app/zeek_to_ton_features.py` joins Zeek JSON `conn.log`, `dns.log`,
`http.log`, and `ssl.log` records by connection `uid`, then writes the exact
model input columns plus source and destination IPs for traceability. Use it
on lab-only captures with:

```sh
python3 -m app.zeek_to_ton_features \
  --log-dir data/external/lab-captures/zeek-first \
  --output data/external/lab-captures/zeek-first/ton_iot_features.csv
```

Protocol fields absent from a connection use the training script's numeric
`0` and categorical `-` defaults. Multiple HTTP, DNS, or TLS records for one
connection are rejected pending an explicit aggregation policy. Capture and
derived rows stay under ignored `data/external/`.

The first 37-packet lab capture yielded two connections. A smoke prediction
with the saved ToN_IoT model classified the benign HTTP request as attack
and the benign TLS request as normal. Two lab flows cannot estimate accuracy;
the HTTP result is one observed false positive in this lab. Keep this model
out of live alerts until the feature mapping and out-of-dataset behaviour
are evaluated on a larger, labelled lab sample.

## Benign web capture check

A controlled lab run made 15 HTTP requests to `172.28.0.10:80` and 15 HTTPS
requests to `172.28.0.220:443`. The bridge capture contained 433 packets;
Zeek produced 30 connection records and the adapter produced 30 feature rows.
The HTTPS connections used TLS 1.3. Evaluate the saved behaviour model with:

```sh
mkdir -p data/external/lab-captures/zeek-benign-web/evaluation
python3 -m app.evaluate_ton_lab \
  --features data/external/lab-captures/zeek-benign-web/ton_features.csv \
  --output-dir data/external/lab-captures/zeek-benign-web/evaluation \
  --known-benign
```

The model flagged all 15 HTTP flows as attacks and all 15 TLS flows as normal:
15 false positives among 30 known benign flows in this capture. This is a
scenario-specific false-positive fraction of 0.50, not an estimate of general
accuracy. The repeated requests share endpoints, services, and lab conditions.
The model's attack score is uncalibrated. The evaluation writes per-flow
predictions and a summary under ignored `data/external/`; the behaviour model
remains separate from the exposure risk model and dashboard.
