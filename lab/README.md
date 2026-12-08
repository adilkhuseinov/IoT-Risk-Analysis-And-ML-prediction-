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

## Varied benign web capture

`lab/capture_benign_web_mix.sh` sends `GET /`, `HEAD /`, and `GET /missing`
to six HTTP and six HTTPS lab endpoints, including ports 8080 and 8443.
The script requires root for tcpdump, records each response in `requests.csv`,
and refuses to reuse a capture directory. For a new capture name:

```sh
CAPTURE=zeek-benign-web-mix-next
sudo sh lab/capture_benign_web_mix.sh "$CAPTURE"
mkdir "data/external/lab-captures/$CAPTURE/zeek"
sudo docker run --rm \
  -v "$PWD/data/external/lab-captures/$CAPTURE:/input:ro" \
  -v "$PWD/data/external/lab-captures/$CAPTURE/zeek:/work" \
  -w /work zeek/zeek:8.0.12-arm64 \
  zeek -C -r /input/capture.pcap LogAscii::use_json=T
python3 -m app.zeek_to_ton_features \
  --log-dir "data/external/lab-captures/$CAPTURE/zeek" \
  --output "data/external/lab-captures/$CAPTURE/ton_features.csv"
mkdir "data/external/lab-captures/$CAPTURE/evaluation"
python3 -m app.evaluate_ton_lab \
  --features "data/external/lab-captures/$CAPTURE/ton_features.csv" \
  --output-dir "data/external/lab-captures/$CAPTURE/evaluation" \
  --known-benign
```

The Ubuntu bridge PCAP has invalid TCP checksums from local offloading, so
Zeek needs `-C` for this lab capture. Without it, Zeek discarded application
payloads and produced no HTTP or TLS logs. Use this setting only for these
trusted local captures.

The `zeek-benign-web-mix-v2` run captured 498 packets without drops and
logged 36 successful requests: 18 HTTP and 18 HTTPS, with `200` and expected
`404` responses. Zeek produced 36 connections, 18 HTTP records, and 18 TLS
records. The saved ToN_IoT model flagged 15 of 36 known benign flows as
attacks. All 15 HTTP flows on port 80 were flagged, while all three HTTP
flows on port 8080 and all 18 TLS flows were classified as normal. The same
container at `.150` served the HTTP requests on both ports. This pattern
suggests port sensitivity in this lab sample; it does not establish general
false-positive rates or attack detection. The model is still unsuitable for
live alerts without broader, independent validation.

## ToN_IoT destination-port sensitivity

`app/analyze_ton_port_sensitivity.py` takes the captured HTTP feature rows,
predicts them as recorded, then changes only `dst_port` between 80 and 8080
and predicts again. It also counts the labels in the original ToN_IoT network
CSV. Run it on the saved mixed capture with a new output directory:

```sh
mkdir data/external/lab-captures/zeek-benign-web-mix-v2/port-sensitivity-next
python3 -m app.analyze_ton_port_sensitivity \
  --features data/external/lab-captures/zeek-benign-web-mix-v2/ton_features.csv \
  --source-dataset data/external/ton_iot/Train_Test_Network_dataset/train_test_network.csv \
  --output-dir data/external/lab-captures/zeek-benign-web-mix-v2/port-sensitivity-next
```

Changing only the port flipped nine of 18 HTTP predictions. Six of the 15
port-80 attack predictions became normal when set to 8080. All three captured
port-8080 normal predictions became attack when set to 80. The three pairs on
the dual-port `.150` container flipped in both directions. Other port-80
flows remained flagged, so port alone does not explain every result.

The full ToN_IoT network source file contains 738 normal and 36,291 attack
records marked `http`. On port 80, it has 137 normal and 36,281 attack HTTP
records. It has no records marked HTTP on port 8080. Those counts describe the
source file, including rows later held out for testing. The source label skew
and missing HTTP/8080 combination make a port-only fix unreliable.

The next training experiment should use independent, labelled benign HTTP
traffic from several device profiles and controlled attack examples. Keep the
current lab captures outside that training set for validation. Train candidate
models with and without `dst_port`, split by source device, and compare both
the held-out source-dataset results and lab false positives before promoting
either model. The swapped rows are hypothetical model inputs, not real packet
captures or evidence of attack-detection performance.

## Authorised reconnaissance comparison

The Zeek adapter now exports `start_time_utc` from each `conn.log` record
alongside its UID and source/destination addresses. Regenerate older feature
CSVs if a device/window evidence join needs timestamps; the ToN_IoT model's
22 feature columns are unchanged.

`lab/capture_authorized_recon.sh` records a small Nmap SYN scan of the isolated
Docker profiles at `.90`, `.100`, and `.150`. It checks that the three named
containers are running, saves the command's XML results and a time manifest,
and captures only traffic to those three lab addresses. For a new capture:

```sh
sudo sh lab/capture_authorized_recon.sh zeek-authorized-nmap-next
```

For that fresh capture, convert the PCAP and compare it with the saved benign
window after both feature CSVs have timestamps:

```sh
CAPTURE=zeek-authorized-nmap-next
mkdir "data/external/lab-captures/$CAPTURE/zeek"
sudo docker run --rm \
  -v "$PWD/data/external/lab-captures/$CAPTURE:/input:ro" \
  -v "$PWD/data/external/lab-captures/$CAPTURE/zeek:/work" \
  -w /work zeek/zeek:8.0.12-arm64 \
  zeek -C -r /input/capture.pcap LogAscii::use_json=T
python3 -m app.zeek_to_ton_features \
  --log-dir "data/external/lab-captures/$CAPTURE/zeek" \
  --output "data/external/lab-captures/$CAPTURE/ton_features_with_times.csv"
python3 -m app.compare_lab_recon \
  --benign-features data/external/lab-captures/zeek-benign-web-mix-v2/ton_features_with_times.csv \
  --scan-features "data/external/lab-captures/$CAPTURE/ton_features_with_times.csv" \
  --targets 172.28.0.90 172.28.0.100 172.28.0.150 \
  --output "data/external/lab-captures/$CAPTURE/comparison.json"
```

The `zeek-authorized-nmap-20261208-v2` run scanned seven ports on each of the
three targets. Nmap found all three hosts up; tcpdump saved 48 packets with
zero drops. Zeek with `-C` produced 21 connection records. The earlier
`zeek-authorized-nmap-20261208` capture is excluded because only `.90` was
running in that attempt.

`app/compare_lab_recon.py` compares the timestamped feature CSV from this
scan with the existing `zeek-benign-web-mix-v2` capture, restricted to the
same three targets. In the benign window, each target received traffic on one
or two destination ports. In the Nmap window, each target received traffic on
seven ports. An illustrative threshold of three distinct ports marked 0/3
benign target-windows and 3/3 Nmap target-windows as scan-like. The report is
stored locally at `data/external/lab-captures/recon_comparison_20261208.json`.
This six-window smoke comparison cannot estimate general accuracy, and the
Nmap activity was authorised. Packet patterns can show scanning behaviour;
the capture manifest supplies the intent and authorisation context.

The CICIoT2023 reconnaissance model uses a different 39-feature schema and
was not applied to these Zeek rows. A later IoT-23 flow model used compatible
connection fields but classified all 21 flows of the authorised Nmap capture
as benign; see `data/iot23_behavior_metrics.json`.

## Time-window reconnaissance check

`app/recon_window_features.py` groups Zeek connection rows by source and
aligned 60-second UTC window. It records distinct targets, distinct ports,
the largest number of ports tried on one target, the largest number of targets
contacted on one port, and the fraction of rejected or unanswered connections.
The provisional indicators require at least half the connections to be `REJ`
or `S0`, plus either three ports on one target or eight targets on one port.
These thresholds were committed before the fresh validation captures.

The fixed-target scripts `lab/capture_benign_window_validation.sh` and
`lab/capture_recon_window_validation.sh` produced three new captures on the
isolated `iot-lab` bridge. They verify running container names and IPs before
sending traffic. `lab/process_window_capture.sh` uses Zeek 8.0.12 with `-C`
and creates timestamped connection features. On Ubuntu, a fresh run uses:

```sh
sudo sh lab/capture_benign_window_validation.sh my-benign-capture
sudo sh lab/capture_recon_window_validation.sh vertical my-vertical-capture
sudo sh lab/capture_recon_window_validation.sh horizontal my-horizontal-capture
sudo sh lab/process_window_capture.sh my-benign-capture
sudo sh lab/process_window_capture.sh my-vertical-capture
sudo sh lab/process_window_capture.sh my-horizontal-capture
```

Each script refuses to replace an existing capture. The 2026-12-08 runs saved
21 benign web connections, 21 multi-port scan connections, and 13 single-port
scan connections. Tcpdump reported zero dropped packets in each run. The
[window validation report](../data/recon_window_validation.json) records the
feature CSV hashes and all five baseline and validation windows:

| Capture | Scan-like windows | Pattern |
| --- | ---: | --- |
| Earlier benign web mix | 0/1 | none |
| Earlier three-target Nmap scan | 1/1 | multi-port target |
| Fresh benign web mix | 0/1 | none |
| Fresh three-target Nmap scan | 1/1 | multi-port target |
| Fresh thirteen-target port-80 scan | 1/1 | multi-target port |

The fresh captures differ in traffic and target selection, but they share one
Docker host and bridge. Five windows are a smoke check, not a general accuracy
estimate. A scan-like pattern does not establish malicious intent or the
risk of a target device. The PCAPs and Zeek logs stay in ignored
`data/external/lab-captures/` on the Mac and Ubuntu workspaces.

The secure MQTT profiles exposed a restart problem: `mosquitto_passwd -c`
failed when a container restarted with an existing password file.
`lab/start-profile.sh` now updates an existing password file and creates one
only on first start. The three running MQTT containers were patched and
restarted, and the Docker image was rebuilt with the source fix.

## Wider benign control and slow scan (2026-12-08)

`lab/capture_broad_benign_validation.sh` sent three HTTPS GET requests to
each of nine running lab profiles. The saved `requests.csv` records all 27
responses. Tcpdump captured 459 packets with zero reported kernel drops;
Zeek produced 27 successful TLS connections in one UTC minute. The source
contacted nine targets on port 443, but its failed-connection fraction was
zero, so the fixed scan-pattern indicator did not fire.

`lab/capture_slow_recon_validation.sh` sent three authorised SYN probes to
ports 21, 22, and 23 of the `.80` profile, with 35 seconds between probes.
Tcpdump captured seven packets with zero reported kernel drops, and Zeek
produced three connections across two UTC minutes. The fixed 60-second
indicator marked neither window: one contained one port and the other two.
This is a demonstrated blind spot for this slow scan pattern, not evidence
that the activity was benign. Both scenarios occurred on one isolated Docker
bridge and do not measure real-world detection rates.

The [extended window report](../data/recon_window_validation_extended.json)
records all seven captures and their feature-file hashes. It has zero marked
windows in three benign captures, one marked window in each of three faster
authorised scans, and zero of two marked windows in the slow scan. Raw PCAPs,
request/probe manifests, and Zeek logs remain under the ignored
`data/external/lab-captures/` directory.

`app/prepare_lab_device_window_review.py` joined the broad benign capture to
`lab/profiles.csv` and the saved scan 13 review export. It checked profile/IP
mapping, request times and response codes, and 27 successful TLS flow UIDs.
The output is [nine draft device rows](../data/lab_device_window_review_broad_20261208.csv)
with [27 flow links](../data/lab_device_window_flows_broad_20261208.csv).
Their separate scan exposure proposals are four low, four medium, and one
high. Every combined risk label is empty: the scan predates the traffic by
about 32 hours, each profile has only three captured requests, and no
vulnerability applies to the simulated firmware-free profiles. The rows are
for human review and must not enter combined-model training.

To reproduce a new run on Ubuntu, use fresh capture names and output paths:

```sh
sudo sh lab/capture_broad_benign_validation.sh my-broad-benign
sudo sh lab/process_window_capture.sh my-broad-benign
sudo sh lab/capture_slow_recon_validation.sh my-slow-scan
sudo sh lab/process_window_capture.sh my-slow-scan
python3 -m app.prepare_lab_device_window_review \
  --scan-csv data/exposure_review_scan_13_labeled.csv \
  --profiles lab/profiles.csv \
  --capture-dir data/external/lab-captures/my-broad-benign \
  --review-output data/my_broad_review.csv \
  --flows-output data/my_broad_flows.csv
```

The review exporter rejects existing output files. The first broad capture
had a stale scan; the next section records a fresh one. Documented traffic
coverage, explicit asset context, and human label decisions are still needed
before supervised combined-risk training.

## Scan 14 and contemporaneous benign traffic

On 2026-12-08, `lab/record_lab_scan.py` recorded application scan 14 of the
isolated `iot-lab` bridge. Its [unlabeled review export](../data/exposure_review_scan_14.csv)
contains all 23 lab profiles. The observed service strings match scan 13 for
all 23 IPs; this comparison checks reproducibility of service observations,
not the correctness of earlier proposed risk labels. Docker MAC addresses are
not stable device identifiers, so review joins use `lab/profiles.csv`.

Scan 14 completed at 15:51:06 UTC. The next broad benign HTTPS capture began
at 15:51:13 UTC. It recorded 27 successful requests to nine profiles; tcpdump
captured 459 packets with zero reported kernel drops, and Zeek produced 27 TLS
connection records. The raw capture and manifest are under the ignored
`data/external/lab-captures/window-broad-benign-scan14/` directory.

The review exporter now checks that each profile's expected ports match the
fresh scan, that requests and flow UIDs match the target and capture interval,
and that the scan completed before the capture. With the default 30-minute
join limit, it created [nine draft combined review rows](../data/lab_device_window_review_scan_14.csv)
and [27 flow links](../data/lab_device_window_flows_scan_14.csv). The review
window includes the scan completion and the capture. The rows retain observed
services but have no exposure or combined risk labels. Three benign requests
per profile give only partial traffic coverage, and asset impact remains
unknown. The 30-minute limit is for evidence alignment, not a rule for
assigning risk or admitting a row to training.

To repeat the join with a new scan and capture, use fresh output names:

```sh
python3 -m app.prepare_lab_device_window_review \
  --scan-csv data/exposure_review_scan_NEW.csv \
  --profiles lab/profiles.csv \
  --capture-dir data/external/lab-captures/NEW_BENIGN_CAPTURE \
  --review-output data/NEW_device_review.csv \
  --flows-output data/NEW_flow_links.csv
```

Human review must first decide the separate scan exposure labels. A combined
low/medium/high label still needs the traffic coverage and asset context
specified in `data/COMBINED_RISK_LABELING_GUIDE.md`. The
[scan 14 review queue](../data/SCAN_14_REVIEW_QUEUE.md) lists the nine captured
profiles, current services, and prior scan 13 labels for review context. The
[working exposure worksheet](../data/exposure_review_scan_14_working.csv)
covers all 23 scan 14 profiles. Adil reviewed 21 exposure labels on
2026-12-09 and left two observations excluded with reasons. The
[scan 14 exposure model audit](../data/EXPOSURE_SCAN14_REVIEW_AND_MODEL.md)
records the separate experimental model; the combined device/window rows
remain unlabeled for combined risk. A
[joined draft](../data/lab_device_window_review_scan_14_with_exposure.csv)
now records the separately reviewed exposure labels with source and reviewer
details while leaving all combined risk fields empty.

## Dual-source traffic capture (2026-12-09)

`lab/capture_dual_source_scenarios.sh` created two temporary Alpine clients
on the isolated `iot-lab` bridge. The normal client at `.241` made 18 HTTP
requests to three lab profiles. The emulated probe source at `.240` attempted
21 target/port combinations across three other profiles. The script records
every intended action, source IP, target, port, timestamp, and exit code. It
removes the temporary clients after capture; no host ports are published.

Tcpdump recorded 282 packets with zero reported kernel drops. Zeek produced
39 connection records: 18 successful HTTP responses for the normal client,
and 21 probe connections for the second source. The
[source-specific report](../data/dual_source_lab_validation_20261209.json)
checks every manifest target/port against Zeek, stores capture and feature
hashes, and records the fixed 60-second indicator result:

| Source | Scripted ground truth | Flows | Scan-like windows |
| --- | --- | ---: | ---: |
| `.241` | Normal HTTP requests | 18 | 0/2 |
| `.240` | Controlled reconnaissance exercise | 21 | 1/1 |

The probe window had seven distinct ports per target and 16 rejected
connections among 21 flows. The normal windows had successful HTTP traffic.
The source-role manifest supplies the scenario truth; the traffic pattern
alone does not establish malicious intent. This is one short lab capture,
not a general detection-rate estimate or a low/medium/high device-risk
label. It was collected after scan 14's contemporaneous benign window and is
kept as separate behaviour evidence. Raw PCAP, Zeek logs, and operation CSVs
remain ignored under `data/external/lab-captures/dual-source-20261209/` on
Mac and Ubuntu.

To repeat with a new capture ID:

```sh
sudo sh lab/capture_dual_source_scenarios.sh my-dual-source
sudo sh lab/process_window_capture.sh my-dual-source
python3 -m app.summarize_dual_source_capture \
  --capture-dir data/external/lab-captures/my-dual-source \
  --output data/my_dual_source_report.json
```

The model trained on reviewed scan 14 exposure labels still addresses only
service exposure. Asset role and impact remain blank in the review worksheet,
and the combined device/window rows still have no combined risk labels.
