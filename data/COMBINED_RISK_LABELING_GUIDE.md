# Combined IoT risk labelling guide (draft)

## Target and scope

The proposed target is **observed device review priority** (`low`, `medium`,
`high`, or `unknown`) for one device during one documented time window. It is
an assessment of the evidence collected in the authorised lab, not a claim
that a device is safe, compromised, or vulnerable in every environment.

This target is separate from the existing [scan exposure labels](LABELING_GUIDE.md)
and from the public datasets' normal/attack flow labels. Keep the current
exposure model, traffic models, and their reported metrics separate. Do not
reuse an exposure label as a combined label without a new review.

## Evidence to collect

| Evidence | Minimum record | What it can support |
| --- | --- | --- |
| Scan exposure | Scan observation ID, time, device/profile key, open services and versions, identification limits | Reachable service exposure; a banner is not proof of a vulnerability |
| Traffic | Capture ID, start/end time, flow UIDs, destination device/port, scenario or analyst label, capture coverage | Observed normal or attack behaviour during that window; a model prediction alone is not ground truth |
| Vulnerability | CVE ID, affected product and version evidence, source and date, applicability decision, CVSS version and score | Severity of a *verified applicable* vulnerability; a brand name or CVSS score alone is insufficient |
| Context | Lab profile or real asset role, access boundary, expected services, consequence if affected | Impact and priority within the stated environment |

Use an immutable lab `profile_id` or real asset identifier as the device key.
An IP or Docker MAC address alone is not stable enough across runs. Join a
flow to a device only when the capture time, destination address/port, and
profile mapping agree. Record missing or incomplete capture coverage as such;
absence of logged attacks is not proof that none occurred.
For `capture_coverage=adequate`, record the intended window and filter, packet
drop count, and successful log conversion. Otherwise use `partial` or
`unknown` and explain the gap.

The current scan export in `app/export_exposure_review.py` supplies exposure
observations. The Zeek adapter in `app/zeek_to_ton_features.py` supplies flow
UIDs, IPs, and UTC connection start times. Retain the capture window and
regenerate earlier feature CSVs that lack `start_time_utc` before joining
traffic to a scan.
`data/iot_cvss_review_all.csv` supplies CVE/CVSS research rows; it does not
establish that a Docker profile or scanned device has an affected product and
version. The Docker service profiles do not emulate vulnerable IoT firmware.

## Review record

Create one review record per device and window. Preserve references to
one-to-many traffic flows and CVE evidence in separate files or tables rather
than duplicating a device label for every flow or CVE.

Required fields:

| Field | Meaning |
| --- | --- |
| `observation_id`, `source_type`, `device_key`, `profile_id` | Unique observation and provenance (`simulated` or `authorised-real`); profile ID can be blank for a real device |
| `window_start_utc`, `window_end_utc` | Period to which all evidence and the label apply |
| `scan_observation_id`, `exposure_label` | Link to the scan record and its separate low/medium/high/unknown exposure assessment |
| `capture_id`, `flow_uids`, `traffic_ground_truth`, `traffic_basis`, `capture_coverage` | Traffic link; ground truth is `normal`, `attack`, `uncertain`, or `unobserved`, with a controlled-scenario or analyst-review basis |
| `cve_evidence_ids`, `vulnerability_status` | Links to CVE review records; status is `verified_applicable`, `checked_no_match`, `candidate_unverified`, `not_assessed`, or `not_applicable_lab` |
| `asset_context` | Expected role, access boundary, and consequence, or `unknown` |
| `assessment_scope`, `combined_risk_level`, `label_reason` | `combined` or `exposure_only`, proposed label, and exact supporting evidence and limits |
| `review_status`, `reviewer`, `label_date_utc` | `draft` or `human_reviewed`, reviewer identity, and review time |

Keep the raw evidence and proposed label separate. A ToN_IoT, CICIDS2017,
N-BaIoT, or other model output may be recorded as a hypothesis for review but
must not be copied into `traffic_ground_truth` or `combined_risk_level`.

## Provisional decision policy

Apply these definitions only to the stated window and lab context. Reviewers
must record the decisive observations, the source of each, and any missing
evidence. `unknown` is a valid outcome and must never silently become `low`.

| Label | Review rule |
| --- | --- |
| `low` | Adequate scan evidence shows only expected protected services; a documented traffic window shows controlled benign activity or adequate normal coverage; no verified applicable concern was found in the checks actually performed. Record any vulnerability check that was not applicable to a simulated profile. |
| `medium` | A reviewable exposure (for example HTTP or reachable administration), analyst-confirmed unusual traffic without a confirmed attack, or an applicable vulnerability needing prioritisation is present, with no stronger evidence requiring high priority. |
| `high` | Strong exposure evidence such as Telnet or multiple distinct insecure services, a confirmed controlled attack against this device in the window, or a verified applicable serious vulnerability with a reachable affected service and material impact warrants prompt review. State which condition made the label high. |
| `unknown` | Device identity, time alignment, service evidence, traffic coverage, vulnerability applicability, or context is too uncertain to justify a combined label, or the evidence conflicts. Preserve any separate exposure assessment. |

An attack category (such as `PortScan` or `DDoS`) describes an activity or
dataset scenario; it is not itself a low/medium/high device label. A port scan
can also be an authorised lab action. CVSS v3 scores describe vulnerability
severity, not the risk of an unverified device match. CWE and CAPEC describe
weaknesses and attack patterns for research and explanations; they do not
identify a vulnerable device by themselves.

If only scan evidence exists, use `assessment_scope=exposure_only` and the
existing exposure guide. Exclude that row from combined-model training. If a
strong concern is observed while another source is missing, keep its separate
exposure or event finding and request review of the missing evidence before
assigning a combined label. A `low` combined label always needs documented
coverage; no-traffic or no-scan rows remain `unknown` for the combined task.

## Attack evidence research queue

Research each category as an observable scenario, with benign controls and
independent ground truth. Public flow labels may help train a behaviour model;
they cannot be copied directly into device risk labels.

| Scenario | Evidence to collect in an authorised lab | Important distinction |
| --- | --- | --- |
| Discovery or port scanning | Known scan command and time, Zeek connection attempts, target ports, scan authorisation | The project's own authorised Nmap scan is expected activity |
| Repeated login attempts | Protocol and authentication logs, failed attempts, source, target, time | Open SSH/Telnet alone does not show a brute-force attempt or successful login |
| Denial of service | Traffic rate and duration, target availability, controlled workload log | High packet volume alone does not prove service impact |
| Web attack attempts | Request and response records plus application logs or a controlled payload scenario | An HTTP request or 404 response alone is benign evidence in the current lab |
| Botnet or malware behaviour | Controlled scenario provenance, connection pattern, endpoint or process evidence | A traffic classifier's attack score is a lead for review, not confirmation of compromise |

The current ToN_IoT and CICIDS2017 experiments use different flow schemas.
Document feature extraction and missing fields before comparing them. Keep
the public datasets' original class names, source files, and split groups so
that evaluation does not mix related flows across training and testing.

## Current readiness

No combined review records have been human-labelled yet. Scan 13 has proposed
exposure labels for 21 unique lab profiles, with 15 still awaiting human
review. The existing Zeek web captures contain controlled benign requests;
they are useful for false-positive checks. An authorised lab Nmap capture now
provides a controlled reconnaissance pattern, but it is expected lab activity,
not evidence that an IoT device was attacked maliciously. The exploratory
IoT-23 flow model classified all 21 connections in that lab scan as benign;
see `data/iot23_behavior_metrics.json` before considering traffic-model output.
The CVE review file has no verified link to a scanned lab profile. Before the
first combined training run, retain Zeek connection times in the joined
evidence, record a controlled attack scenario with its ground truth, and
review device/window labels under this guide.

The first 2026-12-08 broad benign HTTPS run supplies nine draft device/window
review rows and 27 linked Zeek flows. All nine combined labels remain empty:
the linked scan is about 32 hours older, the capture covers only three known
benign requests per profile, and asset impact is unknown. These rows are not
training examples. The wider benign window did not trigger the fixed recon
indicator; an authorised slow three-port scan was missed across two windows.
See `lab/README.md` and `data/recon_window_validation_extended.json` for the
limited scenario results. The next iteration should collect a scan and traffic
in one documented interval, then have a reviewer decide which device/window
records have enough evidence for a combined low/medium/high/unknown label.

Scan 14 and a second controlled benign capture now provide a contemporaneous
example: the scan completed about seven seconds before the 27-request capture.
Nine new draft review rows link both sources. All 23 scan 14 service strings
match the prior scan 13 observations, and the exporter verifies the nine
captured profiles' expected ports. The raw scan export remains unlabeled;
the separate scan 14 worksheet now has 21 human-reviewed exposure labels and
two exclusions. None was automatically copied from scan 13. All nine
combined risk labels remain blank because three benign requests per profile
are only partial coverage and asset impact is unknown. A separate joined draft
at `data/lab_device_window_review_scan_14_with_exposure.csv` attaches the nine
reviewed exposure labels without assigning combined labels. These rows are
evidence for review, not supervised combined training examples. See
`lab/README.md` for the exact records and commands.

A later dual-source capture records scripted normal HTTP activity from one
temporary lab client and controlled port probes from another. Its source-role
manifest and Zeek flows support behaviour-scenario checks, but the capture
does not supply real IoT asset impact or human-reviewed combined risk labels.
Keep its `controlled_recon` ground truth separate from a claim of malicious
intent or device compromise.

## Training admission and evaluation

Admit a combined review record to supervised training only after a human
checks its label, rationale, source IDs, device mapping, time alignment, and
evidence quality. Keep simulated and authorised real observations marked by
source type. Multiple flows, CVEs, or repeated scans of one device/window are
one observation, not independent examples.

Reserve entire devices/profiles or capture scenarios for evaluation. Keep the
existing benign web captures outside initial training so they remain useful
for checking false positives. Compare per-class recall, precision, confusion
matrix, and abstentions, especially missed `high` labels and incorrect `low`
labels. Evaluate on independently labelled examples before using a model in
the dashboard. A model that reproduces labels derived from the same exposure
rules only measures policy agreement.

## Research references

- [NIST SP 800-30](https://csrc.nist.gov/pubs/sp/800/30/r1/final): risk
  assessment considers threats, vulnerabilities, likelihood, and impact.
- [FIRST CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document):
  base severity can be refined with threat and environmental context. This
  project's current CVE review stores CVSS v3.0/v3.1; keep score versions
  explicit and do not mix scales without a documented policy.
- [MITRE CAPEC overview](https://capec.mitre.org/about/new_to_capec.html):
  attack patterns can be related to weaknesses, often many-to-many.
