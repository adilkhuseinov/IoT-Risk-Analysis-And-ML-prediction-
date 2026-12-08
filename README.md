# IoT Risk Analysis and ML Prediction

This project scans authorised lab devices, records observed services, and
estimates network exposure. It also contains separate experiments on public
IoT traffic and vulnerability datasets.

## Data in this repository

- `data/*_sample.csv` and `data/*.joblib` are stored with Git LFS. Install Git
  LFS before cloning, or run `git lfs pull` after cloning to retrieve them.
- Small prepared datasets, review files, model metrics, and the labeling guide
  are stored in regular Git.
- `data/external/` contains downloaded source datasets and NVD feeds. These
  files remain local because the full collection is about 19 GB. Download the
  source datasets separately when reproducing training from raw data. The
  training scripts under `app/` document their expected paths.
- `data/model_backups/`, the local SQLite database, virtual environments, and
  editor files are not versioned.

The downloaded sources used by the project are CICIoT2023, N-BaIoT, ToN_IoT,
UNSW-NB15, and the IoT CWE/CAPEC dataset, joined to NVD CVSS data. The traffic
models and the scan-exposure model use different input features and should be
evaluated as separate tasks.

An [additional dataset audit](data/ADDITIONAL_DATASETS.md) records six
downloaded IoT-23 scenarios, the author's selected Edge-IIoTset ML file, and a
Kaggle CICIoT2023 derivative. It also records the access status of HCRL's IoT
Environment dataset and the Mendeley IoT Vulnerability dataset. These new
sources have not been merged into a device-risk model.

The [scan 13 proposal check](data/EXPOSURE_REVIEW_AUDIT.md) found no
service-evidence contradictions in the 15 pending exposure labels; human
review remains pending in that historical scan 13 file. A separate
[scan 14 review](data/EXPOSURE_SCAN14_REVIEW_AND_MODEL.md) now contains 21
human-reviewed exposure labels, with two observations excluded. The IoT-23
behavior experiment in the additional
dataset audit detected publisher horizontal scans but missed every flow from
the authorized lab multi-port scan. Its model is not connected to the dashboard.

A [time-window lab check](lab/README.md#time-window-reconnaissance-check) now
records port and target diversity from Zeek connections. The saved report
shows ordinary web traffic and two controlled scan patterns in separate
captures. This is a small lab observation, not a device-risk model.

The [combined risk labelling guide](data/COMBINED_RISK_LABELING_GUIDE.md)
defines the evidence and review requirements for a future device-level
low/medium/high target. It is a draft policy; no combined model has been
trained or connected to the dashboard.
The proposed [smart-home and industrial IoT contexts](data/ASSET_CONTEXT_SCENARIOS.md)
need reviewed roles and impact before they can inform those labels.

## Provisional scan-exposure experiment

`python3 -m app.train_exposure_model` reads the proposed labels from scan 13,
excludes its two unlabeled observations, and uses each of the 21 remaining
Docker profiles once. It excludes the simulated `identity_confidence=0.0`
placeholder. The new model and its leave-one-profile-out results are in
`data/exposure_model_v2.joblib`, `data/exposure_model_v2_metrics.json`, and
`data/exposure_model_v2_cv_predictions.csv`. The script refuses to overwrite
an existing result; move those three files aside before rerunning it.

The model reproduces the proposed lab exposure policy with 71.4% accuracy
and 72.5% balanced accuracy. The existing rule engine agrees with all 21
proposed labels because the labels use the same service indicators. This
experiment does not establish real-world accuracy or vulnerability detection.
In leave-one-profile-out validation, three of the eight high-labelled
profiles were predicted as medium. The model should not drive risk alerts.
Adil reviewed the six cross-validation mismatches without changing their
labels; 15 other labelled profiles still await human review. The saved
dashboard model remains
`data/risk_model.joblib`; the provisional model is not connected to it.

The later scan 14 worksheet has 21 labels signed by Adil and the same two
exclusions. `app.train_exposure_model` now accepts a reviewed input sheet and
checks it against the immutable raw scan export when requested. The resulting
`data/exposure_model_v3.joblib` remains a separate experiment. Its
leave-one-profile-out accuracy is still 71.4%, with three of eight high
profiles predicted medium. The labels and feature patterns match scan 13, so
this is improved review provenance, not a new independent evaluation or a
better classifier. See the
[scan 14 model audit](data/EXPOSURE_SCAN14_REVIEW_AND_MODEL.md) for the command,
metrics, and limits. The combined risk model still has no reviewed training
labels.

The nine scan 14 device/window drafts now carry the separately reviewed
exposure labels in
`data/lab_device_window_review_scan_14_with_exposure.csv`. Their combined
low/medium/high fields remain blank, so they are still excluded from combined
model training.

A later [dual-source lab capture](lab/README.md#dual-source-traffic-capture-2026-12-09)
records 18 scripted normal HTTP connections and 21 controlled port probes
from two distinct Docker clients. The fixed recon-window indicator marked
the probe source and left the normal client unmarked in this capture. It is
behaviour evidence for scenario review, not another independent IoT device
dataset or a combined-risk label.

## Exploratory CICIoT2023 reconnaissance experiment

`python3 -m app.train_ciciot2023_recon_model` trains a separate three-class
traffic model: `benign`, `recon`, and `other_attack`. The input is the existing
`data/ciciot2023_sample.csv`; the original scenario and source file are kept
as metadata, not model features. A seeded split holds out one complete benign
capture file, two complete Recon scenarios, and seven other attack scenarios
before sampling 6,000 training rows per class. The model and detailed metrics
are in `data/ciciot2023_recon_model.joblib` and
`data/ciciot2023_recon_metrics.json`. The script refuses to overwrite them.

On 118,000 held-out rows, accuracy was 93%, but benign precision was 0.35
and Recon precision was 0.39. The test set contained 112,000 `other_attack`
rows, so accuracy mostly reflects that class. Recon recall was 0.77. Among
unseen scenarios, the model correctly classified 1,301/2,000 OS scan rows,
1,765/2,000 vulnerability-scan rows, 39/2,000 backdoor rows, and 0/2,000
SQL-injection rows. This is evidence of weak transfer to some unseen attack
types, not a suitable general detector. The source sample itself uses up to
the first 2,000 rows of each CSV, which may introduce ordering bias.

This experiment uses the CICIoT2023 feature schema. The current Zeek adapter
does not produce those features, and the three traffic classes are not
low/medium/high device-risk labels. Keep the model outside the dashboard and
use independent lab captures to assess false alarms before considering a
live behavior feature.
