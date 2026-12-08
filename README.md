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

The [combined risk labelling guide](data/COMBINED_RISK_LABELING_GUIDE.md)
defines the evidence and review requirements for a future device-level
low/medium/high target. It is a draft policy; no combined model has been
trained or connected to the dashboard.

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
