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
