# Additional IoT dataset audit

Run `python3 -m app.audit_additional_datasets` after downloading the source
files below. The script writes `data/additional_dataset_audit.json` and refuses
to overwrite an existing audit. Raw files live in ignored `data/external/`.
The tracked audit records each file's SHA-256 hash, columns, and source label
counts; it does not contain the source records.

| Dataset | Local status and observed content | How it can be used |
| --- | --- | --- |
| [CICIoT2023](https://www.unb.ca/cic/datasets/iotdataset-2023.html) | Already under `data/external/ciciot2023/`; existing behavior models use its traffic features. | Traffic attack/recon experiments. Its labels are not device risk levels. |
| [ToN_IoT](https://research.unsw.edu.au/projects/toniot-datasets) | Already under `data/external/ton_iot/`; a separate behavior model and Zeek feature adapter exist. | Independent traffic behavior experiment, with its own feature schema. |
| [IoT-23](https://www.stratosphereips.org/datasets-iot23) | Six individual `conn.log.labeled` scenarios downloaded from the publisher: two benign and four malware captures. The audit found 1,193,031 connection flows; scenarios 3-1 and 1-1 have 145,597 and 539,465 publisher-labeled horizontal-port-scan flows respectively. | Compare Zeek flow patterns and lab captures. Preserve scenario IDs and publisher labels. Six selected scenarios do not represent all 23 captures. |
| [IoT Intrusion Detection, Kaggle](https://www.kaggle.com/datasets/subhajournal/iotintrusion) | Version 1 ZIP downloaded. The publisher's description explicitly credits CICIoT2023. Its CSV has 1,048,575 rows and 34 labels, despite the listing's 1,191,264-row claim. | Provenance and schema audit only. It is a CICIoT2023 derivative, so combining it with the local CICIoT2023 source would risk duplicate training/test evidence. |
| [Edge-IIoTset](https://www.kaggle.com/datasets/mohamedamineferrag/edgeiiotset-cyber-security-dataset-of-iot-iiot) | Author's version 5 `ML-EdgeIIoT-dataset.csv` downloaded as a single-file ZIP. It has 157,800 selected traffic rows: 24,301 Normal, 10,071 Port_Scanning, 1,001 Fingerprinting, and other attack types. The publisher's Kaggle record lists CC BY-NC-SA 4.0. | New attack-type evidence for a separate traffic experiment. This selected file does not give a verified capture/scenario grouping for a credible unseen-scenario test. It must not be presented as device low/medium/high risk training data. |
| [HCRL IoT-Environment](https://ocslab.hksecurity.net/Datasets/iot-environment-dataset) | Not downloaded. The publisher asks researchers to complete a questionnaire; an IEEE DataPort route is also listed. | Valuable normal, port-scan, OS/service-detection, and HTTP-flood PCAPs once access is obtained. |
| [IoT Vulnerability Dataset, Mendeley](https://data.mendeley.com/datasets/7m58kxs742/1) | Not downloaded. The public page lists PCAP and preprocessed CSV files under CC BY 4.0, but the file API returned HTTP 401 here. | Review its actual CSV columns and labels after obtaining a file. Its description concerns attack traffic; it does not establish per-device CVE or low/medium/high labels. |

The current `low`/`medium`/`high` goal is a **device-level risk target**. A
flow tagged `Port_Scanning`, `DDoS`, or `Normal` describes traffic behavior;
it does not by itself determine the risk of the scanned device. Do not merge
these source labels into a single risk column. A future device model needs a
written label policy, reviewed device observations, and validation on devices
or scenarios absent from training. The [combined risk labelling
guide](COMBINED_RISK_LABELING_GUIDE.md) is the starting policy draft.

## Reproduce the downloaded subset

- IoT-23 source files follow this pattern:
  `https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/<scenario>/bro/conn.log.labeled`.
  The six scenario names and hashes are in `additional_dataset_audit.json`.
- Kaggle derivative, version 1:
  `https://www.kaggle.com/api/v1/datasets/download/subhajournal/iotintrusion?datasetVersionNumber=1`
  saved as `data/external/kaggle_iot_intrusion_v1.zip`.
- Edge-IIoTset author's selected ML file, version 5:
  `https://www.kaggle.com/api/v1/datasets/download/mohamedamineferrag/edgeiiotset-cyber-security-dataset-of-iot-iiot/Edge-IIoTset%20dataset%2FSelected%20dataset%20for%20ML%20and%20DL%2FML-EdgeIIoT-dataset.csv?datasetVersionNumber=5`
  saved as `data/external/edge_iiotset_ml_v5.zip`.

These source files are deliberately outside Git and Git LFS. The two new ZIPs
are about 59 MB combined; the selected IoT-23 logs are about 175 MB. The audit
can be reproduced after downloading them, but a clone does not include them.

## IoT-23 behavior baseline

`python3 -m app.train_iot23_behavior_model` trains a separate exploratory
flow-level `benign`/`recon`/`other_attack` model. Three complete publisher
scenarios supply training rows; three different scenarios are held out.
Sampling is seeded and capped per scenario and class. The model and detailed
results are `data/iot23_behavior_model.joblib` and
`data/iot23_behavior_metrics.json`.

In the sampled held-out scenarios, the confusion matrix (rows and columns in
that class order) is `[[5400,315,82],[41,2540,41],[1880,321,307]]`.
Recon recall is 2540/2622, while other-attack recall is only 307/2508.
On the separate Docker lab smoke check, all 15 benign web flows and **all 21
authorised Nmap SYN-scan flows** were predicted benign. The publisher's
`PartOfAHorizontalPortScan` label describes scanning many destinations on
the same port; the lab's Nmap command scanned seven ports on three targets.
The model uses individual connection features and cannot measure fanout or
port diversity across a window. It is unsuitable for lab recon alerts or
device risk scoring. The existing documented lab comparison in
`data/external/lab-captures/recon_comparison_20261208.json` shows why a
window-level approach is needed; that raw comparison is available in Ubuntu.
