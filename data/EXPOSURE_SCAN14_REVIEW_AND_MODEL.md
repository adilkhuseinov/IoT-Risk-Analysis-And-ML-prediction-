# Scan 14 reviewed exposure labels and model v3

The user completed `data/exposure_review_scan_14_working.csv` on 2026-12-09.
The working sheet has 23 unique Docker profiles: five low, eight medium,
eight high, and two excluded with written service-identification reasons.
The 21 labelled observations have a reason, date, and reviewer (`adil`).
The exclusions remain `lab-echo-ports` and `lab-uncertain-tls`.

The raw scan 14 export was not edited. A comparison with a freshly generated
worksheet found changes only in the current `risk_level`, `label_reason`,
`label_date`, and `reviewer` fields. All scan evidence, stable profile IDs,
prior-decision columns, and lab-boundary fields matched. Every labelled row
uses `2026-12-09` as its review date. The service evidence is identical to
scan 13 for all 23 profiles. The user confirmed the same 21 labels and reasons
as scan 13; these are a review of repeated profiles, not 21 new independent
examples. Asset role and impact fields remain blank.

`app.train_exposure_model` was run with `--require-human-reviewed` and the
unaltered scan 14 export as an evidence check. It trained
`data/exposure_model_v3.joblib` on the 21 uniquely labelled profiles and
excluded two. The result files are
`data/exposure_model_v3_metrics.json` and
`data/exposure_model_v3_cv_predictions.csv`.

| Internal leave-one-profile-out result | Value |
| --- | ---: |
| Correct predictions | 15 / 21 |
| Accuracy | 0.714 |
| Balanced accuracy | 0.725 |
| High-class recall | 5 / 8 |
| Rule-policy agreement | 21 / 21 |

Confusion matrix (true rows, predicted columns; low, medium, high):
`[[4, 1, 0], [1, 6, 1], [0, 3, 5]]`.
The six fold errors are listed in the prediction CSV. Results are identical
to provisional model v2 because scan 14 has the same observed service
indicators and labels as scan 13. The new artifact records completed human
review provenance; it does not show improved discrimination. The rule engine
agrees with every label because this exercise labels the same service
indicators that the rule engine uses.

This remains an internal service-exposure policy experiment on one simulated
Docker lab. It is not a general IoT vulnerability or attack detector. Model
v3 is not connected to the dashboard. The combined device/window review
rows still have no low/medium/high combined labels, partial benign traffic
coverage, and no asset-impact context. They cannot be used to train a
combined risk model yet.

`app.attach_reviewed_exposure` joined the reviewed exposure decisions to the
nine draft device/window rows only after checking scan observation ID, stable
profile ID, service evidence, reviewer, reason, and date. The resulting
`data/lab_device_window_review_scan_14_with_exposure.csv` has four low, four
medium, and one high **exposure** label. All nine `combined_risk_level` fields
remain empty and all nine rows remain drafts. The original combined review
CSV is preserved.

To reproduce the reviewed exposure experiment without replacing artifacts:

```sh
python3 -m app.train_exposure_model \
  --review-csv data/exposure_review_scan_14_working.csv \
  --expected-scan-id 14 \
  --raw-scan-csv data/exposure_review_scan_14.csv \
  --require-human-reviewed \
  --model-output data/exposure_model_v3_repeat.joblib \
  --metrics-output data/exposure_model_v3_repeat_metrics.json \
  --predictions-output data/exposure_model_v3_repeat_cv_predictions.csv \
  --model-version scan-exposure-rf-v3-reviewed-repeat
```

To reproduce the evidence join with a fresh output name:

```sh
python3 -m app.attach_reviewed_exposure \
  --combined-review data/lab_device_window_review_scan_14.csv \
  --reviewed-exposure data/exposure_review_scan_14_working.csv \
  --output data/lab_device_window_review_scan_14_with_exposure_repeat.csv
```
