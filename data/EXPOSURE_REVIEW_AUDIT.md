# Scan 13 exposure proposal check

On 2026-12-08, the 23 scan observations in
`data/exposure_review_scan_13_labeled.csv` were compared with the stable
`profile_id`, `ip_address`, and `expected_ports` in `lab/profiles.csv`.
Every observed open port matched the expected lab profile. The 15 labels with
reviewer text `Codex AI-assisted proposal; human review pending` were checked
against the service names, their written reasons, and `data/LABELING_GUIDE.md`.
No contradiction was found in that **service-exposure** evidence.

The two unlabeled observations remain excluded: one presents echo services
on ports often used by FTP/Telnet/HTTP, and the other is an unrecognized TLS
endpoint. A port number alone does not identify an application service.

This check is an agent assessment of the recorded lab evidence. It does not
replace a personal human review. The 15 `reviewer` fields remain pending, and
the file has not been relabeled. These observations describe one Docker lab
scan, so repeating or fitting them does not establish general device-risk
accuracy. No combined device/window risk labels were created by this check.
