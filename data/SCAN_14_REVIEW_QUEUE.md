# Scan 14: device/window review queue

The [fresh scan](exposure_review_scan_14.csv) completed at
2026-12-08 15:51:06 UTC. The controlled HTTPS capture began about seven
seconds later. [Nine device/window rows](lab_device_window_review_scan_14.csv)
link the scan to [27 Zeek flows](lab_device_window_flows_scan_14.csv). The
raw scan export has no exposure labels, and the combined rows have no risk
labels. The [completed exposure worksheet](exposure_review_scan_14_working.csv)
now has 21 labels reviewed by Adil on 2026-12-09 and two documented
exclusions. It covers
all 23 scan 14 profiles. It retains the current scan fields and adds the
stable profile ID, expected ports, known lab boundary, empty asset context
fields, and earlier scan 13 decisions in columns beginning `prior_`.

All 23 scan 14 service strings match scan 13. The earlier exposure labels
below are **review context only**; they were not copied into scan 14 or the
combined review rows. The 27 normal connections cover three known HTTPS
requests per listed profile, not all behaviour of these devices.

| Profile | IP | Scan 14 observed services | Scan 13 exposure label | Scan 13 reviewer |
| --- | --- | --- | --- | --- |
| `lab-https-only` | `.70` | 443 HTTPS | low | AI proposal; pending |
| `lab-http-https` | `.90` | 80 HTTP; 443 HTTPS | medium | AI proposal; pending |
| `lab-ssh-https` | `.120` | 22 SSH; 443 HTTPS | medium | AI proposal; pending |
| `lab-dual-https` | `.130` | 443 HTTPS; 8443 HTTPS | low | adil |
| `lab-ftp-https` | `.160` | 21 FTP; 443 HTTPS | medium | adil |
| `lab-ftp-webtls` | `.180` | 21 FTP; 80 HTTP; 443 HTTPS | high | adil |
| `lab-ssh-dualtls` | `.200` | 22 SSH; 443 HTTPS; 8443 HTTPS | medium | AI proposal; pending |
| `lab-https-mqtts` | `.220` | 443 HTTPS; 8883 MQTT over TLS | low | AI proposal; pending |
| `lab-dualhttps-mqtts` | `.230` | 443 HTTPS; 8443 HTTPS; 8883 MQTT over TLS | low | AI proposal; pending |

The completed review checked the full scan service evidence. For a future
review, enter the decision in
`risk_level`, the observed evidence in `label_reason`, the date in
`label_date`, and your name in `reviewer`. Use `low`, `medium`, or `high` only
when the [exposure labelling guide](LABELING_GUIDE.md) supports it. Use
`unknown` when the evidence is insufficient; keep an observation excluded
from training if its service identification remains unreliable. The raw
scan 14 export stays intact. The three previously reviewed scan 13 labels
listed above were confirmed against scan 14. The other earlier proposals
were also reviewed; the resulting current labels and reasons match scan 13.

The worksheet also has `asset_role` and `impact_if_affected` fields, which
are still blank. Record the intended lab scenario and consequence if known;
leave them blank rather
than inventing a real IoT asset. The known `access_boundary` is the isolated
Docker bridge. Earlier suggestions in `prior_risk_level` are context for
review, not current labels or independent training examples.

The [review and model audit](EXPOSURE_SCAN14_REVIEW_AND_MODEL.md) records the
evidence check and the separate exposure model v3 result. It does not change
the status of the combined device/window rows below.

For the combined task, record each profile's role, access boundary, expected
services, and consequence of a problem. Decide whether the available traffic
window is adequate; it is currently marked `partial`. A missing attack in
three benign requests cannot justify a low combined label. If the evidence
is still insufficient, use `unknown` after human review or leave the draft
label blank. Do not train on these draft rows.
