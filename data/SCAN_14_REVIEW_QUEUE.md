# Scan 14: device/window review queue

The [fresh scan](exposure_review_scan_14.csv) completed at
2026-12-08 15:51:06 UTC. The controlled HTTPS capture began about seven
seconds later. [Nine device/window rows](lab_device_window_review_scan_14.csv)
link the scan to [27 Zeek flows](lab_device_window_flows_scan_14.csv). The
current scan has no exposure labels, and the combined rows have no risk labels.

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

Review the full banners and service evidence in the fresh scan CSV before
assigning an exposure label. Record the decision, reason, reviewer, and date
in a new reviewed copy so the raw scan export remains intact. The three
previously reviewed scan 13 labels still need confirmation against scan 14.

For the combined task, record each profile's role, access boundary, expected
services, and consequence of a problem. Decide whether the available traffic
window is adequate; it is currently marked `partial`. A missing attack in
three benign requests cannot justify a low combined label. If the evidence
is still insufficient, use `unknown` after human review or leave the draft
label blank. Do not train on these draft rows.
