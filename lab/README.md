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
