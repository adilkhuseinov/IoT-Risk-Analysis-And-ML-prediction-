# IoT Risk FYP handoff

Read this file when continuing in a new chat. The active repository is
`/Users/adil/Desktop/Investigation/IoT-Risk-Analysis-And-ML-prediction-` on
Mac and `/home/parallels/Desktop/IoT-Risk` in Parallels VM
`Ubuntu 26.04 ARM64`. Check `git status` and `git log -1` before changes.
At this handoff the VM is stopped; check its state before work. Git LFS stores
`data/*.joblib`.

## Objective and constraints

Build an FYP that combines authorised service scans, traffic evidence, and
reviewed context into **low/medium/high device review priority**. The
project uses a Spiral methodology: document risks, build and evaluate a small
iteration, then plan the next. The dashboard is the final stage. The user has
no permission to scan outside the isolated Docker lab and has no physical
IoT devices. User-selected contexts:
**smart home and industrial IoT**; see
`data/ASSET_CONTEXT_SCENARIOS.md`. Do not present service emulations as real
firmware, vulnerability matches, or independent physical devices.

## Current evidence

- `lab/profiles.csv`: 23 fixed-IP Docker service profiles on `iot-lab`.
- `data/exposure_review_scan_14_working.csv`: 21 human-reviewed scan
  exposure labels (five low, eight medium, eight high); two excluded.
- `data/exposure_model_v3_metrics.json`: reviewed exposure experiment,
  15/21 correct in leave-one-profile-out checks; same result as v2 because
  the service features and labels are unchanged. Model stays out of dashboard.
- `data/lab_device_window_review_scan_14_with_exposure.csv`: nine draft
  device/window records have reviewed **exposure** labels, but all combined
  labels remain blank. Benign traffic coverage is partial; asset impact is
  unknown.
- `data/dual_source_lab_validation_20261209.json`: 18 normal HTTP flows
  from one ephemeral client and 21 controlled probes from another. The fixed
  window indicator marked the probe source (1/1 window) and left the normal
  source unmarked (0/2 windows). This is one simulated lab check.
- Raw PCAPs and Zeek logs are ignored under `data/external/lab-captures/`
  on Mac and Ubuntu. Other public traffic/CVE datasets are separate tasks;
  their labels cannot be copied into device risk.

## Next work

Define and review synthetic asset roles, access boundaries, and impact for
both contexts. Keep profile identity and traffic-window provenance. Gather
scenario-specific normal and controlled adverse traffic where needed. Have a
human review combined device/window labels before training. Reserve profiles
or scenarios for evaluation and report abstentions and missed high labels.
Do not wire a combined model into the dashboard until that evidence exists.

Key guides: `data/COMBINED_RISK_LABELING_GUIDE.md`, `data/LABELING_GUIDE.md`,
and `lab/README.md`.
