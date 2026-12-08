# IoT Risk Labelling Guide

## Purpose

This guide defines how authorised scan observations are labelled for
machine-learning training and evaluation.

The labels describe estimated network exposure. They do not prove that a
device is vulnerable, compromised, or being attacked.

For a future assessment that also uses traffic, verified vulnerability
evidence, and asset context, see the separate
[combined risk labelling guide](COMBINED_RISK_LABELING_GUIDE.md). Its target
must be reviewed independently of these exposure labels.

## Training labels

The supervised model uses:

- low
- medium
- high

The application also supports `unknown`, but unknown observations are not used
as normal supervised training classes in the first model version.

## Low risk

Use `low` when:

- No clearly insecure service is exposed.
- Only expected or protected services are visible.
- The number of open services is small.
- When device identity has been measured, its confidence is reasonable.
- No strong exposure indicator requires immediate review.

Example:

- HTTPS only
- One or two expected services
- No Telnet or FTP
- Device identity confidence above 0.70 when that measurement is available

## Medium risk

Use `medium` when:

- One reviewable exposure indicator is present.
- HTTP or another non-encrypted service is exposed.
- A remote administration service is reachable but may be justified.
- Several services are exposed without clear evidence of necessity.
- Device identity or service evidence is incomplete but still usable.

A medium label means review is recommended. It does not mean compromise.

## High risk

Use `high` when:

- Telnet is exposed.
- Multiple insecure services are exposed.
- FTP is exposed together with other concerning services.
- Several remote administration or insecure services are reachable.
- The device exposes many services and has low identification confidence.
- Multiple independent exposure indicators occur together.

## Unknown

Use `unknown` when:

- The scan returned no usable service evidence.
- Measured device identity confidence is too low to justify the proposed label.
- Required fields are missing.
- The observation is contradictory or incomplete.
- The label cannot be justified from the available evidence.

Unknown records should be retained for testing uncertainty and should not be
silently converted into low risk.

## Simulated lab scan review

In the current Docker lab, `identity_confidence=0.0` is a placeholder for
unavailable identity evidence, not a measured confidence score. Keep the raw
value in the scan export for traceability, but do not use it to assign a risk
label or treat it as a measured zero when training an exposure model. The
service observations can still support a label when their identification is
clear.

For the current service-exposure review:

- HTTPS alone is low. Reachable SSH without another concern is medium because
  its necessity and access restrictions have not been verified.
- MQTT over TLS can be low when the lab scan identifies the TLS tunnel and a
  separate lab probe confirms anonymous MQTT access is denied. A scanned TLS
  port alone does not establish certificate trust or authentication policy on
  an arbitrary device.
- HTTP alone, FTP alone, or HTTP alongside HTTPS is medium. A disabled FTP
  login does not remove the observable open FTP service; record that
  limitation in the label reason.
- Telnet is high. FTP with HTTP is high because it exposes two distinct
  unencrypted services. HTTP with reachable SSH is high because it combines
  an unencrypted service with a reachable administration service.
- Two ports offering the same service do not by themselves count as two
  independent exposure indicators.
- Leave observations without a reliable service identification unlabeled for
  supervised training. Record the reason for exclusion.

These labels express the review policy for simulated service exposure. They
are proposed labels until a human reviewer checks and signs them off. Repeated
scans of the same container do not provide independent training examples or
an independent accuracy estimate.

## Labelling rules

Each labelled record must retain:

- Source of the observation
- Scan identifier
- Device identifier
- Label
- Reason for the label
- Label date
- Reviewer
- Whether the observation is synthetic, simulated, or real authorised data

Labels must be based on observable evidence, not on the model prediction.

## Safety boundary

The label indicates estimated exposure only. It must not claim:

- Confirmed vulnerability
- Confirmed compromise
- Attacker activity
- Causal proof
