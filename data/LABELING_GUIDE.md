# IoT Risk Labelling Guide

## Purpose

This guide defines how authorised scan observations are labelled for
machine-learning training and evaluation.

The labels describe estimated network exposure. They do not prove that a
device is vulnerable, compromised, or being attacked.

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
- Device identification has reasonable confidence.
- No strong exposure indicator requires immediate review.

Example:

- HTTPS only
- One or two expected services
- No Telnet or FTP
- Device identity confidence above 0.70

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
- Device identity confidence is very low.
- Required fields are missing.
- The observation is contradictory or incomplete.
- The label cannot be justified from the available evidence.

Unknown records should be retained for testing uncertainty and should not be
silently converted into low risk.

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
