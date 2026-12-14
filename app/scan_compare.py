"""Compare two completed scans without treating an IP match as verified identity."""

from __future__ import annotations

from collections import Counter

from app.assessment_store import assessment_for_device
from app.dashboard import load_devices


def service_set(device: dict) -> set[str]:
    return {
        f"{service['port']}/{service['protocol']} {service.get('service_name') or 'unknown'}"
        for service in device["services"]
    }


def compare_scans(connection, previous: dict, current: dict) -> tuple[list[dict], dict]:
    old = load_devices(connection, previous["scan_id"])
    new = load_devices(connection, current["scan_id"])
    for device in old:
        device["assessment"] = assessment_for_device(connection, previous, device)
    for device in new:
        device["assessment"] = assessment_for_device(connection, current, device)

    old_macs = Counter(str(device["mac_address"]).lower() for device in old
                       if device["mac_address"])
    new_macs = Counter(str(device["mac_address"]).lower() for device in new
                       if device["mac_address"])
    old_by_mac = {str(device["mac_address"]).lower(): device for device in old
                  if device["mac_address"] and old_macs[str(device["mac_address"]).lower()] == 1}
    old_by_ip = {device["ip_address"]: device for device in old}
    matched_old = set()
    matched_new = set()
    pairs = []

    for device in new:
        mac = str(device["mac_address"]).lower() if device["mac_address"] else None
        prior = old_by_mac.get(mac) if mac and new_macs[mac] == 1 else None
        if prior is not None:
            pairs.append((prior, device, "MAC match"))
            matched_old.add(prior["device_id"])
            matched_new.add(device["device_id"])

    for device in new:
        if device["device_id"] in matched_new:
            continue
        prior = old_by_ip.get(device["ip_address"])
        if prior is None or prior["device_id"] in matched_old:
            continue
        if prior["mac_address"] and device["mac_address"]:
            continue
        pairs.append((prior, device, "IP match; identity unverified"))
        matched_old.add(prior["device_id"])
        matched_new.add(device["device_id"])

    pairs.extend((None, device, "New observation") for device in new
                 if device["device_id"] not in matched_new)
    pairs.extend((device, None, "Not seen in current scan") for device in old
                 if device["device_id"] not in matched_old)

    rows = []
    for prior, device, match_basis in pairs:
        before = service_set(prior) if prior else set()
        after = service_set(device) if device else set()
        if prior is None:
            change = "New"
        elif device is None:
            change = "Not observed"
        elif (before != after or prior["ip_address"] != device["ip_address"]
              or prior["assessment"]["prediction"] != device["assessment"]["prediction"]
              or prior["assessment"]["status"] != device["assessment"]["status"]
              or prior["assessment"]["model_version"] != device["assessment"]["model_version"]):
            change = "Changed"
        else:
            change = "Unchanged"
        rows.append({
            "previous": prior, "current": device, "match_basis": match_basis,
            "change": change,
            "added_services": sorted(after - before) if prior and device else [],
            "removed_services": sorted(before - after) if prior and device else [],
        })
    rows.sort(key=lambda row: (
        {"Changed": 0, "New": 1, "Not observed": 2, "Unchanged": 3}[row["change"]],
        (row["current"] or row["previous"])["ip_address"],
    ))
    counts = Counter(row["change"] for row in rows)
    return rows, {name: counts[name] for name in ("Changed", "New", "Not observed", "Unchanged")}
