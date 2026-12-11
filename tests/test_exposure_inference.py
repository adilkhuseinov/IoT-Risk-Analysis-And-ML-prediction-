import csv

from app.exposure_inference import experimental_exposure, reviewed_signature


SCAN = {"target_range": "172.28.0.0/24", "scan_mode": "nmap"}


def device(ip, observed):
    services = []
    for port, protocol, name in reviewed_signature(observed):
        services.append({"port": port, "protocol": protocol, "service_name": name})
    return {"ip_address": ip, "services": services}


def test_reviewed_profile_and_scope_boundaries():
    with open("data/exposure_review_scan_14_working.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    supported = next(row for row in rows if row["risk_level"] == "high")
    excluded = next(row for row in rows if not row["risk_level"])
    host = device(supported["ip_address"], supported["observed_services"])
    result = experimental_exposure(SCAN, host)
    assert result["status"] == "available"
    assert result["prediction"] in {"low", "medium", "high"}
    assert result["model_version"] == "scan-exposure-rf-v3-reviewed"
    assert "Seen lab profile" in result["reason"]

    assert experimental_exposure(SCAN, device(excluded["ip_address"], excluded["observed_services"]))["status"] == "unavailable"
    changed = device(supported["ip_address"], supported["observed_services"])
    changed["services"][0]["service_name"] = "unknown"
    assert "differ" in experimental_exposure(SCAN, changed)["reason"]
    assert experimental_exposure(SCAN, {**host, "ip_address": "172.28.0.240"})["status"] == "unavailable"
    assert experimental_exposure({**SCAN, "target_range": "10.100.0.0/16"}, host)["status"] == "unavailable"
    assert experimental_exposure({**SCAN, "scan_mode": "demo"}, host)["status"] == "unavailable"
