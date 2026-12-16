import csv

from app.exposure_inference import experimental_exposure, reviewed_signature


SCAN = {"target_range": "172.28.0.0/24", "scan_mode": "nmap"}


def device(ip, observed):
    services = []
    for port, protocol, name in reviewed_signature(observed):
        services.append({"port": port, "protocol": protocol, "service_name": name})
    return {"ip_address": ip, "services": services}


def test_reviewed_candidate_and_insufficient_evidence():
    with open("data/exposure_review_scan_14_working.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    supported = next(row for row in rows if row["risk_level"] == "high")
    excluded = next(row for row in rows if not row["risk_level"])
    host = device(supported["ip_address"], supported["observed_services"])
    result = experimental_exposure(SCAN, host)
    assert result["status"] == "available"
    assert result["prediction"] in {"low", "medium", "high"}
    assert result["model_version"] == "scan-exposure-rf-v4-reviewed"
    assert "Matches a reviewed lab profile" in result["reason"]

    assert experimental_exposure(SCAN, device(excluded["ip_address"], excluded["observed_services"]))["status"] == "unavailable"
    changed = device(supported["ip_address"], supported["observed_services"])
    changed["services"][0]["service_name"] = "unknown"
    assert experimental_exposure(SCAN, changed)["status"] == "unavailable"
    supported_change = device(supported["ip_address"], supported["observed_services"])
    supported_change["services"].append({"port": 443, "protocol": "tcp", "service_name": "https"})
    assert experimental_exposure(SCAN, supported_change)["status"] == "candidate"
    for new_scan, new_host in (
        (SCAN, {**host, "ip_address": "172.28.0.240"}),
        ({**SCAN, "target_range": "10.100.0.0/16"}, host),
        ({**SCAN, "scan_mode": "demo"}, host),
    ):
        candidate = experimental_exposure(new_scan, new_host)
        assert candidate["status"] == "candidate"
        assert candidate["prediction"] in {"low", "medium", "high"}
        assert "not been validated" in candidate["reason"]
    assert experimental_exposure(SCAN, {**host, "services": []})["status"] == "unavailable"
    assert experimental_exposure(SCAN, device("172.28.0.240", "1883/tcp mqtt"))["status"] == "unavailable"
    assert experimental_exposure(SCAN, device("172.28.0.240", "443/udp https"))["status"] == "unavailable"


def test_v4_artifact_hash_is_checked_before_loading(tmp_path, monkeypatch):
    import json
    from app import exposure_inference as ei

    metrics = json.loads(ei.METRICS.read_text(encoding="utf-8"))
    metrics["artifact_sha256"] = "0" * 64
    bad = tmp_path / "metrics.json"
    bad.write_text(json.dumps(metrics), encoding="utf-8")
    monkeypatch.setattr(ei, "METRICS", bad)
    ei.model_bundle.cache_clear()
    try:
        try:
            ei.model_bundle()
        except ValueError as error:
            assert "hash mismatch" in str(error)
        else:
            raise AssertionError("tampered artifact hash was accepted")
    finally:
        monkeypatch.undo()
        ei.model_bundle.cache_clear()
