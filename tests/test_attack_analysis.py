import csv
import io
import json
import sqlite3

import pytest
from pathlib import Path

import app.attack_analysis as attack_analysis
from app import database
from app.attack_analysis import import_capture, resolve_log_dir, infer_rows, capture_digest, FEATURES
from app.attack_analysis import model_bundle
from app.auth import create_user
from app.exposure_inference import experimental_exposure, reviewed_signature
from app.recommendations import attack_advice, exposure_advice, catalog
from app.web import create_app


def login(client, username, password):
    client.get("/login")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": token})


def write_flow(directory, uid="flow-1"):
    directory.mkdir(parents=True, exist_ok=True)
    record = {"uid": uid, "ts": 1730000000.0, "id.orig_h": "172.28.0.10",
              "id.orig_p": 50000, "id.resp_h": "172.28.0.20", "id.resp_p": 443,
              "proto": "tcp", "service": "ssl", "conn_state": "SF"}
    (directory / "conn.log").write_text(json.dumps(record) + "\n")
    return record


def test_explanation_reconstructs_score_and_exposure_advice_matches_evidence():
    with open("data/exposure_review_scan_14_working.csv", newline="") as handle:
        row = next(item for item in csv.DictReader(handle) if item["risk_level"] == "high")
    services = [{"port": port, "protocol": proto, "service_name": name}
                for port, proto, name in reviewed_signature(row["observed_services"])]
    result = experimental_exposure({"target_range": "172.28.0.0/24", "scan_mode": "nmap"},
                                   {"ip_address": row["ip_address"], "services": services})
    assert len(result["features"]) == 8
    assert "insecure_service_count" in result["features"]
    assert result["class_score"] == pytest.approx(
        result["baseline_score"] + sum(item["effect"] for item in result["path_features"]))
    advice = exposure_advice(result)
    assert all(item["evidence"].split(" = ")[0] in result["features"] for item in advice)
    assert all(float(item["evidence"].split(" = ")[1]) > 0 for item in advice)
    assert exposure_advice({"status": "unavailable", "features": result["features"]}) == []


def test_attack_advice_requires_supported_prediction_and_observed_flow():
    flow = {"evaluation_status": "supported", "category": "dos", "src_ip": "1.1.1.1",
            "dst_ip": "2.2.2.2", "dst_port": 443, "uid": "u"}
    assert len(attack_advice(flow)) == 1
    assert "2.2.2.2:443" in attack_advice(flow)[0]["evidence"]
    assert attack_advice({**flow, "evaluation_status": "unavailable"}) == []
    assert attack_advice({**flow, "category": "scanning", "evaluation_status": "unavailable"}) == []
    assert attack_advice({**flow, "dst_port": 0}) == []


def test_low_confidence_supported_family_abstains(monkeypatch):
    from types import SimpleNamespace

    pipeline = SimpleNamespace(
        predict=lambda frame: ["backdoor"],
        predict_proba=lambda frame: [[0.64, 0.36]],
        classes_=["backdoor", "normal"],
        named_steps={
            "preprocessor": SimpleNamespace(
                named_transformers_={
                    "categorical": SimpleNamespace(
                        categories_=(
                            ["tcp"],
                            ["-"],
                            ["SF"],
                            ["-"],
                            ["-"],
                            ["-"],
                        )
                    )
                }
            )
        },
    )
    metrics = {
        "confidence_threshold": 0.65,
        "per_category": {
            "backdoor": {"supported": True},
        },
    }
    monkeypatch.setattr(attack_analysis, "model_bundle",
                        lambda: ({"pipeline": pipeline,
                                  "model_version": "test-model"}, metrics))

    row = {name: 0 for name in FEATURES}
    row.update(uid="u", start_time_utc="2026-12-12T00:00:00+00:00",
               src_ip="172.28.0.10", dst_ip="172.28.0.20", dst_port=443,
               proto="tcp", service="-", conn_state="SF",
               ssl_version="-", http_method="-", http_version="-")
    results, _ = attack_analysis.infer_rows([row])
    assert results[0]["status"] == "unavailable"
    assert results[0]["category"] is None
    assert results[0]["class_score"] == 0.64
    assert "below the 0.65" in results[0]["reason"]


def test_incompatible_categorical_input_abstains():
    row = {name: 0 for name in FEATURES}
    row.update(uid="u", start_time_utc="2026-12-12T00:00:00+00:00",
               src_ip="172.28.0.10", dst_ip="172.28.0.20", dst_port=443,
               proto="not-a-trained-protocol", service="-", conn_state="SF",
               ssl_version="-", http_method="-", http_version="-")
    results, _ = infer_rows([row])
    assert results[0]["status"] == "unavailable"
    assert results[0]["category"] is None


def test_attack_detail_uses_class_score_label():
    for template_path in (
        Path("app/templates/dashboard.html"),
        Path("app/templates/attack.html"),
    ):
        template = template_path.read_text(encoding="utf-8")
        assert "<dt>Class score</dt>" in template
        assert "Uncalibrated class score" not in template
    dashboard = Path("app/templates/dashboard.html").read_text(encoding="utf-8")
    assert "<dt>ML scope</dt>" not in dashboard


def test_support_gates_and_nine_family_catalog():
    _, metrics = model_bundle()
    assert metrics["model_version"] == "ton-iot-attack-rf-v4-source-only"
    assert metrics["training_rows"] == 165461
    assert not set(metrics["training_sources"]) & set(metrics["held_out_sources"])
    assert set(catalog()["attack"]) == set(metrics["categories"]) - {"normal"}
    for item in metrics["per_category"].values():
        expected = (item["training_source_groups"] >= 2 and item["held_out_flows"] >= 50
                    and item["precision"] >= .70 and item["recall"] >= .70
                    and item["benign_lab_false_flag_rate"] <= .05
                    and item["max_benign_capture_false_flag_rate"] <= .05)
        assert item["supported"] == expected


def test_capture_import_validation_atomicity_and_duplicate(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "db.sqlite")
    database.init_db()
    with database.get_connection() as connection:
        connection.execute("INSERT INTO user_account(username,password_hash,role) VALUES ('a','x','admin')")
    root = tmp_path / "captures"
    directory = root / "good"
    record = write_flow(directory)
    first_hash = capture_digest(directory)
    (directory / "ssh.log").write_text('{"uid":"flow-1","auth_success":false}\n')
    assert capture_digest(directory) != first_hash
    with pytest.raises(ValueError):
        resolve_log_dir(root, "../outside")
    with pytest.raises(ValueError):
        resolve_log_dir(root, str(directory))
    outside = tmp_path / "outside"
    write_flow(outside)
    (root / "link-out").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="outside"):
        resolve_log_dir(root, "link-out")
    bad = root / "bad"
    write_flow(bad)
    (bad / "conn.log").write_text("{bad json\n")
    with pytest.raises(ValueError):
        import_capture(root, "bad", 1)
    (bad / "conn.log").write_text(json.dumps(record) + "\n" + json.dumps(record) + "\n")
    with pytest.raises(ValueError, match="multiple records"):
        import_capture(root, "bad", 1)
    with database.get_connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM attack_capture").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM attack_flow").fetchone()[0] == 0
    import app.attack_analysis as analysis
    original_infer = analysis.infer_rows

    def duplicate_result(rows):
        results, version = original_infer(rows)
        return results * 2, version

    monkeypatch.setattr(analysis, "infer_rows", duplicate_result)
    with pytest.raises(sqlite3.IntegrityError):
        import_capture(root, "good", 1)
    with database.get_connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM attack_capture").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM attack_flow").fetchone()[0] == 0
    monkeypatch.setattr(analysis, "infer_rows", original_infer)
    capture_id = import_capture(root, "good", 1)
    assert capture_id == 1
    with pytest.raises(sqlite3.IntegrityError):
        import_capture(root, "good", 1)
    with database.get_connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM attack_capture").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM attack_flow").fetchone()[0] == 1


def test_ml_and_attack_views_exports_and_import_permissions(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "web.sqlite")
    root = tmp_path / "captures"
    write_flow(root / "saved")
    app = create_app({"TESTING": True, "SECRET_KEY": "test", "LAB_CAPTURE_ROOT": str(root)})
    create_user("viewer", "viewer-password", "viewer")
    create_user("admin", "admin-password", "admin")
    viewer = app.test_client()
    login(viewer, "viewer", "viewer-password")
    assert viewer.get("/?mode=attack").status_code == 200
    assert b"Category evaluation" in viewer.get("/?mode=attack").data
    assert b"ton-iot-attack-rf-v4-source-only" in viewer.get("/?mode=attack").data
    assert b"Import saved lab capture" not in viewer.get("/?mode=attack").data
    with viewer.session_transaction() as session:
        viewer_token = session["csrf_token"]
    assert viewer.post("/attack/import", data={"csrf_token": viewer_token, "log_dir": "saved"}).status_code == 403
    admin = app.test_client()
    login(admin, "admin", "admin-password")
    admin.get("/?mode=attack")
    with admin.session_transaction() as session:
        token = session["csrf_token"]
    assert admin.post("/attack/import", data={"csrf_token": token,
                                               "log_dir": "../outside"}).status_code == 302
    response = admin.post("/attack/import", data={"csrf_token": token, "log_dir": "saved"})
    assert response.status_code == 302
    assert "mode=attack" in response.location
    assert b"flow-1" in viewer.get("/?mode=attack").data
    attack_csv = viewer.post("/export.csv", data={
        "csrf_token": viewer_token, "mode": "attack", "confirmed": "yes",
    }).data.decode()
    assert "capture_sha256" in attack_csv and "evaluation_status" in attack_csv
    assert "advice_evidence" in attack_csv
    assert "rule_priority" not in attack_csv and "experimental_ml_exposure" not in attack_csv
    assert b"Rule priorities" not in viewer.get("/?mode=rules").data
    assert b"Experimental ML exposure" in viewer.get("/?mode=ml").data
