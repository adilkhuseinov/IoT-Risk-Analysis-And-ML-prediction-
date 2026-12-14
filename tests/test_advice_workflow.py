import csv
import io
import json

from app import database
from app.auth import create_user
from app.scan_service import save_demo_scan
from app.web import create_app


def authenticated_client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "advice.db")
    app = create_app({"TESTING": True, "SECRET_KEY": "advice-test"})
    create_user("viewer", "view-password-123", "viewer")
    with database.get_connection() as connection:
        user_id = connection.execute("SELECT user_id FROM user_account").fetchone()[0]
    client = app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = user_id
    client.get("/")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    return client, user_id, token


def test_exposure_advice_confirmation_and_complete_csv(tmp_path, monkeypatch):
    client, user_id, token = authenticated_client(tmp_path, monkeypatch)
    scan_id = save_demo_scan(user_id, "192.168.1.0/24")
    with database.get_connection() as connection:
        device_id = connection.execute(
            "SELECT device_id FROM device_observation WHERE scan_id = ? AND ip_address = ?",
            (scan_id, "192.168.1.10"),
        ).fetchone()[0]

    detail_url = f"/?mode=ml&scan_id={scan_id}&device_id={device_id}"
    before = client.get(detail_url).get_data(as_text=True)
    assert "Verify the observed service list" in before
    assert "Potentially disruptive advice is available for has_telnet = 1" in before
    assert "Review whether Telnet is needed" not in before

    form = {"csrf_token": token, "kind": "device", "scan_id": scan_id,
            "device_id": device_id, "advice_id": "review_telnet"}
    assert client.post("/advice/confirm", data=form).status_code == 400
    assert client.post("/advice/confirm", data={**form, "confirmed": "yes",
                                                "advice_id": "invalid"}).status_code == 404
    assert client.post("/advice/confirm", data={**form, "confirmed": "yes"}).status_code == 302
    after = client.get(detail_url).get_data(as_text=True)
    assert "Review whether Telnet is needed" in after
    assert "Owner review required before changes" in after

    assert client.get("/export.csv").status_code == 405
    export = {"csrf_token": token, "mode": "ml", "scan_id": scan_id}
    assert client.post("/export.csv", data=export).status_code == 400
    response = client.post("/export.csv", data={**export, "confirmed": "yes"})
    assert response.status_code == 200
    rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
    assert "mac_address" not in rows[0]
    assert {row["ip_address"] for row in rows} == {
        "192.168.1.1", "192.168.1.10", "192.168.1.25",
    }
    telnet = next(row for row in rows if row["advice_id"] == "review_telnet")
    assert telnet["ip_address"] == "192.168.1.10"
    assert telnet["advice_evidence"] == "has_telnet = 1"
    assert telnet["requires_confirmation"] == "True"
    assert telnet["advice_source"].startswith("https://")
    assert telnet["experimental_ml_status"] == "candidate"
    assert telnet["assessed_at"]
    assert telnet["assessment_source"] == "saved"
    assert telnet["vendor_hint"] == "Example Camera Vendor"
    assert telnet["identity_score"].startswith("0.72")
    assert telnet["decision_path_explanation"]
    assert json.loads(telnet["model_features_json"])["has_telnet"] == 1
    assert isinstance(json.loads(telnet["decision_path_features_json"]), list)
    assert any(row["experimental_ml_exposure"] == "unavailable" and not row["advice"]
               for row in rows)


def test_attack_advice_confirmation_and_export(tmp_path, monkeypatch):
    client, user_id, token = authenticated_client(tmp_path, monkeypatch)
    with database.get_connection() as connection:
        capture_id = connection.execute(
            "INSERT INTO attack_capture (relative_dir, capture_sha256, model_version, flow_count, imported_by) "
            "VALUES ('test', 'test-hash', 'test-model', 1, ?)", (user_id,),
        ).lastrowid
        flow_id = connection.execute(
            "INSERT INTO attack_flow (capture_id, uid, start_time_utc, src_ip, dst_ip, dst_port, "
            "service, raw_category, category, evaluation_status, class_score, reason) "
            "VALUES (?, 'flow-1', '2026-12-14T00:00:00+00:00', '172.28.0.10', "
            "'172.28.0.20', 80, 'http', 'dos', 'dos', 'supported', 0.9, 'Internal gate passed')",
            (capture_id,),
        ).lastrowid
    url = f"/?mode=attack&capture_id={capture_id}&flow_id={flow_id}"
    before = client.get(url).get_data(as_text=True)
    assert "Potentially disruptive advice is available" in before
    assert "reviewed rate limit or containment step" not in before
    response = client.post("/advice/confirm", data={
        "csrf_token": token, "kind": "flow", "capture_id": capture_id,
        "flow_id": flow_id, "advice_id": "dos", "confirmed": "yes",
    })
    assert response.status_code == 302
    assert "reviewed rate limit or containment step" in client.get(url).get_data(as_text=True)
    export = client.post("/export.csv", data={
        "csrf_token": token, "mode": "attack", "capture_id": capture_id, "confirmed": "yes",
    })
    assert export.status_code == 200
    rows = list(csv.DictReader(io.StringIO(export.get_data(as_text=True))))
    assert rows[0]["advice_evidence"].startswith("172.28.0.10 → 172.28.0.20:80")
    assert rows[0]["requires_confirmation"] == "True"
