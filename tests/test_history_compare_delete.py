from app import database
from app.auth import create_user
from app.demo_scanner import run_demo_scan
from app.scan_compare import compare_scans
from app.scan_service import save_demo_scan
from app.web import create_app


def setup_app(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "history.db")
    app = create_app({"TESTING": True, "SECRET_KEY": "history-test"})
    create_user("admin", "admin-password-123", "admin")
    create_user("viewer", "viewer-password-123", "viewer")
    with database.get_connection() as connection:
        users = {row["role"]: row["user_id"] for row in connection.execute(
            "SELECT user_id, role FROM user_account"
        )}
    return app, users


def client_for(app, user_id):
    client = app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = user_id
    client.get("/history")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    return client, token


def test_comparison_uses_saved_assessments_and_cautious_identity_matching(tmp_path, monkeypatch):
    app, users = setup_app(tmp_path, monkeypatch)
    first_id = save_demo_scan(users["admin"], "192.168.1.0/24")

    def later_scan(target):
        result = run_demo_scan(target)
        result["devices"][0]["ip_address"] = "192.168.1.2"
        result["devices"][0]["services"][1].update(
            port=80, service_name="http", product="Example HTTP",
        )
        result["devices"].pop(2)
        result["devices"].append({
            "ip_address": "192.168.1.30", "mac_address": "AA:BB:CC:99:88:77",
            "vendor": "Unknown", "device_type": "Unknown", "identity_confidence": None,
            "services": [{"port": 443, "protocol": "tcp", "service_name": "https",
                          "product": "Example HTTPS", "version": None}],
        })
        return result

    monkeypatch.setattr("app.scan_service.run_demo_scan", later_scan)
    second_id = save_demo_scan(users["admin"], "192.168.1.0/24")
    with database.get_connection() as connection:
        scans = [dict(row) for row in connection.execute(
            "SELECT scan_id, target_range, scan_mode, completed_at FROM scan ORDER BY scan_id"
        )]
        rows, counts = compare_scans(connection, scans[0], scans[1])
    assert counts == {"Changed": 1, "New": 1, "Not observed": 1, "Unchanged": 1}
    changed = next(row for row in rows if row["change"] == "Changed")
    assert changed["match_basis"] == "MAC match"
    assert changed["previous"]["ip_address"] == "192.168.1.1"
    assert changed["current"]["ip_address"] == "192.168.1.2"
    assert "80/tcp http" in changed["added_services"]
    assert "443/tcp https" in changed["removed_services"]
    assert changed["previous"]["assessment"]["assessment_source"] == "saved"
    assert changed["current"]["assessment"]["assessment_source"] == "saved"

    viewer, _ = client_for(app, users["viewer"])
    page = viewer.get(f"/compare?scan_id={second_id}&previous_id={first_id}")
    assert page.status_code == 200
    assert b"MAC match" in page.data
    assert b"Not observed" in page.data
    assert b"saved" in page.data
    assert b"Delete scan" not in viewer.get("/history").data
    assert viewer.get(f"/compare?scan_id={first_id}&previous_id={second_id}").status_code == 404


def test_ip_only_match_is_unverified_and_legacy_assessment_is_recalculated(tmp_path, monkeypatch):
    _, users = setup_app(tmp_path, monkeypatch)
    first_id = save_demo_scan(users["admin"], "192.168.1.0/24")
    second_id = save_demo_scan(users["admin"], "192.168.1.0/24")
    with database.get_connection() as connection:
        connection.execute(
            "UPDATE device_observation SET mac_address = NULL WHERE scan_id = ? AND ip_address = '192.168.1.1'",
            (first_id,),
        )
        connection.execute(
            "UPDATE device_observation SET mac_address = 'AA:00:00:00:00:01' "
            "WHERE scan_id = ? AND ip_address = '192.168.1.10'", (first_id,),
        )
        connection.execute(
            "DELETE FROM exposure_assessment WHERE device_id IN "
            "(SELECT device_id FROM device_observation WHERE scan_id = ?)", (first_id,),
        )
        scans = [dict(row) for row in connection.execute(
            "SELECT scan_id, target_range, scan_mode, completed_at FROM scan ORDER BY scan_id"
        )]
        rows, _ = compare_scans(connection, scans[0], scans[1])
    ip_match = next(row for row in rows if row["current"] and
                    row["current"]["ip_address"] == "192.168.1.1")
    assert ip_match["match_basis"] == "IP match; identity unverified"
    assert ip_match["previous"]["assessment"]["assessment_source"] == "recalculated"
    camera_rows = [row for row in rows if
                   (row["current"] or row["previous"])["ip_address"] == "192.168.1.10"]
    assert {row["change"] for row in camera_rows} == {"New", "Not observed"}


def test_scan_delete_requires_admin_confirmation_and_cascades(tmp_path, monkeypatch):
    app, users = setup_app(tmp_path, monkeypatch)
    old_id = save_demo_scan(users["admin"], "192.168.1.0/24")
    keep_id = save_demo_scan(users["admin"], "192.168.1.0/24")
    with database.get_connection() as connection:
        device_id = connection.execute(
            "SELECT device_id FROM device_observation WHERE scan_id = ? LIMIT 1", (old_id,),
        ).fetchone()[0]
        assessment_id = connection.execute(
            "INSERT INTO risk_assessment (device_id, risk_level, explanation, rule_version) "
            "VALUES (?, 'low', 'legacy', 'rules-v1')", (device_id,),
        ).lastrowid
        connection.execute(
            "INSERT INTO recommendation (assessment_id, message, priority) VALUES (?, 'legacy', 'low')",
            (assessment_id,),
        )
        connection.execute(
            "INSERT INTO model_prediction (device_id, predicted_risk, confidence, probabilities_json, model_version) "
            "VALUES (?, 'low', 0.5, '{}', 'legacy')", (device_id,),
        )
    viewer, viewer_token = client_for(app, users["viewer"])
    payload = {"scan_id": old_id, "confirmed": "yes", "csrf_token": viewer_token}
    assert viewer.post("/history/delete", data=payload).status_code == 403
    admin, admin_token = client_for(app, users["admin"])
    assert b"Delete scan" in admin.get("/history").data
    assert admin.post("/history/delete", data={"scan_id": old_id,
                                               "csrf_token": admin_token}).status_code == 400
    assert admin.post("/history/delete", data=payload).status_code == 400
    assert admin.post("/history/delete", data={**payload,
                                               "csrf_token": admin_token}).status_code == 302
    with database.get_connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM scan WHERE scan_id = ?", (old_id,)).fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM scan WHERE scan_id = ?", (keep_id,)).fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM device_observation WHERE scan_id = ?", (old_id,)).fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM service_observation WHERE device_id = ?", (device_id,)).fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM exposure_assessment WHERE device_id = ?", (device_id,)).fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM risk_assessment WHERE device_id = ?", (device_id,)).fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM recommendation WHERE assessment_id = ?", (assessment_id,)).fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM model_prediction WHERE device_id = ?", (device_id,)).fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM audit_event WHERE event_type = 'scan_deleted'").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM audit_event WHERE description = ?", (f"scan_id={old_id}",)).fetchone()[0] == 1


def test_capture_delete_removes_imported_flows_only(tmp_path, monkeypatch):
    app, users = setup_app(tmp_path, monkeypatch)
    with database.get_connection() as connection:
        capture_id = connection.execute(
            "INSERT INTO attack_capture (relative_dir, capture_sha256, model_version, flow_count, imported_by) "
            "VALUES ('test', 'hash-one', 'test-model', 1, ?)", (users["admin"],),
        ).lastrowid
        connection.execute(
            "INSERT INTO attack_flow (capture_id, uid, start_time_utc, src_ip, dst_ip, dst_port, "
            "service, raw_category, category, evaluation_status, class_score, reason) "
            "VALUES (?, 'flow-1', '2026-12-14T00:00:00+00:00', '172.28.0.10', '172.28.0.20', "
            "80, 'http', 'dos', 'dos', 'supported', 0.9, 'test')", (capture_id,),
        )
    viewer, viewer_token = client_for(app, users["viewer"])
    assert viewer.post("/attack/delete", data={"capture_id": capture_id,
                                               "confirmed": "yes", "csrf_token": viewer_token}).status_code == 403
    admin, token = client_for(app, users["admin"])
    assert admin.post("/attack/delete", data={"capture_id": capture_id,
                                              "confirmed": "yes", "csrf_token": token}).status_code == 302
    with database.get_connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM attack_capture").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM attack_flow").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM audit_event WHERE event_type = 'capture_deleted'").fetchone()[0] == 1
