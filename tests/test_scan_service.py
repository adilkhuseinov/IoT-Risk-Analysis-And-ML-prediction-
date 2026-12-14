from app import database
from app.auth import create_user
from app.scan_service import save_demo_scan


def test_new_scan_saves_observations_without_rule_assessments(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "scan.db")
    database.init_db()
    create_user("admin", "test-password-123", "admin")
    with database.get_connection() as connection:
        user_id = connection.execute("SELECT user_id FROM user_account").fetchone()[0]

    scan_id = save_demo_scan(user_id, "192.168.1.0/24")
    with database.get_connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM device_observation WHERE scan_id=?",
                                  (scan_id,)).fetchone()[0] == 3
        assert connection.execute("SELECT COUNT(*) FROM service_observation").fetchone()[0] == 4
        assert connection.execute("SELECT COUNT(*) FROM risk_assessment").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM recommendation").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM model_prediction").fetchone()[0] == 0
        assessments = connection.execute(
            "SELECT status, prediction, assessed_at FROM exposure_assessment ORDER BY device_id"
        ).fetchall()
        assert len(assessments) == 3
        assert [row["status"] for row in assessments] == ["candidate", "candidate", "unavailable"]
        assert all(row["assessed_at"] for row in assessments)
