"""Read-only checks for the preserved Ubuntu presentation database."""

import csv
import io
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path


ROOT = Path("/home/parallels/Desktop/IoT-Risk")
sys.path.insert(0, str(ROOT))

from app.exposure_inference import model_bundle  # noqa: E402
from app.exposure_inference import experimental_exposure  # noqa: E402
from app.dashboard import load_devices  # noqa: E402
from app.web import create_app  # noqa: E402


def main():
    connection = sqlite3.connect(ROOT / "data/iot_risk.db")
    scans = connection.execute(
        "SELECT scan_id, scan_mode, target_range FROM scan WHERE status='completed' ORDER BY scan_id DESC LIMIT 5"
    ).fetchall()
    users = connection.execute("SELECT user_id, username, role FROM user_account WHERE is_active=1").fetchall()
    print("Recent scans:", scans)
    print("Active account roles:", [(name, role) for _, name, role in users])
    assert any(scan_id == 14 for scan_id, _, _ in scans), "Saved scan 14 is absent"
    assert {role for _, _, role in users} >= {"admin", "viewer"}
    print("Loaded model:", model_bundle()["model_version"])
    connection.row_factory = sqlite3.Row
    scan = {"target_range": "172.28.0.0/24", "scan_mode": "nmap"}
    results = [experimental_exposure(scan, host) for host in load_devices(connection, 14)]
    available = sum(result["status"] == "available" for result in results)
    print("Scan 14 v3 scope: available", available, "unavailable", len(results) - available)
    assert (available, len(results) - available) == (21, 2)

    app = create_app({"TESTING": True, "SECRET_KEY": "vm-verification-only"})
    for user_id, name, role in users:
        client = app.test_client()
        assert client.get("/login").status_code == 200
        assert client.get("/").status_code == 302
        with client.session_transaction() as session:
            session["user_id"] = user_id
        ml_response = client.get("/?mode=ml&scan_id=14")
        assert ml_response.status_code == 200
        assert b"Experimental ML exposure" in ml_response.data
        assert b"Seen lab profile; internal experiment" in ml_response.data
        assert b"Unavailable" in ml_response.data
        assert b"Rule explanation" not in ml_response.data
        assert b"rules-v1" not in ml_response.data
        rule_response = client.get("/?mode=rules&scan_id=14")
        assert rule_response.status_code == 200
        assert b"Rule explanation" in rule_response.data
        assert b"scan-exposure-rf-v3-reviewed" not in rule_response.data
        assert client.get("/inventory?mode=ml&scan_id=14").status_code == 200
        assert client.get("/history").status_code == 200
        attack_response = client.get("/?mode=attack")
        assert attack_response.status_code == 200
        assert b"Attack analysis" in attack_response.data
        assert (b"Import saved lab capture" in attack_response.data) == (role == "admin")
        assert client.get("/scan").status_code == (200 if role == "admin" else 403)
        ml_csv = client.get("/export.csv?mode=ml&scan_id=14")
        rules_csv = client.get("/export.csv?mode=rules&scan_id=14")
        assert ml_csv.status_code == rules_csv.status_code == 200
        records = list(csv.DictReader(io.StringIO(ml_csv.get_data(as_text=True))))
        rule_records = list(csv.DictReader(io.StringIO(rules_csv.get_data(as_text=True))))
        assert len(records) == len(rule_records) == 23
        assert "experimental_ml_exposure" in records[0]
        assert "rule_priority" not in records[0]
        assert "rule_priority" in rule_records[0]
        assert "experimental_ml_exposure" not in rule_records[0]
        assert sum(row["experimental_ml_status"] == "available" for row in records) == 21
        assert sum(row["experimental_ml_exposure"] == "unavailable" for row in records) == 2
        print(f"{role} {name}: both dashboards, inventory, history, mode-specific CSV OK; {len(records)} hosts")

    server = subprocess.Popen(
        [str(ROOT / ".venv/bin/python"), "-m", "flask", "--app", "app.main",
         "run", "--host", "127.0.0.1", "--port", "5055"],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        for _ in range(40):
            try:
                with urllib.request.urlopen("http://127.0.0.1:5055/login", timeout=1) as response:
                    assert response.status == 200
                    assert b"Sign in to review scan evidence" in response.read()
                print("Live Ubuntu Flask HTTP login page: 200 OK")
                break
            except OSError:
                if server.poll() is not None:
                    raise RuntimeError(server.stderr.read().decode())
                time.sleep(0.1)
        else:
            raise RuntimeError("Ubuntu Flask server did not start")
    finally:
        server.terminate()
        server.wait(timeout=5)


if __name__ == "__main__":
    main()
