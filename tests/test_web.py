from app import database
from app.auth import create_user
from app.web import create_app


def test_login_role_guard_csrf_and_scan_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "web-test.db")
    app = create_app({"TESTING": True, "SECRET_KEY": "test-secret",
                      "SCAN_ALLOWED_CIDRS": "172.28.0.0/24"})
    create_user("viewer", "view-password-123", "viewer")
    create_user("admin", "admin-password-123", "admin")
    client = app.test_client()

    assert client.get("/").status_code == 302
    assert client.get("/login").status_code == 200
    with client.session_transaction() as session:
        token = session["csrf_token"]
    assert client.post("/login", data={"username": "viewer",
                                      "password": "view-password-123"}).status_code == 400
    response = client.post("/login", data={"username": "viewer",
                                           "password": "view-password-123",
                                           "csrf_token": token})
    assert response.status_code == 302
    assert client.get("/").status_code == 200
    assert client.get("/scan").status_code == 403
    assert client.get("/export.csv").status_code == 405

    with client.session_transaction() as session:
        token = session["csrf_token"]
    assert client.post("/logout", data={"csrf_token": token}).status_code == 302
    assert client.get("/").status_code == 302

    client.get("/login")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    client.post("/login", data={"username": "admin",
                                "password": "admin-password-123",
                                "csrf_token": token})
    assert client.get("/scan").status_code == 200
    with client.session_transaction() as session:
        token = session["csrf_token"]

    def must_not_scan(*args):
        raise AssertionError("Out-of-scope request reached scanner")

    monkeypatch.setattr("app.web.save_real_scan", must_not_scan)
    response = client.post("/scan", data={
        "target_range": "10.100.0.0/16", "confirmed": "yes", "csrf_token": token,
    }, follow_redirects=True)
    assert response.status_code == 200
    assert b"outside the configured approved scan ranges" in response.data

    scanned_targets = []
    monkeypatch.setattr(
        "app.web.save_real_scan",
        lambda user_id, target: scanned_targets.append(target) or 123,
    )
    response = client.post("/scan", data={
        "target_range": "172.28.0.200", "confirmed": "yes", "csrf_token": token,
    })
    assert response.status_code == 302
    assert scanned_targets == ["172.28.0.200/32"]
