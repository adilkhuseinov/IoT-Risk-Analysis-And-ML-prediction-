from app import database
from app.auth import authenticate_user, create_user
from app.web import create_app


def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "accounts.db")
    app = create_app({"TESTING": True, "SECRET_KEY": "accounts-test"})
    create_user("admin", "admin-password-123", "admin")
    create_user("viewer", "viewer-password-123", "viewer")
    with database.get_connection() as connection:
        ids = {row["username"]: row["user_id"] for row in connection.execute(
            "SELECT user_id, username FROM user_account")}
    return app, ids


def client_for(app, user_id):
    client = app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = user_id
    client.get("/history")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    return client, token


def test_viewer_cannot_open_or_change_accounts(tmp_path, monkeypatch):
    app, ids = setup(tmp_path, monkeypatch)
    client, token = client_for(app, ids["viewer"])
    assert client.get("/accounts").status_code == 403
    assert client.post("/accounts/create", data={
        "csrf_token": token, "username": "mallory", "password": "password-123", "role": "admin",
    }).status_code == 403
    assert client.post("/accounts/status", data={
        "csrf_token": token, "user_id": ids["admin"], "active": "0", "confirmed": "yes",
    }).status_code == 403
    assert authenticate_user("mallory", "password-123") is None


def test_admin_creates_account_that_can_sign_in(tmp_path, monkeypatch):
    app, ids = setup(tmp_path, monkeypatch)
    client, token = client_for(app, ids["admin"])
    page = client.get("/accounts")
    assert page.status_code == 200 and b"Create account" in page.data
    response = client.post("/accounts/create", data={
        "csrf_token": token, "username": "owner1", "password": "owner-password-1", "role": "viewer",
    }, follow_redirects=True)
    assert b"Account owner1 was created" in response.data
    user = authenticate_user("owner1", "owner-password-1")
    assert user is not None and user["role"] == "viewer"
    with database.get_connection() as connection:
        stored = connection.execute(
            "SELECT password_hash FROM user_account WHERE username = 'owner1'").fetchone()[0]
        audit = connection.execute(
            "SELECT COUNT(*) FROM audit_event WHERE event_type = 'account_created'").fetchone()[0]
    assert stored != "owner-password-1" and stored.startswith("$2")
    assert audit == 1


def test_invalid_and_duplicate_accounts_are_rejected(tmp_path, monkeypatch):
    app, ids = setup(tmp_path, monkeypatch)
    client, token = client_for(app, ids["admin"])
    cases = [
        ({"username": "ab", "password": "password-123", "role": "viewer"}, b"3-32 characters"),
        ({"username": "bad name!", "password": "password-123", "role": "viewer"}, b"3-32 characters"),
        ({"username": "newuser", "password": "short", "role": "viewer"}, b"at least 8 characters"),
        ({"username": "newuser", "password": "password-123", "role": "root"}, b"Role must be"),
        ({"username": "viewer", "password": "password-123", "role": "viewer"}, b"already exists"),
    ]
    for data, message in cases:
        response = client.post("/accounts/create", data={"csrf_token": token, **data},
                               follow_redirects=True)
        assert message in response.data, data
    with database.get_connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM user_account").fetchone()[0] == 2


def test_deactivate_blocks_login_and_reactivate_restores_it(tmp_path, monkeypatch):
    app, ids = setup(tmp_path, monkeypatch)
    client, token = client_for(app, ids["admin"])
    form = {"csrf_token": token, "user_id": ids["viewer"], "confirmed": "yes"}
    client.post("/accounts/status", data={**form, "active": "0"})
    assert authenticate_user("viewer", "viewer-password-123") is None
    client.post("/accounts/status", data={**form, "active": "1"})
    assert authenticate_user("viewer", "viewer-password-123") is not None
    # confirmation is mandatory
    no_confirm = client.post("/accounts/status", data={
        "csrf_token": token, "user_id": ids["viewer"], "active": "0"})
    assert no_confirm.status_code == 400
    assert authenticate_user("viewer", "viewer-password-123") is not None


def test_admin_cannot_lock_out_the_last_administrator(tmp_path, monkeypatch):
    app, ids = setup(tmp_path, monkeypatch)
    client, token = client_for(app, ids["admin"])
    response = client.post("/accounts/status", data={
        "csrf_token": token, "user_id": ids["admin"], "active": "0", "confirmed": "yes",
    }, follow_redirects=True)
    assert b"cannot deactivate your own account" in response.data
    assert authenticate_user("admin", "admin-password-123") is not None
    # a second admin may be deactivated by the first, but never the last active one
    create_user("admin2", "admin2-password-123", "admin")
    with database.get_connection() as connection:
        second = connection.execute(
            "SELECT user_id FROM user_account WHERE username = 'admin2'").fetchone()[0]
    client.post("/accounts/status", data={
        "csrf_token": token, "user_id": second, "active": "0", "confirmed": "yes"})
    assert authenticate_user("admin2", "admin2-password-123") is None


def test_csrf_is_required(tmp_path, monkeypatch):
    app, ids = setup(tmp_path, monkeypatch)
    client, _ = client_for(app, ids["admin"])
    assert client.post("/accounts/create", data={
        "username": "x" * 5, "password": "password-123", "role": "viewer"}).status_code in {400, 403}
