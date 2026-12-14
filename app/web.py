"""Local Flask interface for recorded scan and service evidence."""

from __future__ import annotations

import csv
import hmac
import io
import ipaddress
import json
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import timedelta
from functools import wraps

from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for

from app.auth import AccountError, authenticate_user, create_account, list_users, set_account_active
from app.assessment_store import assessment_for_device
from app.dashboard import ML_LEVELS, load_devices, load_scans, ml_counts, readable_time
from app.attack_analysis import available_log_dirs, capture_root, import_capture, model_bundle as attack_model_bundle
from app.recommendations import attack_advice, exposure_advice, catalog
from app.scan_compare import compare_scans
from app.database import DATA_DIR, get_connection, init_db
from app.scan_service import save_real_scan
from app.validation import validate_private_network


def local_secret() -> str:
    configured = os.environ.get("FLASK_SECRET_KEY")
    if configured:
        return configured
    path = DATA_DIR / ".flask-secret-key"
    DATA_DIR.mkdir(exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_text().strip()
    secret = secrets.token_hex(32)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(secret)
    return secret


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=(test_config or {}).get("SECRET_KEY") or local_secret(),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("FLASK_COOKIE_SECURE") == "1",
        MAX_CONTENT_LENGTH=16 * 1024,
        SCAN_ALLOWED_CIDRS=os.environ.get("SCAN_ALLOWED_CIDRS", "172.28.0.0/24"),
        LAB_CAPTURE_ROOT=os.environ.get("LAB_CAPTURE_ROOT"),
    )
    if test_config:
        app.config.update(test_config)
    allowed_networks = [
        ipaddress.ip_network(value.strip())
        for value in app.config["SCAN_ALLOWED_CIDRS"].split(",") if value.strip()
    ]
    if not allowed_networks or any(network.version != 4 or not network.is_private
                                   for network in allowed_networks):
        raise ValueError("SCAN_ALLOWED_CIDRS must contain private IPv4 networks")
    init_db()

    def csrf_token() -> str:
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return session["csrf_token"]

    @app.context_processor
    def template_context() -> dict:
        return {"current_user": g.get("user"), "csrf_token": csrf_token,
                "dashboard_mode": session.get("dashboard_mode", "ml")}

    @app.before_request
    def load_user_and_check_post() -> None:
        g.user = None
        user_id = session.get("user_id")
        if user_id is not None:
            with closing(get_connection()) as connection:
                row = connection.execute(
                    "SELECT user_id, username, role, is_active FROM user_account WHERE user_id = ?",
                    (user_id,),
                ).fetchone()
            if row and row["is_active"]:
                g.user = dict(row)
            else:
                session.clear()
        if request.method == "POST":
            expected = session.get("csrf_token", "")
            supplied = request.form.get("csrf_token", "")
            if not expected or not hmac.compare_digest(expected, supplied):
                abort(400, "The form expired. Reload the page and try again.")

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        if g.get("user"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                requested_mode = request.args.get("mode")
                if requested_mode in {"rules", "ml", "attack"}:
                    session["dashboard_mode"] = "ml" if requested_mode == "rules" else requested_mode
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def admin_required(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] != "admin":
                abort(403)
            return view(*args, **kwargs)
        return wrapped

    def selected_mode() -> str:
        parameters = request.form if request.method == "POST" else request.args
        mode = parameters.get("mode", session.get("dashboard_mode", "ml"))
        if mode not in {"rules", "ml", "attack"}:
            abort(404)
        if mode == "rules":
            mode = "ml"
        session["dashboard_mode"] = mode
        return mode

    def confirmation_key(kind: str, subject_id: int, advice: dict) -> str:
        return f"{kind}:{subject_id}:{advice['id']}:{advice['catalog_version']}"

    def add_confirmation(key: str) -> None:
        confirmed = list(session.get("confirmed_advice", []))
        if key not in confirmed:
            confirmed.append(key)
        session["confirmed_advice"] = confirmed[-40:]

    def selected_scan_data() -> tuple[list[dict], dict | None, list[dict]]:
        parameters = request.form if request.method == "POST" else request.args
        with closing(get_connection()) as connection:
            scans = load_scans(connection)
            if not scans:
                return [], None, []
            requested_id = parameters.get("scan_id", type=int)
            scan = next((item for item in scans if item["scan_id"] == requested_id), None)
            if requested_id is not None and scan is None:
                abort(404)
            scan = scan or scans[0]
            devices = load_devices(connection, scan["scan_id"])
            for device in devices:
                device["experimental_ml"] = assessment_for_device(connection, scan, device)
        for device in devices:
            device["recommendations"] = exposure_advice(device["experimental_ml"])
            for advice in device["recommendations"]:
                advice["confirmed"] = confirmation_key("device", device["device_id"], advice) in session.get("confirmed_advice", [])
        return scans, scan, devices

    @app.route("/login", methods=["GET", "POST"])
    def login():
        requested_mode = request.args.get("mode")
        if requested_mode in {"rules", "ml", "attack"}:
            session["dashboard_mode"] = "ml" if requested_mode == "rules" else requested_mode
        if g.user is not None:
            return redirect(url_for("dashboard", mode=session.get("dashboard_mode", "ml")))
        if request.method == "POST":
            user = authenticate_user(request.form.get("username", "").strip(),
                                     request.form.get("password", ""))
            if user is None:
                flash("Invalid username or password, or the account is inactive.", "error")
            else:
                mode = session.get("dashboard_mode", "ml")
                session.clear()
                session.permanent = True
                session["user_id"] = user["user_id"]
                session["dashboard_mode"] = mode
                return redirect(url_for("dashboard", mode=mode))
        return render_template("login.html", title="Sign in")

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/inventory", endpoint="inventory")
    @app.get("/")
    @login_required
    def dashboard():
        mode = selected_mode()
        if mode == "attack":
            return attack_dashboard()
        scans, scan, devices = selected_scan_data()
        levels = ML_LEVELS
        for device in devices:
            device["view_level"] = device["experimental_ml"]["prediction"] or "unavailable"
        priority = request.args.get("priority", "all").lower()
        if priority not in (*levels, "all"):
            priority = "all"
        visible = [device for device in devices
                   if priority == "all" or device["view_level"] == priority]
        visible.sort(key=lambda row: (
            levels.index(row["view_level"]), ipaddress.ip_address(row["ip_address"])
        ))
        requested_device = request.args.get("device_id", type=int)
        detail = next((row for row in visible if row["device_id"] == requested_device), None)
        detail = detail or (visible[0] if visible else None)
        return render_template(
            "dashboard.html", title="Experimental ML exposure", scans=scans,
            scan=scan, devices=visible, detail=detail,
            counts=ml_counts(devices), priority=priority,
            priorities=levels, mode=mode, readable_time=readable_time,
            inventory_only=request.path == "/inventory",
        )

    def selected_capture_data():
        parameters = request.form if request.method == "POST" else request.args
        with closing(get_connection()) as connection:
            captures = [dict(row) for row in connection.execute(
                "SELECT * FROM attack_capture ORDER BY capture_id DESC")]
            requested = parameters.get("capture_id", type=int)
            capture = next((row for row in captures if row["capture_id"] == requested), None)
            if requested is not None and capture is None:
                abort(404)
            capture = capture or (captures[0] if captures else None)
            flows = ([dict(row) for row in connection.execute(
                "SELECT * FROM attack_flow WHERE capture_id = ? ORDER BY flow_id",
                (capture["capture_id"],))] if capture else [])
        return captures, capture, flows

    def attack_dashboard():
        captures, capture, flows = selected_capture_data()
        attack_metrics = attack_model_bundle()[1]
        for flow in flows:
            flow["advice"] = attack_advice(flow)
            for advice in flow["advice"]:
                advice["confirmed"] = confirmation_key("flow", flow["flow_id"], advice) in session.get("confirmed_advice", [])
        selected = request.args.get("flow_id", type=int)
        detail = next((flow for flow in flows if flow["flow_id"] == selected), None)
        detail = detail or (flows[0] if flows else None)
        return render_template(
            "attack.html", title="Attack analysis", captures=captures, capture=capture,
            flows=flows, detail=detail, catalog_version=catalog()["version"],
            evaluation=attack_metrics["per_category"],
            lab_flow_count=attack_metrics["lab_flow_count"],
            attack_model_version=attack_metrics["model_version"],
            score_threshold=attack_metrics["confidence_threshold"],
            log_dirs=(available_log_dirs(capture_root(app.config["LAB_CAPTURE_ROOT"]))
                      if g.user["role"] == "admin" else []),
        )

    @app.post("/attack/import")
    @admin_required
    def attack_import():
        try:
            capture_id = import_capture(capture_root(app.config["LAB_CAPTURE_ROOT"]),
                                        request.form.get("log_dir", ""), g.user["user_id"])
        except sqlite3.IntegrityError:
            flash("This capture was already imported, or a connection ID was duplicated.", "error")
        except (ValueError, OSError, KeyError) as error:
            flash(f"Capture import rejected: {error}", "error")
        else:
            return redirect(url_for("dashboard", mode="attack", capture_id=capture_id))
        return redirect(url_for("dashboard", mode="attack"))

    def attack_export():
        _, capture, flows = selected_capture_data()
        if capture is None:
            abort(404)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(("capture_id", "capture_sha256", "model_version", "uid",
                         "start_time_utc", "src_ip", "dst_ip", "dst_port", "service",
                         "attack_category", "evaluation_status", "raw_model_category",
                         "uncalibrated_class_score", "evaluation_note",
                         "advice", "advice_evidence", "advice_source", "requires_confirmation"))
        for flow in flows:
            advice = attack_advice(flow)
            item = advice[0] if advice else {}
            writer.writerow((capture["capture_id"], capture["capture_sha256"],
                             capture["model_version"], flow["uid"], flow["start_time_utc"],
                             flow["src_ip"], flow["dst_ip"], flow["dst_port"], flow["service"],
                             flow["category"] or "unavailable", flow["evaluation_status"],
                             flow["raw_category"], flow["class_score"], flow["reason"],
                             item.get("message", ""), item.get("evidence", ""),
                             item.get("source", ""), item.get("requires_confirmation", "")))
        response = Response(output.getvalue(), mimetype="text/csv; charset=utf-8")
        response.headers["Content-Disposition"] = (
            f"attachment; filename=capture-{capture['capture_id']}-attack-analysis.csv")
        return response

    @app.get("/history")
    @login_required
    def history():
        with closing(get_connection()) as connection:
            scans = [dict(row) for row in connection.execute(
                """
                SELECT s.scan_id, s.target_range, s.scan_mode, s.status,
                       s.started_at, s.completed_at, u.username AS created_by
                FROM scan AS s JOIN user_account AS u ON u.user_id = s.created_by
                ORDER BY s.scan_id DESC
                """
            )]
        previous_by_target = {}
        for scan in reversed(scans):
            comparison_key = (scan["target_range"], scan["scan_mode"])
            scan["previous_scan_id"] = (
                previous_by_target.get(comparison_key)
                if scan["status"] == "completed" else None
            )
            if scan["status"] == "completed":
                previous_by_target[comparison_key] = scan["scan_id"]
        return render_template("history.html", title="Scan history", scans=scans,
                               readable_time=readable_time)

    @app.get("/compare")
    @login_required
    def compare():
        with closing(get_connection()) as connection:
            scans = load_scans(connection)
            requested_current = request.args.get("scan_id", type=int)
            current = next((scan for scan in scans if scan["scan_id"] == requested_current), None)
            if requested_current is not None and current is None:
                abort(404)
            current = current or (scans[0] if scans else None)
            choices = ([scan for scan in scans if scan["target_range"] == current["target_range"]
                        and scan["scan_mode"] == current["scan_mode"]
                        and scan["scan_id"] < current["scan_id"]] if current else [])
            requested_previous = request.args.get("previous_id", type=int)
            previous = next((scan for scan in choices if scan["scan_id"] == requested_previous), None)
            if requested_previous is not None and previous is None:
                abort(404)
            previous = previous or (choices[0] if choices else None)
            rows, counts = (compare_scans(connection, previous, current) if previous else ([], {}))
        return render_template("compare.html", title="Compare scans", scans=scans,
                               current=current, previous=previous, choices=choices,
                               rows=rows, counts=counts, readable_time=readable_time)

    @app.post("/history/delete")
    @admin_required
    def delete_scan():
        scan_id = request.form.get("scan_id", type=int)
        if request.form.get("confirmed") != "yes" or scan_id is None:
            abort(400, "Confirm the scan record to delete.")
        with closing(get_connection()) as connection:
            with connection:
                scan = connection.execute("SELECT scan_id FROM scan WHERE scan_id = ?",
                                          (scan_id,)).fetchone()
                if scan is None:
                    abort(404)
                connection.execute("DELETE FROM scan WHERE scan_id = ?", (scan_id,))
                connection.execute(
                    "DELETE FROM audit_event WHERE event_type LIKE '%_scan_completed' AND description = ?",
                    (f"scan_id={scan_id}",),
                )
                connection.execute(
                    "INSERT INTO audit_event (user_id, event_type, description) VALUES (?, ?, ?)",
                    (g.user["user_id"], "scan_deleted", f"scan_id={scan_id}"),
                )
        flash(f"Scan #{scan_id} and its dependent observations were deleted.", "success")
        return redirect(url_for("history"))

    @app.post("/attack/delete")
    @admin_required
    def delete_capture():
        capture_id = request.form.get("capture_id", type=int)
        if request.form.get("confirmed") != "yes" or capture_id is None:
            abort(400, "Confirm the imported capture record to delete.")
        with closing(get_connection()) as connection:
            with connection:
                capture = connection.execute(
                    "SELECT capture_id FROM attack_capture WHERE capture_id = ?",
                    (capture_id,),
                ).fetchone()
                if capture is None:
                    abort(404)
                connection.execute("DELETE FROM attack_capture WHERE capture_id = ?",
                                   (capture_id,))
                connection.execute(
                    "INSERT INTO audit_event (user_id, event_type, description) VALUES (?, ?, ?)",
                    (g.user["user_id"], "capture_deleted", f"capture_id={capture_id}"),
                )
        flash(f"Imported capture #{capture_id} and its flow records were deleted.", "success")
        return redirect(url_for("dashboard", mode="attack"))

    @app.post("/export.csv")
    @login_required
    def export_csv():
        if request.form.get("confirmed") != "yes":
            abort(400, "Confirm that potentially disruptive advice needs owner review before acting.")
        mode = selected_mode()
        if mode == "attack":
            return attack_export()
        _, scan, devices = selected_scan_data()
        if scan is None:
            abort(404)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(("scan_id", "target_range", "completed_at", "assessed_at", "assessment_source", "ip_address",
                         "vendor_hint", "device_identity", "identity_score", "identity_uncertainty", "open_service_count",
                         "services", "experimental_ml_exposure", "experimental_ml_status",
                         "experimental_ml_model_version", "uncalibrated_class_score",
                         "experimental_ml_scope_note", "decision_path_explanation", "model_features_json",
                         "decision_path_features_json", "advice_id", "advice",
                         "advice_evidence", "advice_source", "requires_confirmation"))
        for device in devices:
            result = device["experimental_ml"]
            advice_items = device["recommendations"] or [None]
            for advice in advice_items:
                path_explanation = ", ".join(
                    f"{item['name']} {item['effect']:+.3f}"
                    for item in result["path_features"][:5]
                )
                writer.writerow((scan["scan_id"], scan["target_range"], scan["completed_at"],
                                 result["assessed_at"], result["assessment_source"],
                                 device["ip_address"], device["display_vendor"], device["display_device_type"],
                                 device["identity_confidence_text"], device["identity_uncertainty_note"], device["service_count"],
                                 device["service_summary"] or "", result["prediction"] or "unavailable",
                                 result["status"], result["model_version"] or "",
                                 result["class_score"] if result["class_score"] is not None else "",
                                 result["reason"], path_explanation,
                                 json.dumps(result["features"] or {}, sort_keys=True),
                                 json.dumps(result["path_features"]),
                                 advice["id"] if advice else "", advice["message"] if advice else "",
                                 advice["evidence"] if advice else "", advice["source"] if advice else "",
                                 advice["requires_confirmation"] if advice else ""))
        response = Response(output.getvalue(), mimetype="text/csv; charset=utf-8")
        response.headers["Content-Disposition"] = (
            f"attachment; filename=scan-{scan['scan_id']}-ml-service-evidence.csv"
        )
        return response

    @app.post("/advice/confirm")
    @login_required
    def confirm_advice():
        if request.form.get("confirmed") != "yes":
            abort(400, "Confirm that a device or service change may interrupt operation.")
        kind = request.form.get("kind")
        advice_id = request.form.get("advice_id")
        if kind == "device":
            scan_id = request.form.get("scan_id", type=int)
            device_id = request.form.get("device_id", type=int)
            with closing(get_connection()) as connection:
                scan = connection.execute(
                    "SELECT scan_id, target_range, scan_mode FROM scan WHERE scan_id = ? AND status = 'completed'",
                    (scan_id,),
                ).fetchone()
                device = next((row for row in load_devices(connection, scan_id)
                               if row["device_id"] == device_id), None) if scan else None
                result = assessment_for_device(connection, dict(scan), device) if device else None
            if scan is None or device is None:
                abort(404)
            advice_items = exposure_advice(result)
            item = next((row for row in advice_items if row["id"] == advice_id
                         and row["requires_confirmation"]), None)
            if item is None:
                abort(404)
            add_confirmation(confirmation_key("device", device_id, item))
            return redirect(url_for("dashboard", mode="ml", scan_id=scan_id,
                                    device_id=device_id) + "#detail")
        if kind == "flow":
            capture_id = request.form.get("capture_id", type=int)
            flow_id = request.form.get("flow_id", type=int)
            with closing(get_connection()) as connection:
                flow = connection.execute(
                    "SELECT f.* FROM attack_flow AS f JOIN attack_capture AS c "
                    "ON c.capture_id = f.capture_id WHERE f.capture_id = ? AND f.flow_id = ?",
                    (capture_id, flow_id),
                ).fetchone()
            if flow is None:
                abort(404)
            item = next((row for row in attack_advice(dict(flow)) if row["id"] == advice_id
                         and row["requires_confirmation"]), None)
            if item is None:
                abort(404)
            add_confirmation(confirmation_key("flow", flow_id, item))
            return redirect(url_for("dashboard", mode="attack", capture_id=capture_id,
                                    flow_id=flow_id) + "#detail")
        abort(404)

    @app.get("/accounts")
    @admin_required
    def accounts():
        return render_template("accounts.html", title="Accounts", users=list_users(),
                               readable_time=readable_time)

    @app.post("/accounts/create")
    @admin_required
    def accounts_create():
        try:
            create_account(g.user["user_id"], request.form.get("username", ""),
                           request.form.get("password", ""), request.form.get("role", ""))
        except AccountError as error:
            flash(str(error), "error")
        else:
            flash(f"Account {request.form.get('username', '').strip()} was created.", "success")
        return redirect(url_for("accounts"))

    @app.post("/accounts/status")
    @admin_required
    def accounts_status():
        user_id = request.form.get("user_id", type=int)
        active = request.form.get("active") == "1"
        if user_id is None or request.form.get("confirmed") != "yes":
            abort(400, "Confirm the account change.")
        try:
            username = set_account_active(g.user["user_id"], user_id, active)
        except AccountError as error:
            flash(str(error), "error")
        else:
            flash(f"Account {username} was {'activated' if active else 'deactivated'}.", "success")
        return redirect(url_for("accounts"))

    @app.route("/scan", methods=["GET", "POST"])
    @admin_required
    def scan_page():
        if request.method == "POST":
            target = request.form.get("target_range", "").strip()
            valid, message = validate_private_network(target)
            if request.form.get("confirmed") != "yes":
                flash("Confirm that this scan is authorised before starting it.", "error")
            elif not valid:
                flash(message, "error")
            else:
                network = ipaddress.ip_network(target, strict=False)
                if not any(network.subnet_of(allowed) for allowed in allowed_networks):
                    flash("Target is outside the configured approved scan ranges.", "error")
                else:
                    try:
                        scan_id = save_real_scan(g.user["user_id"], str(network))
                    except Exception as error:
                        flash(f"Scan failed: {error}", "error")
                    else:
                        return redirect(url_for("dashboard", scan_id=scan_id, mode="ml"))
        return render_template("scan.html", title="Authorised scan",
                               default_target=str(allowed_networks[0]),
                               allowed_networks=allowed_networks)

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def error_page(error):
        return render_template("error.html", title=f"Error {error.code}",
                               error=error), error.code

    return app
