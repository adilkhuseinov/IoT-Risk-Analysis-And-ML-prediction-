"""Local Flask interface for recorded scan and service evidence."""

from __future__ import annotations

import csv
import hmac
import io
import ipaddress
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import timedelta
from functools import wraps

from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for

from app.auth import authenticate_user
from app.dashboard import ML_LEVELS, PRIORITIES, load_devices, load_scans, ml_counts, priority_counts, readable_time
from app.exposure_inference import experimental_exposure
from app.attack_analysis import available_log_dirs, capture_root, import_capture, model_bundle as attack_model_bundle
from app.recommendations import attack_advice, exposure_advice, catalog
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
                "dashboard_mode": session.get("dashboard_mode", "rules")}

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
                    session["dashboard_mode"] = requested_mode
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
        mode = request.args.get("mode", session.get("dashboard_mode", "rules"))
        if mode not in {"rules", "ml", "attack"}:
            abort(404)
        session["dashboard_mode"] = mode
        return mode

    def selected_scan_data(mode: str) -> tuple[list[dict], dict | None, list[dict]]:
        with closing(get_connection()) as connection:
            scans = load_scans(connection)
            if not scans:
                return [], None, []
            requested_id = request.args.get("scan_id", type=int)
            scan = next((item for item in scans if item["scan_id"] == requested_id), None)
            if requested_id is not None and scan is None:
                abort(404)
            scan = scan or scans[0]
            devices = load_devices(connection, scan["scan_id"], mode=mode)
        if mode == "ml":
            for device in devices:
                device["experimental_ml"] = experimental_exposure(scan, device)
                device["recommendations"] = exposure_advice(device["experimental_ml"])
        return scans, scan, devices

    @app.route("/login", methods=["GET", "POST"])
    def login():
        requested_mode = request.args.get("mode")
        if requested_mode in {"rules", "ml", "attack"}:
            session["dashboard_mode"] = requested_mode
        if g.user is not None:
            return redirect(url_for("dashboard", mode=session.get("dashboard_mode", "rules")))
        if request.method == "POST":
            user = authenticate_user(request.form.get("username", "").strip(),
                                     request.form.get("password", ""))
            if user is None:
                flash("Invalid username or password, or the account is inactive.", "error")
            else:
                mode = session.get("dashboard_mode", "rules")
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
        scans, scan, devices = selected_scan_data(mode)
        levels = ML_LEVELS if mode == "ml" else PRIORITIES
        for device in devices:
            device["view_level"] = (
                device["experimental_ml"]["prediction"] or "unavailable"
                if mode == "ml" else device["priority"]
            )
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
            "dashboard.html", title=("Experimental ML exposure" if mode == "ml" else "Rule priority"), scans=scans,
            scan=scan, devices=visible, detail=detail,
            counts=(ml_counts(devices) if mode == "ml" else priority_counts(devices)), priority=priority,
            priorities=levels, mode=mode, readable_time=readable_time,
            inventory_only=request.path == "/inventory",
        )

    def selected_capture_data():
        with closing(get_connection()) as connection:
            captures = [dict(row) for row in connection.execute(
                "SELECT * FROM attack_capture ORDER BY capture_id DESC")]
            requested = request.args.get("capture_id", type=int)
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
        for flow in flows:
            flow["advice"] = attack_advice(flow)
        selected = request.args.get("flow_id", type=int)
        detail = next((flow for flow in flows if flow["flow_id"] == selected), None)
        detail = detail or (flows[0] if flows else None)
        return render_template(
            "attack.html", title="Attack analysis", captures=captures, capture=capture,
            flows=flows, detail=detail, catalog_version=catalog()["version"],
            evaluation=attack_model_bundle()[1]["per_category"],
            lab_flow_count=attack_model_bundle()[1]["lab_flow_count"],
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
                         "uncalibrated_class_score", "evaluation_note"))
        for flow in flows:
            writer.writerow((capture["capture_id"], capture["capture_sha256"],
                             capture["model_version"], flow["uid"], flow["start_time_utc"],
                             flow["src_ip"], flow["dst_ip"], flow["dst_port"], flow["service"],
                             flow["category"] or "unavailable", flow["evaluation_status"],
                             flow["raw_category"], flow["class_score"], flow["reason"]))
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
        return render_template("history.html", title="Scan history", scans=scans,
                               readable_time=readable_time)

    @app.get("/export.csv")
    @login_required
    def export_csv():
        mode = selected_mode()
        if mode == "attack":
            return attack_export()
        _, scan, devices = selected_scan_data(mode)
        if scan is None:
            abort(404)
        output = io.StringIO()
        writer = csv.writer(output)
        if mode == "ml":
            writer.writerow(("scan_id", "target_range", "ip_address", "open_service_count",
                             "services", "experimental_ml_exposure", "experimental_ml_status",
                             "experimental_ml_model_version", "experimental_ml_scope_note"))
            for device in devices:
                result = device["experimental_ml"]
                writer.writerow((scan["scan_id"], scan["target_range"], device["ip_address"],
                                 device["service_count"], device["service_summary"] or "",
                                 result["prediction"] or "unavailable", result["status"],
                                 result["model_version"] or "", result["reason"]))
        else:
            writer.writerow(("scan_id", "target_range", "ip_address", "open_service_count",
                             "services", "rule_priority", "rule_explanation", "rule_version"))
            for device in devices:
                writer.writerow((scan["scan_id"], scan["target_range"], device["ip_address"],
                                 device["service_count"], device["service_summary"] or "",
                                 device["priority"], device["explanation"] or "",
                                 device["rule_version"] or ""))
        response = Response(output.getvalue(), mimetype="text/csv; charset=utf-8")
        response.headers["Content-Disposition"] = (
            f"attachment; filename=scan-{scan['scan_id']}-{mode}-service-evidence.csv"
        )
        return response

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
                        return redirect(url_for("dashboard", scan_id=scan_id,
                                                mode=session.get("dashboard_mode", "rules")))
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
