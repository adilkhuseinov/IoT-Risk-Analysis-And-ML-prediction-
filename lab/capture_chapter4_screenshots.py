"""Capture Chapter 4 v4 exposure and Accounts screens from the Ubuntu app."""

from __future__ import annotations

import os
import re
import sqlite3
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path("/home/parallels/Desktop/IoT-Risk")
SCREENSHOTS = ROOT / "presentation/screenshots"
SHARED_SCREENSHOTS = Path(
    "/media/psf/Home/Desktop/Investigation/IoT-Risk-Analysis-And-ML-prediction-/presentation/screenshots"
)
sys.path.insert(0, str(ROOT))

from app.assessment_store import assessment_for_device  # noqa: E402
from app.dashboard import load_devices  # noqa: E402
from app.exposure_inference import model_bundle  # noqa: E402
from app.web import create_app  # noqa: E402


def capture(name: str, markup: str) -> None:
    output = SCREENSHOTS / f"{name}.png"
    shared_output = SHARED_SCREENSHOTS / output.name
    output.unlink(missing_ok=True)
    css = (ROOT / "app/static/app.css").as_uri()
    rendered = markup.replace('href="/static/app.css"', f'href="{css}"')
    with tempfile.TemporaryDirectory(prefix="chapter4-firefox-") as profile:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".html", encoding="utf-8",
                                         dir="/tmp", delete=False) as handle:
            handle.write(rendered)
            html_path = Path(handle.name)
        try:
            env = dict(os.environ, MOZ_HEADLESS="1")
            result = subprocess.run(
                ["/snap/firefox/current/usr/lib/firefox/firefox", "--headless",
                 "--no-remote", "--profile", profile,
                 "--screenshot", str(output), "--window-size", "1440,1100",
                 html_path.as_uri()],
                check=True, timeout=60, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
        finally:
            html_path.unlink(missing_ok=True)
    if not output.is_file() or output.stat().st_size < 1_000:
        size = output.stat().st_size if output.is_file() else "missing"
        raise RuntimeError(
            f"Screenshot missing or unexpectedly small: {output} ({size}); "
            f"Firefox stdout={result.stdout.decode(errors='replace')} "
            f"stderr={result.stderr.decode(errors='replace')}"
        )
    shutil.copy2(output, shared_output)
    print(f"Captured {output} ({output.stat().st_size} bytes)")


def detail_only(markup: str, *, single_column: bool = False) -> str:
    match = re.search(r'<section id="detail".*?</section>', markup, re.DOTALL)
    if not match:
        raise RuntimeError("Rendered page did not contain the host detail panel")
    layout = "<style>.detail-grid{grid-template-columns:1fr!important}</style>" if single_column else ""
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<link rel='stylesheet' href='{(ROOT / 'app/static/app.css').as_uri()}'>"
            + layout + "</head><body><main class='main-content'>" + match.group(0)
            + "</main></body></html>")


def main() -> None:
    version = model_bundle()["model_version"]
    if version != "scan-exposure-rf-v4-reviewed":
        raise RuntimeError(f"Expected the reviewed v4 exposure model, found {version}")

    connection = sqlite3.connect(ROOT / "data/iot_risk.db")
    connection.row_factory = sqlite3.Row
    admin = connection.execute(
        "SELECT user_id FROM user_account WHERE role='admin' AND is_active=1 ORDER BY user_id LIMIT 1"
    ).fetchone()
    devices = load_devices(connection, 14)
    scan = {"target_range": "172.28.0.0/24", "scan_mode": "nmap"}
    reviewed = next(row for row in devices if row["ip_address"] == "172.28.0.40")
    excluded = next(row for row in devices if row["ip_address"] == "172.28.0.20")
    reviewed_result = assessment_for_device(connection, scan, reviewed)
    excluded_result = assessment_for_device(connection, scan, excluded)
    if reviewed_result["model_version"] != version or reviewed_result["status"] != "available":
        raise RuntimeError(f"Expected a reviewed v4 result for the selected host: {reviewed_result}")
    if excluded_result["status"] != "unavailable":
        raise RuntimeError(f"Expected the excluded profile to remain unavailable: {excluded_result}")
    connection.close()

    app = create_app({"TESTING": True, "SECRET_KEY": "chapter4-screenshot-only"})
    client = app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = admin["user_id"]

    reviewed_html = client.get(
        f"/?mode=ml&scan_id=14&device_id={reviewed['device_id']}"
    ).get_data(as_text=True)
    excluded_html = client.get(
        f"/?mode=ml&scan_id=14&device_id={excluded['device_id']}"
    ).get_data(as_text=True)
    if version not in reviewed_html:
        raise RuntimeError("The rendered reviewed result does not identify the v4 model")
    if "Unavailable" not in excluded_html:
        raise RuntimeError("The rendered excluded profile does not show Unavailable")
    capture("04-experimental-ml", detail_only(reviewed_html))
    capture("05-unavailable-profile", detail_only(excluded_html, single_column=True))

    accounts = client.get("/accounts")
    if accounts.status_code != 200 or b"Manage accounts" not in accounts.data:
        raise RuntimeError(f"Admin Accounts page did not render: HTTP {accounts.status_code}")
    capture("07-accounts", accounts.get_data(as_text=True))


if __name__ == "__main__":
    main()
