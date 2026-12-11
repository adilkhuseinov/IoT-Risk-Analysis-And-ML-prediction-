"""Capture the verified Flask views and an Ubuntu Docker service check."""

import html
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path


ROOT = Path("/home/parallels/Desktop/IoT-Risk")
sys.path.insert(0, str(ROOT))
from app.web import create_app  # noqa: E402


def screenshot(name: str, markup: str, anchor: str = "") -> None:
    output = ROOT / "presentation/screenshots"
    output.mkdir(parents=True, exist_ok=True)
    html_path = output / f"{name}.html"
    css = (ROOT / "app/static/app.css").as_uri()
    html_path.write_text(markup.replace('href="/static/app.css"', f'href="{css}"')
                         .replace("href='/static/app.css'", f'href="{css}"'),
                         encoding="utf-8")
    png = output / f"{name}.png"
    environment = dict(os.environ, MOZ_HEADLESS="1")
    subprocess.run(["firefox", "--headless", "--no-remote", "--screenshot", str(png),
                    "--window-size", "1440,1100", html_path.as_uri() + anchor],
                   check=True, timeout=60, env=environment, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE)
    if not png.exists() or png.stat().st_size < 10000:
        raise RuntimeError(f"Screenshot failed: {png}")
    print(f"Captured {png} ({png.stat().st_size} bytes)")


def main() -> None:
    app = create_app({"TESTING": True, "SECRET_KEY": "presentation-capture-only"})
    client = app.test_client()
    screenshot("01-login", client.get("/login").get_data(as_text=True))

    connection = sqlite3.connect(ROOT / "data/iot_risk.db")
    admin_id = connection.execute("SELECT user_id FROM user_account WHERE role='admin' AND is_active=1").fetchone()[0]
    supported = connection.execute("""
        SELECT d.device_id FROM device_observation d
        WHERE d.scan_id=14 AND d.ip_address='172.28.0.40'
    """).fetchone()[0]
    excluded = connection.execute("""
        SELECT d.device_id FROM device_observation d
        WHERE d.scan_id=14 AND d.ip_address='172.28.0.20'
    """).fetchone()[0]
    with client.session_transaction() as session:
        session["user_id"] = admin_id
    screenshot("02-scan-overview", client.get("/?mode=rules&scan_id=14").get_data(as_text=True))
    supported_html = client.get(f"/?mode=rules&scan_id=14&device_id={supported}").get_data(as_text=True)
    def detail_page(markup, focus_ml=False):
        section = re.search(r'<section id="detail".*?</section>', markup, re.DOTALL)
        if not section:
            raise RuntimeError("Host detail missing from rendered Flask page")
        focus_style = ("<style>.detail-grid>div:nth-child(n+3){display:none}</style>"
                       if focus_ml else "")
        return ("<!doctype html><html lang='en'><meta charset='utf-8'>"
                "<link rel='stylesheet' href='/static/app.css'>"
                + focus_style + "<body><main class='main-content'>" + section.group() + "</main></body></html>")

    screenshot("03-host-evidence", detail_page(supported_html))
    ml_html = client.get(f"/?mode=ml&scan_id=14&device_id={supported}").get_data(as_text=True)
    screenshot("04-experimental-ml", detail_page(ml_html, focus_ml=True))
    screenshot("05-unavailable-profile", detail_page(
        client.get(f"/?mode=ml&scan_id=14&device_id={excluded}").get_data(as_text=True)))

    docker = (ROOT / "presentation/docker_ps.txt").read_text(encoding="utf-8").strip()
    service = subprocess.run(["curl", "-fsS", "--max-time", "5", "http://172.29.10.15/status.json"],
                             capture_output=True, text=True)
    check = (f"$ docker ps --filter name=iot-scenario-sh05-status\n{docker}\n\n"
             f"$ curl -fsS http://172.29.10.15/status.json\n"
             f"HTTP check exit code: {service.returncode}\n{service.stdout or service.stderr}")
    page = ("<!doctype html><html lang='en'><meta charset='utf-8'><title>Docker service check</title>"
            "<style>body{background:#101b2c;color:#edf3fc;font:21px monospace;padding:56px}"
            "h1{font:32px sans-serif}pre{white-space:pre-wrap;line-height:1.6}</style>"
            f"<h1>Ubuntu isolated Docker service check</h1><pre>{html.escape(check)}</pre></html>")
    screenshot("06-docker-service-check", page)
    if service.returncode:
        raise RuntimeError("SH-05 service did not answer the HTTP check")


if __name__ == "__main__":
    main()
