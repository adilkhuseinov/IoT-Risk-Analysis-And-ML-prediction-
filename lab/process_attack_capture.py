"""Process and audit a captured authorised attack validation PCAP."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

from lab.audit_attack_captures import audit_capture


ROOT = Path(__file__).resolve().parent.parent


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f"Command failed: {' '.join(command)}")
    return result


def process_capture(capture: Path) -> dict:
    pcap = capture / "capture.pcap"
    manifest = capture / "manifest.json"
    if not pcap.is_file():
        raise ValueError(f"Missing PCAP: {pcap}")
    if not manifest.is_file():
        raise ValueError(f"Missing manifest: {manifest}")

    if shutil.which("docker") is None:
        raise RuntimeError("Docker is required for isolated Zeek conversion")

    zeek_dir = capture / "zeek"
    if zeek_dir.exists():
        raise ValueError(f"Zeek output already exists: {zeek_dir}")
    zeek_dir.mkdir()
    run([
        "docker", "run", "--rm",
        "-v", f"{capture}:/input:ro",
        "-v", f"{zeek_dir}:/work",
        "-w", "/work",
        "zeek/zeek:8.0.12-arm64",
        "zeek", "-C", "-r", "/input/capture.pcap", "LogAscii::use_json=T",
    ])
    features = capture / "ton_features_with_times.csv"
    run([
        str(ROOT / ".venv" / "bin" / "python"),
        "-m", "app.zeek_to_ton_features",
        "--log-dir", str(zeek_dir),
        "--output", str(features),
    ])
    audit = audit_capture(capture)
    if not audit["passed"]:
        raise RuntimeError(f"Capture audit failed: {audit}")
    return json.loads(manifest.read_text(encoding="utf-8")) | {
        "zeek_dir": str(zeek_dir),
        "features": str(features),
        "audit": audit,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    result = process_capture(args.capture.resolve())
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
