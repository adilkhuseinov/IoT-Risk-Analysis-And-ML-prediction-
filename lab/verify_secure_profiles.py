"""Verify the Stage 2 MQTT/TLS profiles and export observed scan evidence."""

import argparse
import csv
import socket
import ssl
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.features import extract_features  # noqa: E402
from app.nmap_parser import parse_nmap_xml  # noqa: E402
from app.risk_engine import assess_device  # noqa: E402


XML_PATH = PROJECT_ROOT / "lab-scans" / "stage2-secure-mqtt-2026-12-07.xml"
OUTPUT_PATH = PROJECT_ROOT / "lab-scans" / "stage2-secure-profiles.csv"
EXPECTED = {
    "172.28.0.210": {8883: "mqtts"},
    "172.28.0.220": {443: "https", 8883: "mqtts"},
    "172.28.0.230": {443: "https", 8443: "https", 8883: "mqtts"},
}
ANONYMOUS_CONNECT = b"\x10\x14\x00\x04MQTT\x04\x02\x00\x3c\x00\x08lab-test"
NOT_AUTHORIZED = b"\x20\x02\x00\x05"


def check_anonymous_rejection(ip_address: str) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Isolated lab transport probe only.

    with socket.create_connection((ip_address, 8883), timeout=5) as socket_:
        with context.wrap_socket(socket_, server_hostname="mqtts.iot-lab") as tls:
            tls.settimeout(5)
            tls_version = tls.version()
            if tls_version is None or tls.getpeercert(binary_form=True) is None:
                raise ValueError(f"{ip_address}: TLS server certificate missing")
            tls.sendall(ANONYMOUS_CONNECT)
            response = bytearray()
            while len(response) < len(NOT_AUTHORIZED):
                chunk = tls.recv(len(NOT_AUTHORIZED) - len(response))
                if not chunk:
                    break
                response.extend(chunk)
            if bytes(response) != NOT_AUTHORIZED:
                raise ValueError(
                    f"{ip_address}: expected anonymous MQTT rejection, got "
                    f"{bytes(response).hex()}"
                )
            return tls_version


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--live", action="store_true",
        help="Also check TLS and anonymous MQTT rejection from the Ubuntu lab",
    )
    args = parser.parse_args()

    devices = {device["ip_address"]: device for device in parse_nmap_xml(XML_PATH)}
    if set(devices) != set(EXPECTED):
        raise ValueError(f"Expected {sorted(EXPECTED)}, observed {sorted(devices)}")

    rows = []
    signatures = set()
    for ip_address, expected in EXPECTED.items():
        device = devices[ip_address]
        observed = {
            service["port"]: service["service_name"]
            for service in device["services"]
        }
        if observed != expected:
            raise ValueError(f"{ip_address}: expected {expected}, observed {observed}")

        features = extract_features(device)
        risk = assess_device(device, device["services"])["risk_level"]
        if features["has_mqtts"] != 1 or features["has_mqtt"] != 0 or risk != "low":
            raise ValueError(f"{ip_address}: unexpected features or rule risk")
        signatures.add((
            features["open_port_count"],
            features["has_https"],
            features["has_mqtts"],
        ))

        tls_version = check_anonymous_rejection(ip_address) if args.live else ""
        rows.append({
            "ip_address": ip_address,
            "source_type": "simulated",
            "observed_services": "; ".join(
                f"{port}/tcp {name}" for port, name in sorted(observed.items())
            ),
            "open_port_count": features["open_port_count"],
            "has_https": features["has_https"],
            "has_mqtt": features["has_mqtt"],
            "has_mqtts": features["has_mqtts"],
            "rule_risk": risk,
            "tls_version": tls_version,
            "anonymous_mqtt": "denied" if args.live else "not tested",
        })

    if len(signatures) != 3:
        raise ValueError(f"Expected 3 distinct signatures, got {len(signatures)}")

    with OUTPUT_PATH.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    print(f"Verified {len(rows)} MQTT/TLS profiles and {len(signatures)} signatures.")
    print(f"Inventory: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
