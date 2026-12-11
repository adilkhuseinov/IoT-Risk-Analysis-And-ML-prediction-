"""Create and verify the isolated SH-05 HTTP service pilot.

This is a service/boundary check only. It does not implement a sensor,
capture normal behaviour, or assign a combined-risk label.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from lab.scenario_boundaries import IMAGE, NETWORKS, ROOT


NAME = "iot-scenario-sh05-status"
LABEL = "iot-risk-next-profile-v1"
PROFILE = "lab-http-only"
ADDRESS = "172.29.10.15"
RESIDENT = NETWORKS["home_resident"][0]
MAINTENANCE = NETWORKS["home_maintenance"][0]
REPORT = ROOT / "data/scenario_sh05_pilot_validation.json"
XML = ROOT / "data/external/lab-captures/scenario_sh05_pilot/nmap.xml"


def command(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(args)} failed: {result.stderr.strip()}")
    return result


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return command("docker", *args, check=check)


def inspect(kind: str, name: str) -> dict | None:
    result = docker(kind, "inspect", name, check=False)
    return json.loads(result.stdout)[0] if result.returncode == 0 else None


def preflight() -> None:
    for key, name in (("home_resident", RESIDENT), ("home_maintenance", MAINTENANCE)):
        network = inspect("network", name)
        expected_subnet = NETWORKS[key][1]
        if not network or not network["Internal"]:
            raise RuntimeError(f"Missing internal network: {name}")
        if (network.get("Labels") or {}).get("iot-risk-scenario") != "iot-risk-scenario-boundaries-v1":
            raise RuntimeError(f"Unexpected network owner: {name}")
        if expected_subnet not in {entry["Subnet"] for entry in network["IPAM"]["Config"]}:
            raise RuntimeError(f"Unexpected subnet: {name}")
    if not inspect("image", IMAGE):
        raise RuntimeError(f"Missing local image: {IMAGE}")


def create() -> None:
    preflight()
    existing = inspect("container", NAME)
    if existing:
        labels = existing["Config"].get("Labels") or {}
        if labels.get("iot-risk-next-profile") != LABEL or labels.get("profile_id") != PROFILE:
            raise RuntimeError(f"Refusing to reuse unrelated container: {NAME}")
        if not existing["State"]["Running"]:
            docker("start", NAME)
        return
    docker(
        "create", "--name", NAME, "--network", RESIDENT, "--ip", ADDRESS,
        "--label", f"iot-risk-next-profile={LABEL}",
        "--label", "scenario_id=SH-05", "--label", f"profile_id={PROFILE}",
        "-e", "LAB_HTTP=1", "-e", f"LAB_HTTP_BIND_IP={ADDRESS}", IMAGE,
    )
    docker("start", NAME)
    print(f"Started SH-05 service replica at {ADDRESS}:80")


def verify() -> None:
    preflight()
    if REPORT.exists() or XML.exists():
        raise FileExistsError("SH-05 pilot evidence already exists; use a new capture ID")
    container = inspect("container", NAME)
    if not container or not container["State"]["Running"]:
        raise RuntimeError("SH-05 replica is not running")
    labels = container["Config"].get("Labels") or {}
    if labels.get("iot-risk-next-profile") != LABEL or labels.get("profile_id") != PROFILE:
        raise RuntimeError("Unexpected SH-05 container provenance")
    if container["HostConfig"]["PortBindings"]:
        raise RuntimeError("SH-05 must not publish a host port")
    networks = container["NetworkSettings"]["Networks"]
    if set(networks) != {RESIDENT} or networks[RESIDENT]["IPAddress"] != ADDRESS:
        raise RuntimeError("Unexpected SH-05 network membership or address")

    resident = docker(
        "run", "--rm", "--pull=never", "--network", RESIDENT, "alpine:3.20",
        "busybox", "wget", "-qO-", f"http://{ADDRESS}/", check=False,
    )
    maintenance = docker(
        "run", "--rm", "--pull=never", "--network", MAINTENANCE, "alpine:3.20",
        "busybox", "nc", "-z", "-w", "2", ADDRESS, "80", check=False,
    )
    if resident.returncode != 0 or maintenance.returncode == 0:
        raise RuntimeError(
            f"Boundary check failed: resident={resident.returncode}, "
            f"maintenance={maintenance.returncode}"
        )

    XML.parent.mkdir(parents=True, exist_ok=True)
    scan = command(
        "nmap", "-sT", "-Pn", "-n", "-p", "80", "-oX", str(XML), ADDRESS,
    )
    tree = ET.parse(XML).getroot()
    ports = [
        int(port.get("portid"))
        for port in tree.findall("./host/ports/port")
        if port.find("state") is not None
        and port.find("state").get("state") == "open"
    ]
    if ports != [80]:
        raise RuntimeError(f"Unexpected SH-05 open ports in Nmap XML: {ports}")
    report = {
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "scenario_id": "SH-05",
        "profile_id": PROFILE,
        "source_type": "simulated_service_replica",
        "asset_role_status": "proposed_only",
        "container": NAME,
        "address": ADDRESS,
        "network": RESIDENT,
        "host_ports_published": False,
        "resident_http_success": True,
        "resident_response_sha256": hashlib.sha256(resident.stdout.encode()).hexdigest(),
        "maintenance_tcp_denied": True,
        "nmap_open_ports": ports,
        "nmap_xml": str(XML.relative_to(ROOT)),
        "nmap_xml_sha256": hashlib.sha256(XML.read_bytes()).hexdigest(),
        "capture_coverage": "not_captured",
        "traffic_ground_truth": "unobserved",
        "final_combined_label": None,
        "limits": [
            "No sensor measurement or status function was implemented",
            "No PCAP or Zeek flow evidence was collected in this pilot",
            "Nmap and boundary checks do not establish a combined device priority",
        ],
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"SH-05 pilot passed; report: {REPORT}")
    print(scan.stdout.strip().splitlines()[-1])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("up", "verify"))
    args = parser.parse_args()
    if args.action == "up":
        create()
    else:
        verify()


if __name__ == "__main__":
    main()
