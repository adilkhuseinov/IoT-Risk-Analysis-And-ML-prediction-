"""Create and check isolated replicas of the proposed scenario service profiles.

The replicas are network-service emulations, not additional IoT devices. This
does not modify the historical iot-lab containers or their scan observations.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_network
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
IMAGE = "iot-risk-lab:scenario-boundaries-v1"
LABEL = "iot-risk-scenario-boundaries-v1"
# Synthetic only. Never use this test credential on a non-lab service.
SCENARIO_MQTTS_PASSWORD = "scenario-review-only-2026"
NETWORKS = {
    "home_resident": ("iot-scenario-home-resident", "172.29.10.0/24"),
    "home_maintenance": ("iot-scenario-home-maintenance", "172.29.11.0/24"),
    "home_telemetry": ("iot-scenario-home-telemetry", "172.29.12.0/24"),
    "industrial_operator": ("iot-scenario-industrial-operator", "172.29.20.0/24"),
    "industrial_maintenance": ("iot-scenario-industrial-maintenance", "172.29.21.0/24"),
    "industrial_telemetry": ("iot-scenario-industrial-telemetry", "172.29.22.0/24"),
}


@dataclass(frozen=True)
class Asset:
    scenario_id: str
    profile_id: str
    name: str
    addresses: dict[str, str]
    # Each port binds only to the address in its assigned client group.
    port_groups: dict[int, str]


ASSETS = (
    Asset("SH-01", "lab-ftp-webtls", "iot-scenario-sh-camera",
          {"home_resident": "172.29.10.11", "home_maintenance": "172.29.11.11"},
          {21: "home_maintenance", 80: "home_maintenance", 443: "home_resident"}),
    Asset("SH-02", "lab-https-mqtts", "iot-scenario-sh-hub",
          {"home_resident": "172.29.10.12", "home_telemetry": "172.29.12.12"},
          {443: "home_resident", 8883: "home_telemetry"}),
    Asset("SH-03", "lab-dual-https", "iot-scenario-sh-lock",
          {"home_resident": "172.29.10.13", "home_maintenance": "172.29.11.13"},
          {443: "home_resident", 8443: "home_maintenance"}),
    Asset("SH-04", "lab-mqtts-only", "iot-scenario-sh-sensor",
          {"home_telemetry": "172.29.12.14"},
          {8883: "home_telemetry"}),
    Asset("II-01", "lab-dualhttps-mqtts", "iot-scenario-ii-gateway",
          {"industrial_operator": "172.29.20.11",
           "industrial_maintenance": "172.29.21.11",
           "industrial_telemetry": "172.29.22.11"},
          {443: "industrial_operator", 8443: "industrial_maintenance",
           8883: "industrial_telemetry"}),
    Asset("II-02", "lab-http-https", "iot-scenario-ii-interface",
          {"industrial_operator": "172.29.20.12",
           "industrial_maintenance": "172.29.21.12"},
          {80: "industrial_maintenance", 443: "industrial_operator"}),
    Asset("II-03", "lab-ssh-dualtls", "iot-scenario-ii-controller",
          {"industrial_operator": "172.29.20.13",
           "industrial_maintenance": "172.29.21.13"},
          {22: "industrial_maintenance", 443: "industrial_operator",
           8443: "industrial_maintenance"}),
    Asset("II-04", "lab-https-only", "iot-scenario-ii-sensor",
          {"industrial_telemetry": "172.29.22.14"},
          {443: "industrial_telemetry"}),
)

SERVICE_ENV = {
    21: ("LAB_FTP", "LAB_FTP_BIND_IP"),
    22: ("LAB_SSH", "LAB_SSH_BIND_IP"),
    80: ("LAB_HTTP", "LAB_HTTP_BIND_IP"),
    443: ("LAB_HTTPS", "LAB_HTTPS_BIND_IP"),
    8443: ("LAB_HTTPS_EXTRA", "LAB_HTTPS_EXTRA_BIND_IP"),
    8883: ("LAB_MQTTS", "LAB_MQTTS_BIND_IP"),
}


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"docker {' '.join(args)} failed: {result.stderr.strip()}")
    return result


def inspect(kind: str, name: str) -> dict | None:
    result = docker(kind, "inspect", name, check=False)
    if result.returncode:
        return None
    return json.loads(result.stdout)[0]


def validate_manifest() -> None:
    with (ROOT / "lab/profiles.csv").open(newline="") as handle:
        profiles = {row["profile_id"]: row for row in csv.DictReader(handle)}
    assert len(ASSETS) == len({a.profile_id for a in ASSETS}) == 8
    for asset in ASSETS:
        expected = {int(item.split("/")[0]) for item in
                    profiles[asset.profile_id]["expected_ports"].split(";")}
        if expected != set(asset.port_groups):
            raise ValueError(f"Port mapping differs from lab/profiles.csv: {asset.profile_id}")
        if not set(asset.port_groups.values()) <= set(asset.addresses):
            raise ValueError(f"Missing address for a port: {asset.scenario_id}")


def up() -> None:
    validate_manifest()
    for name, subnet in NETWORKS.values():
        existing = inspect("network", name)
        if existing:
            labels = existing.get("Labels") or {}
            subnets = {entry["Subnet"] for entry in existing["IPAM"]["Config"]}
            if labels.get("iot-risk-scenario") != LABEL or not existing["Internal"] or subnet not in subnets:
                raise RuntimeError(f"Existing network is not this scenario network: {name}")
        else:
            docker("network", "create", "--internal", "--subnet", subnet,
                   "--label", f"iot-risk-scenario={LABEL}", name)
            print(f"Created internal network {name} ({subnet})")

    docker("build", "-t", IMAGE, str(ROOT / "lab"))
    for asset in ASSETS:
        existing = inspect("container", asset.name)
        if existing:
            labels = existing["Config"].get("Labels") or {}
            if labels.get("iot-risk-scenario") != LABEL or labels.get("scenario_id") != asset.scenario_id:
                raise RuntimeError(f"Existing container has another owner: {asset.name}")
            if not existing["State"]["Running"]:
                docker("start", asset.name)
            continue
        groups = list(asset.addresses)
        first_group = groups[0]
        first_network = NETWORKS[first_group][0]
        command = ["create", "--name", asset.name, "--network", first_network,
                   "--ip", asset.addresses[first_group],
                   "--label", f"iot-risk-scenario={LABEL}",
                   "--label", f"scenario_id={asset.scenario_id}",
                   "--label", f"profile_id={asset.profile_id}"]
        for port, group in asset.port_groups.items():
            enabled, bind = SERVICE_ENV[port]
            command += ["-e", f"{enabled}=1", "-e", f"{bind}={asset.addresses[group]}"]
            if port == 8883:
                command += ["-e", f"LAB_MQTTS_PASSWORD={SCENARIO_MQTTS_PASSWORD}"]
        docker(*command, IMAGE)
        for group in groups[1:]:
            docker("network", "connect", "--ip", asset.addresses[group],
                   NETWORKS[group][0], asset.name)
        docker("start", asset.name)
        print(f"Started {asset.scenario_id} from {asset.profile_id}")


def verify(output: Path) -> bool:
    validate_manifest()
    for name, subnet in NETWORKS.values():
        network = inspect("network", name)
        if not network or not network["Internal"]:
            raise RuntimeError(f"Missing internal scenario network: {name}")
        if (network.get("Labels") or {}).get("iot-risk-scenario") != LABEL:
            raise RuntimeError(f"Unexpected network owner: {name}")
        if subnet not in {entry["Subnet"] for entry in network["IPAM"]["Config"]}:
            raise RuntimeError(f"Unexpected network subnet: {name}")
    for asset in ASSETS:
        container = inspect("container", asset.name)
        if not container or not container["State"]["Running"]:
            raise RuntimeError(f"Scenario container is not running: {asset.name}")
        labels = container["Config"].get("Labels") or {}
        if (labels.get("iot-risk-scenario") != LABEL or
                labels.get("scenario_id") != asset.scenario_id or
                labels.get("profile_id") != asset.profile_id):
            raise RuntimeError(f"Unexpected scenario provenance: {asset.name}")
        if container["HostConfig"]["PortBindings"]:
            raise RuntimeError(f"Scenario container publishes a host port: {asset.name}")
        actual = container["NetworkSettings"]["Networks"]
        expected_names = {NETWORKS[group][0] for group in asset.addresses}
        if set(actual) != expected_names:
            raise RuntimeError(f"Unexpected network membership: {asset.name}")
        for group, address in asset.addresses.items():
            if actual[NETWORKS[group][0]]["IPAddress"] != address:
                raise RuntimeError(f"Unexpected IP: {asset.name} on {group}")

    clients: dict[str, str] = {}
    try:
        for group, (network, subnet) in NETWORKS.items():
            name = f"iot-scenario-check-{group.replace('_', '-')}-{os.getpid()}"
            docker("run", "-d", "--rm", "--name", name, "--network", network,
                   "--ip", str(ip_network(subnet)[240]),
                   "alpine:3.20", "sleep", "600")
            clients[group] = name

        checks = []
        for asset in ASSETS:
            for group, address in asset.addresses.items():
                for port, allowed_group in asset.port_groups.items():
                    checks.append((asset, group, address, port, group == allowed_group))
        # A client from the other context must not reach either context's interface.
        checks.extend([
            (ASSETS[2], "industrial_operator", ASSETS[2].addresses["home_resident"], 443, False),
            (ASSETS[5], "home_resident", ASSETS[5].addresses["industrial_operator"], 443, False),
        ])

        def probe(check: tuple[Asset, str, str, int, bool]) -> dict:
            asset, group, address, port, expected = check
            result = docker("exec", clients[group], "busybox", "nc", "-z", "-w", "1",
                            address, str(port), check=False)
            reached = result.returncode == 0
            return {"scenario_id": asset.scenario_id, "profile_id": asset.profile_id,
                    "source_group": group, "target_ip": address, "target_port": port,
                    "expected_reachable": expected, "observed_reachable": reached,
                    "passed": reached == expected}

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(probe, checks))
    finally:
        for name in clients.values():
            docker("rm", "-f", name, check=False)

    report = {
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "isolated Docker scenario replicas; TCP reachability only",
        "source_profile_manifest": "lab/profiles.csv",
        "scenario_plan": "data/ASSET_ROLE_IMPACT_REVIEW_PLAN.md",
        "client_groups": {key: {"network": network, "subnet": subnet}
                          for key, (network, subnet) in NETWORKS.items()},
        "total_checks": len(results),
        "passed_checks": sum(row["passed"] for row in results),
        "checks": results,
        "limits": ["No device function is emulated", "TCP reachability does not verify application authentication",
                   "Docker host root access is outside the tested client groups", "No combined risk labels are assigned"],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"{report['passed_checks']}/{report['total_checks']} boundary checks passed; {output}")
    return report["passed_checks"] == report["total_checks"]


def down() -> None:
    for asset in ASSETS:
        container = inspect("container", asset.name)
        if container:
            labels = container["Config"].get("Labels") or {}
            if labels.get("iot-risk-scenario") != LABEL:
                raise RuntimeError(f"Refusing to remove unowned container: {asset.name}")
            docker("rm", "-f", asset.name)
    for name, _ in NETWORKS.values():
        network = inspect("network", name)
        if network:
            if (network.get("Labels") or {}).get("iot-risk-scenario") != LABEL:
                raise RuntimeError(f"Refusing to remove unowned network: {name}")
            docker("network", "rm", name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("up", "verify", "down"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "up":
            up()
        elif args.action == "verify":
            if not args.output:
                parser.error("verify requires --output")
            return 0 if verify(args.output) else 1
        else:
            down()
    except (RuntimeError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
