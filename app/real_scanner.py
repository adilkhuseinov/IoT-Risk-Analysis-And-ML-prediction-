from datetime import datetime, timezone
import ipaddress
import subprocess
import tempfile

from app.nmap_parser import parse_nmap_xml
from app.validation import validate_private_network


SCAN_PORTS = "21,22,23,80,443,1883,8080,8443,8883"


def find_scan_interface(target_range: str) -> str:
    network = ipaddress.ip_network(target_range, strict=False)

    result = subprocess.run(
        ["ip", "-o", "-4", "addr", "show"],
        capture_output=True,
        text=True,
        check=False,
    )

    for line in result.stdout.splitlines():
        fields = line.split()

        if len(fields) < 4:
            continue

        interface = fields[1]
        address = ipaddress.ip_interface(fields[3])

        if address.ip in network or network.subnet_of(address.network):
            return interface

    raise RuntimeError(
        f"No directly connected local network interface found for {target_range}."
    )


def run_arp_discovery(
    target_range: str,
    interface: str,
) -> dict[str, dict]:
    result = subprocess.run(
        [
            "arp-scan",
            "--interface",
            interface,
            target_range,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "ARP discovery failed."
        )

    devices = {}

    for line in result.stdout.splitlines():
        fields = line.split()

        if len(fields) < 2:
            continue

        try:
            ip_address = str(ipaddress.ip_address(fields[0]))
        except ValueError:
            continue

        if ":" not in fields[1]:
            continue

        vendor = " ".join(fields[2:]).strip("()")
        if not vendor:
            vendor = "Unknown"

        devices[ip_address] = {
            "ip_address": ip_address,
            "mac_address": fields[1],
            "vendor": vendor,
            "device_type": "Unknown",
            "identity_confidence": None,
            "services": [],
        }

    return devices


def run_real_scan(target_range: str) -> dict:
    valid, message = validate_private_network(target_range)

    if not valid:
        raise ValueError(message)

    started_at = datetime.now(timezone.utc).isoformat()

    interface = find_scan_interface(target_range)

    arp_devices = run_arp_discovery(
        target_range,
        interface,
    )
    network = ipaddress.ip_network(target_range, strict=False)
    arp_devices = {
        address: device
        for address, device in arp_devices.items()
        if ipaddress.ip_address(address) in network
    }

    if not arp_devices:
        raise RuntimeError(
            "ARP discovery found no devices in the selected target."
        )

    target_ips = sorted(arp_devices)

    with tempfile.TemporaryDirectory() as temporary_directory:
        xml_path = f"{temporary_directory}/nmap_scan.xml"

        command = [
            "nmap",
            "-T4",
            "-sV",
            "--version-light",
            "-p",
            SCAN_PORTS,
            "-Pn",
            "-oX",
            xml_path,
            *target_ips,
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )

        if result.returncode != 0:
            raise RuntimeError(
                result.stderr.strip() or "Nmap scan failed."
            )

        nmap_devices = parse_nmap_xml(xml_path)

    for nmap_device in nmap_devices:
        ip_address = nmap_device["ip_address"]

        if ip_address in arp_devices:
            arp_devices[ip_address]["services"] = (
                nmap_device["services"]
            )

    completed_at = datetime.now(timezone.utc).isoformat()

    return {
        "target_range": target_range,
        "started_at": started_at,
        "completed_at": completed_at,
        "devices": list(arp_devices.values()),
    }
