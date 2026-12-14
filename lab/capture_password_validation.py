"""Capture source-diverse authorised password validation traffic in the isolated lab."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from app.attack_analysis import capture_root


ROOT = Path(__file__).resolve().parent.parent
NETWORK = "iot-lab"
TARGETS = ("172.28.0.80", "172.28.0.120", "172.28.0.200")
SOURCE_IPS = ("172.28.0.242", "172.28.0.243")


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["docker", *args],
        text=True,
        capture_output=True,
        timeout=30,
    )
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or f"docker {' '.join(args)} failed")
    return result


def bridge_name() -> str:
    result = docker("network", "inspect", NETWORK)
    network = json.loads(result.stdout)[0]
    if (network.get("Name") != NETWORK or network.get("Driver") != "bridge"
            or network.get("IPAM", {}).get("Config", [{}])[0].get("Subnet") != "172.28.0.0/24"):
        raise RuntimeError("Unexpected lab network scope")
    occupied = {entry.get("IPv4Address", "").split("/")[0]
                for entry in network.get("Containers", {}).values()}
    if not set(TARGETS) <= occupied or set(SOURCE_IPS) & occupied:
        raise RuntimeError("Lab targets are absent or validation source IPs are occupied")
    bridge = network.get("Id")
    output = subprocess.run(
        ["ip", "-o", "link", "show"],
        text=True,
        capture_output=True,
        check=False,
    )
    for line in output.stdout.splitlines():
        interface = line.split()[1].rstrip(":")
        if interface.startswith("br-") and bridge[:12] in interface:
            return interface
    raise RuntimeError("Could not resolve lab bridge interface")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def capture(output: Path, repetitions: int) -> dict:
    if os.geteuid() != 0:
        raise RuntimeError("Run this capture with root privileges")
    for command in ("docker", "tcpdump"):
        if shutil.which(command) is None:
            raise RuntimeError(f"Missing required command: {command}")

    docker("network", "inspect", NETWORK)
    for target in TARGETS:
        ipaddress.ip_address(target)

    bridge = bridge_name()
    output.mkdir()
    tcpdump_filter = "tcp and (" + " or ".join(
        f"host {target}" for target in TARGETS
    ) + ")"
    tcpdump = subprocess.Popen(
        ["tcpdump", "-U", "-i", bridge, "-s", "0", "-w",
         str(output / "capture.pcap"), tcpdump_filter],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(2)
    if tcpdump.poll() is not None:
        raise RuntimeError(tcpdump.stderr.read().strip() or "tcpdump failed")

    operations = []
    try:
        for index, source_ip in enumerate(SOURCE_IPS):
            client = f"iot-password-validation-{index}"
            docker("run", "--rm", "-d", "--name", client, "--network", NETWORK,
                   "--ip", source_ip, "alpine:3.20", "sleep", "600")
            try:
                docker("exec", client, "apk", "add", "--no-cache", "openssh-client")
                docker("exec", client, "sh", "-c",
                       "printf '#!/bin/sh\\nprintf lab-invalid-password\\\\n' "
                       "> /tmp/askpass && chmod 700 /tmp/askpass")
                for target in TARGETS:
                    for _ in range(repetitions):
                        result = docker(
                            "exec", client, "env", "SSH_ASKPASS=/tmp/askpass",
                            "SSH_ASKPASS_REQUIRE=force", "setsid", "ssh",
                            "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=/dev/null",
                            "-o", "PreferredAuthentications=password,keyboard-interactive",
                            "-o", "PubkeyAuthentication=no",
                            "-o", "ConnectTimeout=3",
                            "-o", "NumberOfPasswordPrompts=1",
                            "lab-validation@%s" % target, "exit", check=False,
                        )
                        operations.append({
                            "source_ip": source_ip, "target_ip": target,
                            "launcher_exit_code": result.returncode,
                            "auth_method": "password",
                        })
            finally:
                docker("rm", "-f", client, check=False)
        time.sleep(2)
    finally:
        tcpdump.terminate()
        _, stderr = tcpdump.communicate(timeout=10)
    if (output / "capture.pcap").stat().st_size <= 24:
        raise RuntimeError("Capture contains no packets")

    manifest = {
        "capture_id": output.name,
        "category": "password",
        "intent": "authorised lab password validation",
        "source_ips": list(SOURCE_IPS),
        "target_ips": list(TARGETS),
        "operations": operations,
        "launcher_exit_code_note": "setsid status is not authentication outcome; inspect Zeek ssh.log auth_success",
        "pcap_sha256": sha256(output / "capture.pcap"),
        "tcpdump_stderr": stderr.strip(),
    }
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8",
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="password-source-diversity-validation")
    parser.add_argument("--repetitions", type=int, default=10)
    args = parser.parse_args()
    if args.repetitions < 1 or args.repetitions > 100:
        parser.error("--repetitions must be between 1 and 100")
    output = capture_root() / args.name
    if output.exists():
        parser.error(f"Capture output already exists: {output}")
    manifest = capture(output, args.repetitions)
    print(json.dumps({
        "output": str(output),
        "source_ips": manifest["source_ips"],
        "operations": len(manifest["operations"]),
        "pcap_sha256": manifest["pcap_sha256"],
    }, indent=2))


if __name__ == "__main__":
    main()
