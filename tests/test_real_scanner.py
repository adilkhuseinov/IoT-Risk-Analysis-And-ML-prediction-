from types import SimpleNamespace

from app import real_scanner


def test_find_scan_interface_matches_single_host_on_local_subnet(monkeypatch):
    monkeypatch.setattr(
        real_scanner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout="2: eth0 inet 172.28.0.10/24 brd 172.28.0.255 scope global eth0\n"
        ),
    )

    assert real_scanner.find_scan_interface("172.28.0.200/32") == "eth0"


def test_single_host_scan_limits_nmap_to_requested_ip(monkeypatch):
    target = "172.28.0.200"
    arp_calls = []
    nmap_calls = []
    monkeypatch.setattr(real_scanner, "find_scan_interface", lambda _: "eth0")

    def discover(target_range, interface):
        arp_calls.append((target_range, interface))
        return {
            target: {"ip_address": target, "services": [], "mac_address": "00:00:00:00:00:01"},
            "172.28.0.201": {
                "ip_address": "172.28.0.201",
                "services": [],
                "mac_address": "00:00:00:00:00:02",
            },
        }

    monkeypatch.setattr(real_scanner, "run_arp_discovery", discover)

    def run_nmap(command, **kwargs):
        nmap_calls.append(command)
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(real_scanner.subprocess, "run", run_nmap)
    monkeypatch.setattr(
        real_scanner,
        "parse_nmap_xml",
        lambda _: [{"ip_address": target, "services": []}],
    )

    result = real_scanner.run_real_scan(f"{target}/32")

    assert arp_calls == [(f"{target}/32", "eth0")]
    assert nmap_calls[0][-1:] == [target]
    assert [device["ip_address"] for device in result["devices"]] == [target]
