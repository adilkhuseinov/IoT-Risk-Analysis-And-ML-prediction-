import re
from pathlib import Path
import xml.etree.ElementTree as ET


def parse_nmap_xml(xml_path: str | Path) -> list[dict]:
    raw = Path(xml_path).read_bytes()
    # Nmap writes a bare "<!DOCTYPE nmaprun>"; any other DTD, internal subset
    # or entity declaration is refused (XML entity attacks).
    stripped = re.sub(rb"<!DOCTYPE\s+nmaprun\s*>", b"", raw)
    if b"<!DOCTYPE" in stripped or b"<!ENTITY" in stripped:
        raise ValueError("Nmap XML must not contain entity or custom DOCTYPE declarations")
    root = ET.fromstring(raw)  # nosec B314 - DTDs rejected above
    devices = []

    for host in root.findall("host"):
        status = host.find("status")

        if status is None or status.get("state") != "up":
            continue

        ip_address = None
        mac_address = None
        vendor = None

        for address in host.findall("address"):
            address_type = address.get("addrtype")

            if address_type == "ipv4":
                ip_address = address.get("addr")

            elif address_type == "mac":
                mac_address = address.get("addr")
                vendor = address.get("vendor")

        if not ip_address:
            continue

        services = []

        for port in host.findall("./ports/port"):
            state = port.find("state")

            if state is None or state.get("state") != "open":
                continue

            service = port.find("service")

            service_name = service.get("name") if service is not None else None
            if service is not None and service.get("tunnel") == "ssl":
                service_name = {
                    "http": "https",
                    "mqtt": "mqtts",
                }.get(service_name, service_name)
            services.append(
                {
                    "port": int(port.get("portid")),
                    "protocol": port.get("protocol", "tcp"),
                    "service_name": service_name,
                    "product": (
                        service.get("product") if service is not None else None
                    ),
                    "version": (
                        service.get("version") if service is not None else None
                    ),
                    "extra_info": (
                        service.get("extrainfo") if service is not None else None
                    ),
                }
            )

        devices.append(
            {
                "ip_address": ip_address,
                "mac_address": mac_address,
                "vendor": vendor or "Unknown",
                "device_type": "Unknown",
                "identity_confidence": None,
                "services": services,
            }
        )

    return devices
