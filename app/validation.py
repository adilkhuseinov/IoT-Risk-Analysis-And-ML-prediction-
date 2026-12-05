import ipaddress


def validate_private_network(target: str) -> tuple[bool, str]:
    value = target.strip()

    if not value:
        return False, "Network range is required."

    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False, "Enter a valid IPv4 network range."

    if network.version != 4:
        return False, "Only IPv4 networks are supported."

    if not network.is_private:
        return False, "Only private IPv4 networks are allowed."

    if network.is_loopback:
        return False, "Loopback networks are not valid scan targets."

    if network.is_link_local:
        return False, "Link-local networks are not valid scan targets."

    if network.is_multicast:
        return False, "Multicast networks are not valid scan targets."

    if network.num_addresses > 65_536:
        return False, "The network range is too large."

    return True, f"Valid private network: {network}"
