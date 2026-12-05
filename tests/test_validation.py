from app.validation import validate_private_network


def test_private_network_is_valid():
    valid, _ = validate_private_network("192.168.1.0/24")
    assert valid is True


def test_public_network_is_rejected():
    valid, _ = validate_private_network("8.8.8.0/24")
    assert valid is False


def test_ipv6_network_is_rejected():
    valid, _ = validate_private_network("2001:db8::/64")
    assert valid is False


def test_invalid_network_is_rejected():
    valid, _ = validate_private_network("not-a-network")
    assert valid is False
