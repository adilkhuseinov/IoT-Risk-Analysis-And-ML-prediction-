from app.nmap_parser import parse_nmap_xml
from app.features import extract_features
from app.risk_engine import assess_device


def test_parser_reads_open_services(tmp_path):
    xml = """
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="172.28.0.10" addrtype="ipv4"/>
        <address addr="aa:bb:cc:dd:ee:ff" addrtype="mac"/>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="nginx" version="1.0"
                     extrainfo="test service note"/>
          </port>
          <port protocol="tcp" portid="23">
            <state state="closed"/>
            <service name="telnet"/>
          </port>
        </ports>
      </host>
    </nmaprun>
    """

    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(xml, encoding="utf-8")

    devices = parse_nmap_xml(xml_path)

    assert len(devices) == 1
    assert devices[0]["ip_address"] == "172.28.0.10"
    assert devices[0]["mac_address"] == "aa:bb:cc:dd:ee:ff"
    assert len(devices[0]["services"]) == 1
    assert devices[0]["services"][0]["port"] == 80
    assert devices[0]["services"][0]["service_name"] == "http"
    assert devices[0]["services"][0]["extra_info"] == "test service note"


def test_parser_skips_down_hosts(tmp_path):
    xml = """
    <nmaprun>
      <host>
        <status state="down"/>
        <address addr="172.28.0.99" addrtype="ipv4"/>
      </host>
    </nmaprun>
    """

    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(xml, encoding="utf-8")

    devices = parse_nmap_xml(xml_path)

    assert devices == []


def test_tls_http_is_stored_as_https_for_risk_assessment(tmp_path):
    xml = """
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="172.28.0.70" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="http" tunnel="ssl" product="nginx"
                     version="1.31.10" method="probed" conf="10"/>
          </port>
        </ports>
      </host>
    </nmaprun>
    """
    xml_path = tmp_path / "https_scan.xml"
    xml_path.write_text(xml, encoding="utf-8")

    device = parse_nmap_xml(xml_path)[0]
    features = extract_features(device)

    assert device["services"][0]["service_name"] == "https"
    assert features["has_http"] == 0
    assert features["has_https"] == 1
    assert assess_device(device, device["services"])["risk_level"] == "low"
