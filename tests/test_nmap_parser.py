from app.nmap_parser import parse_nmap_xml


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
