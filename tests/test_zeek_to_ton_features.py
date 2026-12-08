import json

import pytest

from app.train_ton_iot_model import FEATURES
from app.zeek_to_ton_features import convert


def write_log(path, records):
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )


def test_zeek_events_join_by_uid_and_match_model_features(tmp_path):
    write_log(tmp_path / "conn.log", [
        {
            "uid": "http-uid", "ts": 1730000000.0,
            "id.orig_h": "172.28.0.1",
            "id.orig_p": 54000, "id.resp_h": "172.28.0.10",
            "id.resp_p": 80, "proto": "tcp", "service": "http",
            "conn_state": "SF", "duration": 0.5, "orig_bytes": 75,
            "resp_bytes": 100, "missed_bytes": 0, "orig_pkts": 3,
            "orig_ip_bytes": 200, "resp_pkts": 4, "resp_ip_bytes": 300,
        },
        {
            "uid": "tls-uid", "ts": 1730000001.0,
            "id.orig_h": "172.28.0.1",
            "id.orig_p": 54001, "id.resp_h": "172.28.0.220",
            "id.resp_p": 443, "proto": "tcp", "service": "ssl",
            "conn_state": "SF", "duration": 1.25,
        },
        {
            "uid": "dns-uid", "ts": 1730000002.0,
            "id.orig_h": "172.28.0.1",
            "id.orig_p": 54002, "id.resp_h": "172.28.0.53",
            "id.resp_p": 53, "proto": "udp", "service": "dns",
            "conn_state": "SF", "duration": 0.1,
        },
    ])
    write_log(tmp_path / "http.log", [{
        "uid": "http-uid", "method": "GET", "version": "1.1",
        "request_body_len": 0, "response_body_len": 896,
        "status_code": 200,
    }])
    write_log(tmp_path / "ssl.log", [{
        "uid": "tls-uid", "version": "TLSv13",
    }])
    write_log(tmp_path / "dns.log", [{
        "uid": "dns-uid", "qclass": 1, "qtype": 28, "rcode": 0,
    }])

    rows = convert(tmp_path)
    assert len(rows) == 3
    http, tls, dns = rows

    assert {row["uid"] for row in rows} == {
        "http-uid", "tls-uid", "dns-uid",
    }
    assert set(http) - {"uid", "start_time_utc", "src_ip", "dst_ip"} == set(FEATURES)
    assert http["start_time_utc"] == "2024-10-27T03:33:20+00:00"
    assert http["src_bytes"] == 75
    assert http["src_ip_bytes"] == 200
    assert http["http_response_body_len"] == 896
    assert http["http_status_code"] == 200
    assert http["http_method"] == "GET"
    assert http["http_version"] == "1.1"
    assert http["ssl_version"] == "-"
    assert http["dns_qtype"] == 0
    assert tls["src_bytes"] == 0
    assert tls["ssl_version"] == "TLSv13"
    assert tls["http_method"] == "-"
    assert dns["dns_qclass"] == 1
    assert dns["dns_qtype"] == 28
    assert dns["dns_rcode"] == 0


def test_ambiguous_multiple_http_events_are_rejected(tmp_path):
    write_log(tmp_path / "conn.log", [{
        "uid": "shared-uid", "id.orig_h": "172.28.0.1",
        "id.orig_p": 54000, "id.resp_h": "172.28.0.10",
        "id.resp_p": 80,
    }])
    write_log(tmp_path / "http.log", [
        {"uid": "shared-uid", "method": "GET"},
        {"uid": "shared-uid", "method": "POST"},
    ])

    with pytest.raises(ValueError, match="multiple records"):
        convert(tmp_path)
