import importlib.util
import csv
import json
import tempfile
from pathlib import Path


SCRIPT = Path("lab/capture_xss_validation.py")


def test_xss_capture_script_syntax_and_manifest_constants():
    spec = importlib.util.spec_from_file_location("capture_xss_validation", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    assert len(module.SOURCE_IPS) == 2
    assert len(module.PAYLOADS) >= 3
    assert all(source.startswith("172.28.") for source in module.SOURCE_IPS)


def test_password_capture_script_syntax_and_manifest_constants():
    spec = importlib.util.spec_from_file_location(
        "capture_password_validation",
        Path("lab/capture_password_validation.py"),
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    assert len(module.SOURCE_IPS) == 2
    assert len(module.TARGETS) >= 3


def test_attack_capture_audit_requires_two_sources_and_50_rows():
    spec = importlib.util.spec_from_file_location(
        "audit_attack_captures",
        Path("lab/audit_attack_captures.py"),
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory)
        (output / "manifest.json").write_text(json.dumps({
            "intent": "authorised lab XSS validation",
            "category": "xss",
        }), encoding="utf-8")
        with (output / "ton_features_with_times.csv").open(
            "w", newline="", encoding="utf-8"
        ) as target:
            writer = csv.DictWriter(target, fieldnames=["src_ip"])
            writer.writeheader()
            for index in range(50):
                writer.writerow({"src_ip": "172.28.0.240" if index % 2 else "172.28.0.241"})

        result = module.audit_capture(output)
        assert result["passed"] is True
        assert result["row_count"] == 50


def test_capture_processor_rejects_missing_pcap():
    spec = importlib.util.spec_from_file_location(
        "process_attack_capture",
        Path("lab/process_attack_capture.py"),
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    with tempfile.TemporaryDirectory() as directory:
        try:
            module.process_capture(Path(directory))
        except ValueError as error:
            assert "Missing PCAP" in str(error)
        else:
            raise AssertionError("Missing PCAP should be rejected")
