from data.normalizers.cef_normalizer import normalize_cef
from data.normalizers.syslog_normalizer import normalize_syslog
from data.normalizers.windows_event import normalize_windows_event


def test_cef_rejects_incomplete_headers():
    assert normalize_cef("CEF:0|Vendor|Product") == {}


def test_cef_keeps_escaped_header_characters():
    result = normalize_cef(r"CEF:0|ACME\|Labs|Sensor|1\\|42|Alert|5|src=192.0.2.1")
    assert result["device_vendor"] == "ACME|Labs"
    assert result["device_version"] == "1\\"
    assert result["src_ip"] == "192.0.2.1"
