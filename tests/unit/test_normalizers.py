from data.normalizers.cef_normalizer import normalize_cef
from data.normalizers.syslog_normalizer import normalize_syslog
from data.normalizers.windows_event import normalize_windows_event


def test_cef_rejects_incomplete_headers():
    assert normalize_cef("CEF:0|Vendor|Product") == {}
