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


def test_cef_extension_preserves_message_values():
    result = normalize_cef(r"CEF:0|Vendor|Product|1|42|Alert|3|msg=a=b | x\=y src=192.0.2.1")
    assert result["message"] == "a=b | x=y"
    assert result["src_ip"] == "192.0.2.1"


def test_cef_clamps_numeric_severity():
    base = "CEF:0|Vendor|Product|1|42|Alert|{}|src=192.0.2.1"
    assert normalize_cef(base.format(-2))["severity_score"] == 0
    assert normalize_cef(base.format(20))["severity_score"] == 1


def test_syslog_accepts_rfc5424_structured_data():
    result = normalize_syslog(
        '<34>1 2026-08-01T10:00:00Z edge sshd 111 ID42 '
        '[origin label="two words"][meta trace="3"] Accepted for alice from 192.0.2.5'
    )
    assert result["host_id"] == "edge"
    assert result["application"] == "sshd"
    assert result["src_ip"] == "192.0.2.5"
    assert result["user"] == "alice"


def test_syslog_maps_legacy_priority():
    result = normalize_syslog("<35>Dec  7 04:05:06 host sshd[123]: Message")
    assert result["host_id"] == "host"
    assert result["application"] == "sshd"
    assert result["severity_score"] == 4 / 7


def test_syslog_filters_invalid_ipv4_candidates():
    result = normalize_syslog("invalid 999.1.2.3, from 192.0.2.5 to 198.51.100.7")
    assert result["src_ip"] == "192.0.2.5"
    assert result["dst_ip"] == "198.51.100.7"


def test_syslog_accepts_empty_rfc5424_message():
    result = normalize_syslog("<34>1 2026-08-01T10:00:00Z edge sshd 111 ID42 -")
    assert result["host_id"] == "edge"
    assert result["message"] == ""


def test_windows_rejects_invalid_winlog_shapes():
    assert normalize_windows_event('{"winlog": 2}') == {}
    assert normalize_windows_event('{"winlog":{"event_id":null}}') == {}


def test_windows_accepts_windows_event_without_host_object():
    result = normalize_windows_event(
        '{"winlog":{"computer_name":"node","event_id":4624,"event_data":null}}'
    )
    assert result["host_id"] == "node"
    assert result["event_id"] == 4624
    assert result["mitre_id"] == "T1078"


def test_windows_prefers_sha256_field():
    result = normalize_windows_event(
        '{"winlog":{"event_id":4688,"event_data":{"Hashes":"SHA256=AA,MD5=BB"}}}'
    )
    assert result["process_hash"] == "aa"


def test_windows_xml_prefers_target_user_over_subject():
    result = normalize_windows_event(
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><EventID>4624</EventID></System><EventData>'
        '<Data Name="SubjectUserName">system</Data><Data Name="TargetUserName">alice</Data>'
        '<Data Name="IpAddress">-</Data></EventData></Event>'
    )
    assert result["user"] == "alice"
    assert "src_ip" not in result


def test_windows_xml_handles_namespace_free_and_invalid_ids():
    assert normalize_windows_event("<Event><System><EventID>no</EventID></System></Event>") == {}
    result = normalize_windows_event("<Event><System><EventID>7045</EventID></System></Event>")
    assert result["mitre_id"] == "T1543"


def test_windows_extracts_fields_from_text():
    result = normalize_windows_event("Event ID: 4625\nAccount Name: alice\nRemote address: 192.0.2.5")
    assert result["user"] == "alice"
    assert result["src_ip"] == "192.0.2.5"
    assert result["event_id"] == 4625
