from pathlib import Path

from wafkit.audit import (
    parse_dir,
    parse_file,
    parse_text,
    rule_ids,
    summarise,
)

FIXTURES = Path(__file__).parent / "fixtures"
BLOCKED = FIXTURES / "audit_blocked.json"
DETECTION = FIXTURES / "audit_detection.json"
CONCAT = FIXTURES / "audit_concat.txt"


def test_parse_single_pretty_object():
    records = parse_file(str(BLOCKED))
    assert len(records) == 1
    record = records[0]
    assert record.timestamp == "Tue Dec 15 10:12:44 2026"
    assert record.client_ip == "172.18.0.1"
    assert record.method == "GET"
    assert record.uri == "/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271"
    assert record.status == 403
    assert record.interrupted is True
    assert rule_ids(record) == ["942100", "949110"]
    assert record.rules[0].severity == "CRITICAL"
    assert "attack-sqli" in record.rules[0].tags
    assert record.inbound_score == 5
    assert record.outbound_score == 0
    assert record.raw["transaction"]["action"] == "deny"


def test_parse_detection_record():
    records = parse_file(str(DETECTION))
    assert len(records) == 1
    record = records[0]
    assert record.method == "POST"
    assert record.uri == "/vulnerabilities/exec/"
    assert record.status == 200
    assert record.interrupted is False
    assert rule_ids(record) == ["932160"]
    assert record.rules[0].message == "Remote Command Execution: Unix Command Use"
    assert record.inbound_score == 0


def test_parse_concatenated_stream():
    records = parse_text(CONCAT.read_text(encoding="utf-8"))
    assert len(records) == 3
    assert [record.uri for record in records] == [
        "/login.php",
        "/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271",
        "/vulnerabilities/exec/",
    ]
    assert [record.status for record in records] == [200, 403, 200]
    assert records[1].interrupted is True
    assert records[1].inbound_score == 5


def test_prefixed_line():
    text = (
        'waf  | {"transaction": {"client_ip": "10.0.0.1", '
        '"request": {"method": "GET", "uri": "/prefixed"}, '
        '"response": {"http_code": 200}}}'
    )
    records = parse_text(text)
    assert len(records) == 1
    assert records[0].uri == "/prefixed"
    assert records[0].client_ip == "10.0.0.1"


def test_truncated_tail_ignored():
    complete = '{"transaction": {"request": {"uri": "/first"}}}'
    truncated = '{"transaction": {"request": {"uri": "/cut'
    records = parse_text(complete + truncated)
    assert len(records) == 1
    assert records[0].uri == "/first"


def test_truncated_tail_in_fixture_ignored():
    records = parse_text(CONCAT.read_text(encoding="utf-8"))
    assert all("xss" not in record.uri for record in records)


def test_status_string_or_int():
    text = (
        '{"transaction": {"response": {"http_code": "403"}}}\n'
        '{"transaction": {"response": {"http_code": 429}}}\n'
        '{"transaction": {"response": {"http_code": 200}}}'
    )
    records = parse_text(text)
    assert [record.status for record in records] == [403, 429, 200]


def test_missing_fields_default_safely():
    records = parse_text('{"transaction": {}}')
    assert len(records) == 1
    record = records[0]
    assert record.timestamp == ""
    assert record.client_ip == ""
    assert record.method == ""
    assert record.uri == ""
    assert record.status == 0
    assert record.interrupted is False
    assert record.rules == []
    assert record.inbound_score == 0
    assert record.outbound_score == 0
    assert record.raw == {"transaction": {}}


def test_empty_and_non_json_input():
    assert parse_text("") == []
    assert parse_text("not json at all") == []
    assert parse_text('{"transaction": ') == []
    assert parse_text("noise\nstill noise\n") == []


def test_non_json_lines_between_objects():
    text = (
        "starting waf\n"
        '{"transaction": {"request": {"uri": "/ok"}}}\n'
        "trailing noise\n"
    )
    records = parse_text(text)
    assert len(records) == 1
    assert records[0].uri == "/ok"


def test_rule_hit_defaults_and_int_rule_id():
    text = (
        '{"transaction": {"messages": ['
        '{"message": "bare"},'
        '{"message": "numeric", "details": {"ruleId": 123}},'
        '{"message": "text", "details": {"ruleId": "456", "tags": "single"}}'
        ']}}'
    )
    records = parse_text(text)
    assert len(records) == 1
    rules = records[0].rules
    assert rules[0].rule_id == ""
    assert rules[0].severity == ""
    assert rules[0].tags == []
    assert rules[0].data == ""
    assert rules[1].rule_id == "123"
    assert rules[2].tags == ["single"]
    assert rule_ids(records[0]) == ["123", "456"]


def test_summarise_counts():
    records = parse_file(str(BLOCKED)) + parse_file(str(DETECTION))
    summary = summarise(records)
    assert summary["total"] == 2
    assert summary["blocked"] == 1
    assert summary["by_rule"] == {"942100": 1, "949110": 1, "932160": 1}
    assert summary["by_severity"] == {"CRITICAL": 3}
    assert summary["by_status"] == {403: 1, 200: 1}


def test_summarise_empty():
    summary = summarise([])
    assert summary["total"] == 0
    assert summary["blocked"] == 0
    assert summary["by_rule"] == {}
    assert summary["by_severity"] == {}
    assert summary["by_status"] == {}


def test_blocked_ignores_plain_404():
    records = parse_text('{"transaction": {"response": {"http_code": 404}}}')
    assert summarise(records)["blocked"] == 0


def test_blocked_on_deny_status_without_flag():
    records = parse_text('{"transaction": {"response": {"http_code": "403"}}}')
    assert summarise(records)["blocked"] == 1


def test_parse_dir_ordering(tmp_path):
    payload = '{{"transaction": {{"request": {{"uri": "{uri}"}}}}}}'
    (tmp_path / "b.json").write_text(payload.format(uri="/b"), encoding="utf-8")
    (tmp_path / "a.log").write_text(payload.format(uri="/a"), encoding="utf-8")
    (tmp_path / "c.txt").write_text(payload.format(uri="/c"), encoding="utf-8")
    (tmp_path / "d.md").write_text(payload.format(uri="/d"), encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "a.json").write_text(payload.format(uri="/nested-a"), encoding="utf-8")

    records = parse_dir(str(tmp_path))
    assert [record.uri for record in records] == ["/a", "/b", "/c", "/nested-a"]
