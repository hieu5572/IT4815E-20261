"""Parse ModSecurity v3 JSON audit logs."""

import json
import os
import re

from dataclasses import dataclass, field


@dataclass
class RuleHit:
    rule_id: str
    message: str = ""
    severity: str = ""
    tags: list = field(default_factory=list)
    data: str = ""


@dataclass
class AuditRecord:
    timestamp: str = ""
    client_ip: str = ""
    method: str = ""
    uri: str = ""
    status: int = 0
    interrupted: bool = False
    rules: list = field(default_factory=list)
    inbound_score: int = 0
    outbound_score: int = 0
    raw: dict = field(default_factory=dict)


_SUFFIXES = (".json", ".log", ".txt")
_SCORE_RE = re.compile(r"Total Score:\s*(-?\d+)")
_DENY_STATUS = (403, 406, 429)
_INBOUND_ID = "949110"
_OUTBOUND_ID = "980170"


def _as_str(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    return str(value)


def _as_int(value, default=0):
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    return bool(value)


def _as_tags(value):
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    if value:
        return [str(value)]
    return []


def _chunks(text):
    """Yield balanced brace chunks, ignoring strings and escapes."""
    depth = 0
    start = -1
    in_string = False
    escaped = False
    for index, char in enumerate(text):
        if depth == 0:
            if char == "{":
                depth = 1
                start = index
            continue
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                yield text[start:index + 1]


def _rule_hit(message):
    details = message.get("details")
    if not isinstance(details, dict):
        details = {}
    return RuleHit(
        rule_id=_as_str(details.get("ruleId")).strip(),
        message=_as_str(message.get("message")),
        severity=_as_str(details.get("severity")).strip(),
        tags=_as_tags(details.get("tags")),
        data=_as_str(details.get("data")),
    )


def _record_from_json(payload):
    transaction = payload.get("transaction")
    if not isinstance(transaction, dict):
        transaction = {}
    request = transaction.get("request")
    if not isinstance(request, dict):
        request = {}
    response = transaction.get("response")
    if not isinstance(response, dict):
        response = {}

    record = AuditRecord(
        timestamp=_as_str(transaction.get("time_stamp")),
        client_ip=_as_str(transaction.get("client_ip")),
        method=_as_str(request.get("method")),
        uri=_as_str(request.get("uri")),
        status=_as_int(response.get("http_code")),
        interrupted=_as_bool(transaction.get("is_interrupted")),
        raw=payload,
    )

    messages = transaction.get("messages")
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, dict):
                continue
            hit = _rule_hit(message)
            record.rules.append(hit)
            match = _SCORE_RE.search(hit.message + " " + hit.data)
            if not match:
                continue
            score = int(match.group(1))
            if hit.rule_id == _INBOUND_ID:
                record.inbound_score = score
            elif hit.rule_id == _OUTBOUND_ID:
                record.outbound_score = score
    return record


def parse_text(text):
    """Parse records from a raw audit stream."""
    records = []
    if not text:
        return records
    for chunk in _chunks(text):
        try:
            payload = json.loads(chunk)
        except ValueError:
            continue
        if isinstance(payload, dict):
            records.append(_record_from_json(payload))
    return records


def parse_file(path):
    """Parse one audit log file."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_text(handle.read())


def parse_dir(path):
    """Parse every .json, .log and .txt file under a directory."""
    records = []
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for name in sorted(files):
            if os.path.splitext(name)[1].lower() in _SUFFIXES:
                records.extend(parse_file(os.path.join(root, name)))
    return records


def rule_ids(record):
    """Rule ids in match order."""
    return [hit.rule_id for hit in record.rules if hit.rule_id]


def _is_blocked(record):
    if record.interrupted:
        return True
    if not 400 <= record.status <= 499:
        return False
    if record.status in _DENY_STATUS:
        return True
    for hit in record.rules:
        if hit.rule_id in (_INBOUND_ID, _OUTBOUND_ID):
            return True
    return False


def summarise(records):
    """Aggregate records into counters."""
    summary = {
        "total": 0,
        "blocked": 0,
        "by_rule": {},
        "by_severity": {},
        "by_status": {},
    }
    for record in records:
        summary["total"] += 1
        if _is_blocked(record):
            summary["blocked"] += 1
        status = record.status
        summary["by_status"][status] = summary["by_status"].get(status, 0) + 1
        for hit in record.rules:
            if hit.rule_id:
                summary["by_rule"][hit.rule_id] = summary["by_rule"].get(hit.rule_id, 0) + 1
            if hit.severity:
                summary["by_severity"][hit.severity] = summary["by_severity"].get(hit.severity, 0) + 1
    return summary
