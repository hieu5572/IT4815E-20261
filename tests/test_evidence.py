from wafkit import evidence


def row(pid, kind, outcome="passed", exploited=False):
    return {
        "id": pid,
        "category": "sqli",
        "kind": kind,
        "status": 200,
        "outcome": outcome,
        "exploited": exploited,
        "ms": 12.0,
        "rules": ["942100"],
        "matched": ["942100"],
        "error": "",
    }


def test_summarise():
    rows = [
        row("sqli-01", "attack", "blocked"),
        row("sqli-02", "attack", "passed", True),
        row("ok-01", "benign"),
        row("ok-02", "benign", "blocked"),
    ]
    summary = evidence.summarise(rows)
    assert summary["attacks"] == 2
    assert summary["blocked"] == 1
    assert summary["passed"] == 1
    assert summary["exploited"] == 1
    assert summary["benign"] == 2
    assert summary["false_positives"] == 1
    assert summary["fp_ids"] == ["ok-02"]


def test_render_markdown():
    rows = [row("sqli-01", "attack", "blocked"), row("ok-01", "benign")]
    run = {"state": "on", "engine": "On", "rows": rows, "summary": evidence.summarise(rows)}
    bench = [{"state": "on", "ok": 100, "errors": 0, "seconds": 2.0, "rps": 50.0,
              "p50": 10.0, "p95": 20.0, "p99": 30.0}]
    text = evidence.render_markdown([run], bench, {"paranoia": "1"})
    assert "# Results" in text
    assert "sqli-01" in text
    assert "Latency and throughput" in text
