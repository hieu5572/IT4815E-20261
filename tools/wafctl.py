#!/usr/bin/env python3
"""Lab CLI. See README for the subcommands."""

import argparse
import platform
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from wafkit import bench as benchmod
from wafkit import evidence, payloads
from wafkit.config import Settings
from wafkit.dockerctl import Compose, ComposeError
from wafkit.dvwa import Dvwa, DvwaError


def info(msg):
    print("[wafctl] %s" % msg)


def warn(msg):
    print("[wafctl] %s" % msg, file=sys.stderr)


def table(headers, rows):
    widths = [len(h) for h in headers]
    cells = [[str(c) for c in row] for row in rows]
    for row in cells:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    line = "+".join("-" * (w + 2) for w in widths)
    print("+" + line + "+")
    print("| " + " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)) + " |")
    print("+" + line + "+")
    for row in cells:
        print("| " + " | ".join(c.ljust(widths[i]) for i, c in enumerate(row)) + " |")
    print("+" + line + "+")


def get_compose(settings):
    compose = Compose(settings)
    if not compose.available():
        raise SystemExit("docker compose is not available, see docs/lab-setup.md")
    return compose


def login_client(settings):
    client = Dvwa(settings.base_url, settings.user, settings.password)
    if not client.wait_ready(30):
        raise SystemExit("application is not reachable on %s" % settings.base_url)
    client.login()
    return client


def print_rows(rows):
    table(
        ["payload", "category", "http", "outcome", "exploited", "rules"],
        [
            [r["id"], r["category"], r["status"], r["outcome"],
             "yes" if r["exploited"] else "no", ", ".join(r["matched"]) or "-"]
            for r in rows
        ],
    )


def cmd_up(args, settings):
    compose = get_compose(settings)
    info("starting stack, WAF_ENGINE=%s" % args.engine)
    compose.up(args.engine, args.paranoia)
    observed, why = evidence.probe_engine(settings.base_url)
    info("probe says: %s (%s)" % (observed, why))
    if args.engine == "On" and observed != "On":
        warn("engine is not blocking, check MODSEC_RULE_ENGINE support in the image")
    print(compose.ps())


def cmd_down(args, settings):
    get_compose(settings).down(volumes=args.volumes)
    info("stack stopped")


def cmd_reset(args, settings):
    compose = get_compose(settings)
    compose.down(volumes=True)
    compose.up(args.engine, args.paranoia)
    info("stack recreated from scratch")


def cmd_status(args, settings):
    compose = get_compose(settings)
    print(compose.ps())
    observed, why = evidence.probe_engine(settings.base_url)
    info("probe says: %s (%s)" % (observed, why))


def cmd_logs(args, settings):
    proc = get_compose(settings).logs(follow=args.follow, tail=args.tail)
    if not args.follow and getattr(proc, "stdout", None):
        print(proc.stdout, end="")


def cmd_setup(args, settings):
    client = Dvwa(settings.base_url, settings.user, settings.password)
    if not client.wait_ready(120):
        raise SystemExit("application is not reachable, check: docker compose ps")
    info("creating the DVWA database, this drops the existing one")
    client.setup_db()
    time.sleep(2)
    client.login()
    info("database ready, logged in as %s" % settings.user)


def cmd_init(args, settings):
    cmd_setup(args, settings)
    client = login_client(settings)
    client.set_security(args.security)
    probe = client.request(payloads.BY_ID["ok-03"])
    if probe.status_code >= 400:
        warn("normal request returned %s, the WAF may be blocking DVWA" % probe.status_code)
    else:
        info("security level %s, normal request passes" % args.security)


def cmd_attack(args, settings):
    client = login_client(settings)
    items = payloads.attacks(args.category)
    if args.id:
        items = [payloads.BY_ID[args.id]]
    rows = evidence.run_matrix(client, items)
    print_rows(rows)
    summary = evidence.summarise(rows)
    info("blocked %s/%s, exploited %s" % (summary["blocked"], summary["attacks"],
                                          summary["exploited"]))
    if args.save:
        path = evidence.save_json(settings.raw("last-attack.json"), rows)
        info("saved %s" % path)


def cmd_fp(args, settings):
    client = login_client(settings)
    rows = evidence.run_matrix(client, payloads.benign())
    print_rows(rows)
    summary = evidence.summarise(rows)
    info("false positives: %s/%s" % (summary["false_positives"], summary["benign"]))


def cmd_bench(args, settings):
    url = settings.base_url + "/login.php"
    result = benchmod.measure(url, args.requests, args.concurrency)
    table(
        ["ok", "errors", "seconds", "req/s", "p50", "p95", "p99"],
        [[result["ok"], result["errors"], round(result["seconds"], 2),
          round(result["rps"], 1), round(result["p50"], 1),
          round(result["p95"], 1), round(result["p99"], 1)]],
    )


def cmd_evidence(args, settings):
    compose = get_compose(settings)
    runs = []
    benches = []
    meta = {
        "host": platform.node() or "local",
        "crs_tag": settings.env.get("CRS_TAG", ""),
        "dvwa_tag": settings.env.get("DVWA_TAG", ""),
        "paranoia": str(args.paranoia or settings.paranoia),
        "threshold": settings.env.get("ANOMALY_INBOUND", "5"),
    }

    for key, engine in evidence.STATES:
        info("state %s: WAF_ENGINE=%s" % (key, engine))
        compose.recreate_waf(engine, args.paranoia)
        client = Dvwa(settings.base_url, settings.user, settings.password)
        if not client.wait_ready(60):
            raise SystemExit("application did not come back after restart")
        client.login()

        rows = evidence.run_matrix(client, payloads.ALL)
        log_path = compose.dump_logs(settings.raw("audit-%s.log" % key))
        records = evidence.audit.parse_file(str(log_path))
        evidence.attach_rules(rows, records)
        summary = evidence.summarise(rows)
        runs.append({"state": key, "engine": engine, "rows": rows,
                     "summary": summary, "audit_file": str(log_path)})
        evidence.save_json(settings.raw("matrix-%s.json" % key), {"summary": summary, "rows": rows})
        info("  blocked %s/%s, false positives %s/%s, audit records %s"
             % (summary["blocked"], summary["attacks"],
                summary["false_positives"], summary["benign"], len(records)))

        if not args.no_bench:
            result = benchmod.measure(settings.base_url + "/login.php",
                                      args.requests, args.concurrency)
            result["state"] = key
            benches.append(result)
            info("  %.1f req/s, p95 %.1f ms" % (result["rps"], result["p95"]))

    text = evidence.render_markdown(runs, benches, meta)
    target = Path(settings.root) / "docs" / "results.md"
    target.write_text(text, encoding="utf-8")
    info("wrote %s" % target)

    if not args.no_restore:
        compose.recreate_waf("On", args.paranoia)
        info("stack restored to blocking mode")


def cmd_selftest(args, settings):
    info("running unit tests, no docker needed")
    code = subprocess.call([sys.executable, "-m", "pytest", "-q"], cwd=str(settings.root))
    if code != 0:
        raise SystemExit("tests failed")
    info("tests passed")


def build_parser():
    parser = argparse.ArgumentParser(prog="wafctl", description="ModSecurity CRS lab")
    sub = parser.add_subparsers(dest="command", required=True)

    up = sub.add_parser("up", help="start the stack")
    up.add_argument("--engine", default="On", choices=["Off", "DetectionOnly", "On"])
    up.add_argument("--paranoia", type=int, default=None)
    up.set_defaults(func=cmd_up)

    down = sub.add_parser("down", help="stop the stack")
    down.add_argument("--volumes", action="store_true", help="also drop the database volume")
    down.set_defaults(func=cmd_down)

    reset = sub.add_parser("reset", help="recreate everything from zero")
    reset.add_argument("--engine", default="On", choices=["Off", "DetectionOnly", "On"])
    reset.add_argument("--paranoia", type=int, default=None)
    reset.set_defaults(func=cmd_reset)

    status = sub.add_parser("status", help="containers plus engine probe")
    status.set_defaults(func=cmd_status)

    logs = sub.add_parser("logs", help="waf logs, audit entries are JSON")
    logs.add_argument("--follow", action="store_true")
    logs.add_argument("--tail", type=int, default=200)
    logs.set_defaults(func=cmd_logs)

    setup = sub.add_parser("setup", help="create the DVWA database")
    setup.set_defaults(func=cmd_setup)

    init = sub.add_parser("init", help="database, login, security level")
    init.add_argument("--security", default="low", choices=["low", "medium", "high", "impossible"])
    init.set_defaults(func=cmd_init)

    attack = sub.add_parser("attack", help="run the attack matrix")
    attack.add_argument("--category", choices=list(payloads.CATEGORIES))
    attack.add_argument("--id", help="single payload id")
    attack.add_argument("--save", action="store_true")
    attack.set_defaults(func=cmd_attack)

    fp = sub.add_parser("fp", help="run the benign set, look for false positives")
    fp.set_defaults(func=cmd_fp)

    bench = sub.add_parser("bench", help="latency and throughput")
    bench.add_argument("--requests", type=int, default=200)
    bench.add_argument("--concurrency", type=int, default=10)
    bench.set_defaults(func=cmd_bench)

    ev = sub.add_parser("evidence", help="all three states plus bench, write docs/results.md")
    ev.add_argument("--paranoia", type=int, default=None)
    ev.add_argument("--requests", type=int, default=200)
    ev.add_argument("--concurrency", type=int, default=10)
    ev.add_argument("--no-bench", action="store_true")
    ev.add_argument("--no-restore", action="store_true")
    ev.set_defaults(func=cmd_evidence)

    selftest = sub.add_parser("selftest", help="unit tests")
    selftest.set_defaults(func=cmd_selftest)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    settings = Settings()
    try:
        args.func(args, settings)
    except (ComposeError, DvwaError) as exc:
        warn(str(exc))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
