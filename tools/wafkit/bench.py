"""Small HTTP load generator."""

import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests


def _percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = int(round((pct / 100.0) * (len(ordered) - 1)))
    return ordered[index]


def measure(url, total=200, concurrency=10, timeout=10):
    """Fire total requests with concurrency workers, return latency stats."""
    total = max(total, concurrency)
    per_worker = total // concurrency
    latencies = []
    errors = [0]
    lock = threading.Lock()

    def worker():
        session = requests.Session()
        local = []
        failed = 0
        for _ in range(per_worker):
            started = time.perf_counter()
            try:
                session.get(url, timeout=timeout)
            except requests.RequestException:
                failed += 1
                continue
            local.append((time.perf_counter() - started) * 1000.0)
        with lock:
            latencies.extend(local)
            errors[0] += failed

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        list(pool.map(lambda _: worker(), range(concurrency)))
    elapsed = time.perf_counter() - started

    done = len(latencies)
    return {
        "requests": total,
        "concurrency": concurrency,
        "ok": done,
        "errors": errors[0],
        "seconds": elapsed,
        "rps": (done / elapsed) if elapsed else 0.0,
        "p50": _percentile(latencies, 50),
        "p95": _percentile(latencies, 95),
        "p99": _percentile(latencies, 99),
        "mean": statistics.fmean(latencies) if latencies else 0.0,
    }
