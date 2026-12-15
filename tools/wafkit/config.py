"""Path and env helpers."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read_dotenv(path=None):
    """Minimal .env reader, no deps."""
    path = Path(path) if path else ROOT / ".env"
    data = {}
    if not path.exists():
        return data
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        data[key.strip()] = value.strip().strip('"').strip("'")
    return data


class Settings:
    def __init__(self, env=None):
        self.env = read_dotenv()
        if env:
            self.env.update({k: str(v) for k, v in env.items()})
        e = self.env
        self.root = ROOT
        self.compose_file = ROOT / "docker-compose.yml"
        self.waf_port = e.get("WAF_PORT", "8080")
        self.dvwa_port = e.get("DVWA_PORT", "8081")
        # localhost keeps the Host header non numeric, 127.0.0.1 trips CRS 920350
        self.base_url = e.get("WAF_BASE_URL", "http://localhost:%s" % self.waf_port)
        self.direct_url = e.get("DVWA_BASE_URL", "http://127.0.0.1:%s" % self.dvwa_port)
        self.user = e.get("DVWA_USER", "admin")
        self.password = e.get("DVWA_PASSWORD", "password")
        self.evidence_dir = Path(e.get("EVIDENCE_DIR", str(ROOT / "evidence")))
        self.engine = e.get("WAF_ENGINE", "On")
        self.paranoia = e.get("BLOCKING_PARANOIA", "1")

    def raw(self, path):
        return self.evidence_dir / path
