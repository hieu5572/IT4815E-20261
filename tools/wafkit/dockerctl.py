"""docker compose wrapper."""

import os
import shutil
import subprocess
from pathlib import Path

KNOWN_PATHS = [
    r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
    "/usr/local/bin/docker",
    "/usr/bin/docker",
]


def docker_path():
    found = shutil.which("docker")
    if found:
        return found
    for candidate in KNOWN_PATHS:
        if Path(candidate).exists():
            return candidate
    return "docker"


class ComposeError(RuntimeError):
    pass


class Compose:
    def __init__(self, settings):
        self.s = settings
        self.docker = docker_path()

    def _env(self, extra=None):
        env = os.environ.copy()
        env.update(self.s.env)
        if extra:
            env.update({k: str(v) for k, v in extra.items()})
        return env

    def run(self, *args, extra_env=None, capture=False, check=True, merge=False):
        cmd = [self.docker, "compose", "-f", str(self.s.compose_file)] + list(args)
        if capture:
            if merge:
                # logs go to stderr, keep them in stdout
                proc = subprocess.run(
                    cmd,
                    cwd=str(self.s.root),
                    env=self._env(extra_env),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
            else:
                proc = subprocess.run(
                    cmd,
                    cwd=str(self.s.root),
                    env=self._env(extra_env),
                    capture_output=True,
                    text=True,
                )
            if check and proc.returncode != 0:
                raise ComposeError(proc.stderr.strip() or proc.stdout.strip())
            return proc
        proc = subprocess.run(cmd, cwd=str(self.s.root), env=self._env(extra_env))
        if check and proc.returncode != 0:
            raise ComposeError("docker compose %s failed" % " ".join(args))
        return proc

    def available(self):
        try:
            return self.run("version", capture=True).returncode == 0
        except (OSError, ComposeError):
            return False

    def up(self, engine="On", paranoia=None):
        extra = {"WAF_ENGINE": engine}
        if paranoia:
            extra["BLOCKING_PARANOIA"] = str(paranoia)
            extra["DETECTION_PARANOIA"] = str(paranoia)
        self.run("up", "-d", "--wait", "--remove-orphans", extra_env=extra)

    def down(self, volumes=False):
        self.run("down", *(["-v"] if volumes else []))

    def recreate_waf(self, engine="On", paranoia=None):
        extra = {"WAF_ENGINE": engine}
        if paranoia:
            extra["BLOCKING_PARANOIA"] = str(paranoia)
            extra["DETECTION_PARANOIA"] = str(paranoia)
        self.run("up", "-d", "--wait", "--force-recreate", "waf", extra_env=extra)

    def ps(self):
        return self.run("ps", "--format", "table {{.Service}}\t{{.Status}}\t{{.Ports}}", capture=True).stdout

    def logs(self, follow=False, tail=200, service="waf"):
        args = ["logs", "--no-color", "--no-log-prefix", "--tail", str(tail)]
        if follow:
            args.append("-f")
        args.append(service)
        return self.run(*args, capture=not follow, merge=True)

    def dump_logs(self, target, service="waf"):
        text = self.run("logs", "--no-color", "--no-log-prefix", service, capture=True, merge=True).stdout
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        return target
