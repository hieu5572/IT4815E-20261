# Lab setup

This page gets the stack running from a clean machine. The commands are the same on
all three platforms except where noted. Nothing outside `127.0.0.1` is exposed.

## Prerequisites

| Requirement | Minimum | Check |
| --- | --- | --- |
| Docker Engine or Docker Desktop | a version that ships Compose v2 | `docker --version` |
| Docker Compose | v2, invoked as `docker compose` | `docker compose version` |
| Python | 3.10 or newer | `python --version` |
| pip packages from `requirements.txt` | `requests`, `pytest` | `python -m pip show requests` |
| `make` | optional, the Python CLI is equivalent | `make --version` |
| free disk | enough for three images plus the database volume | `docker system df` |
| free RAM | the three containers plus headroom for Docker itself | `docker info` |

The WAF image is the large one. Pulling it once is the slowest step of a first run.

## Windows 11

Docker Desktop on Windows runs containers inside WSL2, so WSL2 comes first.

1. Enable hardware virtualisation in the firmware (VT-x, AMD-V, or the equivalent).
   Docker Desktop will report this if it is missing.
2. Open PowerShell **as Administrator** and install WSL2:

   ```powershell
   wsl --install
   ```

3. Reboot. The WSL2 kernel and the virtual machine platform are only active after a
   restart, and Docker Desktop fails to start without them. This step needs the
   administrator shell and cannot be skipped.
4. Install Docker Desktop, choose the WSL2 backend, and start it once so it finishes
   its own setup.
5. Confirm from a normal shell:

   ```powershell
   docker --version
   docker compose version
   ```

6. `make` is not part of Windows. Either run the Python CLI directly
   (`python tools/wafctl.py up`), or use Git Bash or a WSL shell where `make` is
   available. The Python CLI is the portable path and is what CI uses.

The repository should live on the Windows filesystem, for example
`E:\20261\thietkevaquantrimangip\modsec-crs-dvwa`. Running it from inside the WSL
filesystem also works and is faster for file heavy workloads, but the bind mounts in
`docker-compose.yml` are relative, so run the commands from the directory that contains
`docker-compose.yml`.

## Linux

```sh
# Docker Engine and the compose plugin, per the distribution instructions.
docker --version
docker compose version

# allow the current user to talk to the daemon without sudo, then log out and back in
sudo usermod -aG docker "$USER"

python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

The group change only applies to a new login session. `docker ps` returning a permission
error after `usermod` means the session was not restarted.

## macOS

Docker Desktop for macOS, either Apple silicon or Intel. There is no WSL2 step, the
Linux virtual machine is internal to Docker Desktop. `make` comes with the Xcode command
line tools; if it is missing, run `xcode-select --install` or use the Python CLI.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

On Apple silicon the `waf` image runs under emulation only if a matching arm64 variant
is not published. Expect slower startup in that case, and do not compare timings taken
under emulation with timings from a native host.

## First run

```sh
git clone <repo-url>
cd modsec-crs-dvwa
cp .env.example .env
make up
make init
```

`make up` starts the three containers with `WAF_ENGINE=On` and `BLOCKING_PARANOIA=1`.
`make init` waits for DVWA to answer, creates the database if it is missing, logs in and
confirms the session, so the later attack run does not spend its time on setup.

Then open `http://localhost:8080` and log in with `admin` / `password`. The security
level is forced to `low` by `DEFAULT_SECURITY_LEVEL`, so the DVWA menu should already
show `low` without touching the DVWA security page.

Direct access without the WAF, for baselines only:

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8081/login.php
```

## Confirm the effective configuration

Environment variables are only an input. The image entrypoint rewrites the ModSecurity
and CRS files at container start, so the authoritative check is inside the container.

```sh
# the engine actually loaded by ModSecurity
docker compose exec waf grep -i securuleengine /etc/modsecurity.d/modsecurity.conf

# the variables the entrypoint received
docker compose exec waf env | grep -E 'MODSEC_RULE_ENGINE|PARANOIA|ANOMALY|AUDIT'

# the inbound threshold that 949110 compares against
docker compose exec waf grep -i inbound_anomaly_score_threshold \
  /etc/modsecurity.d/owasp-crs/crs-setup.conf

# what compose resolved from .env and the command line
docker compose config | grep -E 'MODSEC_RULE_ENGINE|PARANOIA|ANOMALY'
```

On Windows PowerShell, `grep` in the last command is `Select-String`. The expected
engine line is `SecRuleEngine On`, `SecRuleEngine DetectionOnly`, or `SecRuleEngine Off`,
matching `WAF_ENGINE`. If the two disagree, the container was started before the value
changed: `docker compose up` does not recreate a container for a changed environment
variable unless it is asked to, so use `make down` then `make up ENGINE=<state>`.

A quick end to end check, before running the full matrix:

```sh
curl -i 'http://localhost:8080/?id=1%27%20OR%20%271%27%3D%271'
```

With the engine `On` this is expected to return `403`. With `DetectionOnly` it is
expected to return the application response and produce an audit record with a non-zero
score. Record what actually happened in `docs/results.md`; do not copy the expectation.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `make up` fails with a port bind error on 8080 | another process, often a local web server or an old container, owns the port | find it with `netstat -ano \| findstr :8080` (Windows) or `ss -ltnp \| grep :8080` (Linux), stop it, or set `WAF_PORT=8090` in `.env` and use `http://localhost:8090` |
| `http://localhost:8080` redirects to `setup.php` | the DVWA schema was never created, usually because the database was empty on first start | `make setup`, then reload the login page; if it persists, `docker compose logs dvwa-db` for a failed init |
| a container stays `unhealthy`, `dvwa` never starts | the database is still initialising, MariaDB on a cold volume can take tens of seconds | `docker compose ps`, wait, `docker compose logs --tail 50 dvwa-db`; the health check allows 12 retries with a 20 second start period |
| `WAF_ENGINE` does not take effect | the container was not recreated, or the value was set in the shell but not passed through | `make down`, then `make up ENGINE=DetectionOnly`, then verify with the `grep -i securuleengine` command above; also check `docker compose config` |
| the audit log is empty | engine is `Off`, `AUDIT_ENGINE` is not `On`, or the request never reached the WAF | check `docker compose exec waf env \| grep AUDIT`, confirm the request went to `8080` and not `8081`, then `docker compose logs --tail 20 waf` |
| `make: command not found` on Windows | `make` is not installed by default | run `python tools/wafctl.py <subcommand>` instead, or use Git Bash or WSL |
| `permission denied` on the Docker socket (Linux) | the user is not in the `docker` group in this session | log out and back in after `usermod`, or prefix with `sudo` for a one off check |
| DVWA login fails with the documented credentials | an old database volume from a previous configuration | `make clean` (removes containers, the volume and the local evidence directory), then `make up` and `make init` again |

`make clean` deletes the database volume and the local `evidence/` directory. It is the
right tool for a broken first run and the wrong tool in the middle of a measurement.
