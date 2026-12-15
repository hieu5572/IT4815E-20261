# ModSecurity CRS lab

Web application firewall lab for the midterm project of IT4815E (New Generation
Networks, HUST). ModSecurity v3 with OWASP CRS 4.31 sits in front of DVWA inside
docker compose, and a small Python tool drives the attacks and collects the
evidence.

Goal: measure what a WAF actually does to SQL injection, XSS, local file
inclusion and command injection on a deliberately vulnerable app, in three
states: no inspection, log only, blocking.

## Stack

| Service | Image | Host port | Role |
|---|---|---|---|
| waf | `owasp/modsecurity-crs:4.31.0-nginx-alpine-202612140612` | 8080 | nginx + ModSecurity v3 + CRS 4.31 |
| dvwa | `ghcr.io/digininja/dvwa:latest` | 8081 | target app, direct access for baselines |
| dvwa-db | `mariadb:10.11` | - | database |

Everything binds to 127.0.0.1. The app is vulnerable on purpose, do not move it
to a shared network.

## Quick start

```bash
cp .env.example .env
python -m pip install -r requirements.txt

make up            # start, WAF blocking
make init          # create the DVWA database, log in, set security to low
```

Then open http://localhost:8080 (through the WAF) and http://localhost:8081
(direct) and compare. Login is `admin` / `password`.

No `make` on Windows? The CLI is the same thing:

```bash
python tools/wafctl.py up --engine On
python tools/wafctl.py init
python tools/wafctl.py attack
```

Docker Desktop on Windows needs WSL2, which needs admin rights and a reboot.
See [docs/lab-setup.md](docs/lab-setup.md) if the stack does not start.

## Three states

```bash
make up ENGINE=Off             # baseline, nothing inspected
make up ENGINE=DetectionOnly   # rules run, findings logged, nothing blocked
make up ENGINE=On              # findings blocked with 403
```

`make up` recreates the WAF container with `WAF_ENGINE` in its environment and
then probes the proxy with a known bad request, so the output tells you which
state you are really in.

## Payload matrix

`tools/wafkit/payloads.py` holds the matrix:

| Category | Ids | Target |
|---|---|---|
| sqli | sqli-01 to sqli-03 | `/vulnerabilities/sqli/` |
| xss | xss-01 to xss-03 | `/vulnerabilities/xss_r/` |
| lfi | lfi-01 to lfi-03 | `/vulnerabilities/fi/` |
| rce | rce-01 to rce-03 | `/vulnerabilities/exec/` |
| benign | ok-01 to ok-06 | normal use, used for false positives |

Each attack carries the CRS rule ids we expect to see, and a success marker that
is searched in the response body. That makes the result a fact, not an opinion:
`exploited = yes` means the payload marker came back.

```bash
make attack                  # one pass, table on stdout
python tools/wafctl.py attack --category sqli --save
make fp                      # benign set only, count false positives
```

## Evidence

```bash
make evidence
```

Runs the full matrix in all three states, dumps the JSON audit log of each run,
attaches the rule ids that actually fired, benchmarks latency in each state and
rewrites [docs/results.md](docs/results.md). Raw logs and per payload JSON go to
`evidence/`, which is gitignored.

## Layout

```
docker-compose.yml        three services, everything pinned
rules/                    three mounts into the CRS rules directory
  900 exclusions          before the rules run
  990 lab rules           four hand written rules, ids 1000001 and up
  999 exclusions          after the rules run
docker/                   php.ini override, database init grant
tools/wafctl.py           CLI: up, down, reset, status, logs, setup, init,
                          attack, fp, bench, evidence, selftest
tools/wafkit/             config, docker wrapper, DVWA client, payloads,
                          audit parser, bench, evidence writer
tests/                    unit tests, no docker needed
docs/                     architecture, setup, results, TCVN mapping, limitations
```

## Design notes

- Rules come from the image, not from this repo. The repo only mounts the three
  hooks that CRS documents for local tuning, so the rule set stays auditable
  against the upstream release.
- The image tag is pinned with a date. A floating tag makes the report
  irreproducible, and CRS changes rule ids between releases.
- Audit log is JSON on stdout. `ABCFHZ` adds the request body to the default
  parts, otherwise the command injection POST body is missing from the evidence.
- The WAF state is an environment variable, so the same compose file covers the
  baseline, the observation run and the blocking run. Nothing is edited by hand
  between runs.

## Tests

```bash
make test
```

Covers the audit parser, the payload catalog and the result summary. No Docker,
no network. CI runs the same command on push.

## Limitations

Short version: a WAF is a compensating control, it does not fix the code. The
long version, including what we could not test, is in
[docs/limitations.md](docs/limitations.md).

## Docs

| File | Content |
|---|---|
| [docs/architecture.md](docs/architecture.md) | request path, phases, anomaly scoring |
| [docs/lab-setup.md](docs/lab-setup.md) | install, run, troubleshooting |
| [docs/results.md](docs/results.md) | measurements, generated by `make evidence` |
| [docs/tcvn-11930-mapping.md](docs/tcvn-11930-mapping.md) | control to config to evidence |
| [docs/limitations.md](docs/limitations.md) | what this lab does not cover |
| [docs/evidence-checklist.md](docs/evidence-checklist.md) | screenshots to take for the report |

## Team

Group 13, IT4815E:

- Trần Chí Hiếu - 20225572
- Lê Duy Anh - 20225565

Work split: infrastructure and tooling, or rules, tuning and the compliance
mapping. The report and the slides live outside this repo.

## License

MIT, see [LICENSE](LICENSE). DVWA, ModSecurity and OWASP CRS keep their own
licenses.
