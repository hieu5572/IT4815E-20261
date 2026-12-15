# Architecture

The lab is a single-host Docker Compose stack with three containers: a reverse proxy
that runs ModSecurity and the OWASP Core Rule Set (CRS) in front of DVWA, DVWA itself,
and the MariaDB instance behind it. All published ports are bound to `127.0.0.1`.
The application is deliberately vulnerable, so the stack must never be reachable from
a real network.

## Request path

```text
                         host, loopback only
  +---------------------------------------------------------------+
  |                                                               |
  |   browser / curl / tools/wafkit                               |
  |        |                                                      |
  |        | http://localhost:8080                                 |
  |        v                                                      |
  |  +------------------------- waf container ------------------+ |
  |  | nginx :8080  (server_name localhost, proxy to dvwa:80)   | |
  |  |   |                                                      | |
  |  |   +--> ModSecurity v3.0.x                                 | |
  |  |          phase 1  request headers                        | |
  |  |          phase 2  request body                           | |
  |  |          phase 3  response headers                       | |
  |  |          phase 4  response body                          | |
  |  |          phase 5  logging / audit log                    | |
  |  |          rules: OWASP CRS 4.31.0 from the image          | |
  |  |                 + 3 mounted hook files (see below)       | |
  |  +----------------------------------------------------------+ |
  |        |                                                      |
  |        | docker network, http://dvwa:80                        |
  |        v                                                      |
  |  +------------------------ dvwa container ------------------+ |
  |  | Apache + PHP 8, DVWA, DEFAULT_SECURITY_LEVEL=low         | |
  |  +----------------------------------------------------------+ |
  |        |                                                      |
  |        | tcp 3306                                              |
  |        v                                                      |
  |  +---------------------- dvwa-db container -----------------+ |
  |  | MariaDB 10.11, data in the dvwa-db-data volume           | |
  |  +----------------------------------------------------------+ |
  |                                                               |
  |   side path, baselines only:                                  |
  |   curl http://localhost:8081 --> dvwa:80   (bypasses the WAF) |
  +---------------------------------------------------------------+
```

Two entry points exist on purpose:

| Entry point | Reaches | Use |
| --- | --- | --- |
| `http://localhost:8080` | `waf` -> `dvwa` | every attack and benign request in the matrix |
| `http://localhost:8081` | `dvwa` directly | baseline only, to show the application behaviour without the WAF |

The `8081` path is what makes the report honest: an attack that returns `200` on
`8080` and `200` on `8081` was not blocked, it was simply not detected.

## Components

### waf

Image `owasp/modsecurity-crs:4.31.0-nginx-alpine-202612140612`. It contains nginx as
the reverse proxy, the ModSecurity v3 connector for nginx, ModSecurity v3.0.x itself,
and CRS 4.31.0 installed under `/etc/modsecurity.d/owasp-crs/`. The container listens
on `8080` and proxies to `BACKEND=http://dvwa:80`.

All tuning is done with environment variables, because the image entrypoint rewrites
the ModSecurity and CRS directives from them at start time. Nothing in this repo edits
the image contents directly.

| Variable | Rewrites | Values |
| --- | --- | --- |
| `WAF_ENGINE` | `SecRuleEngine` in `modsecurity.conf` | `Off`, `DetectionOnly`, `On` |
| `BLOCKING_PARANOIA` | blocking paranoia level | 1 to 4 |
| `DETECTION_PARANOIA` | detection paranoia level | 1 to 4 |
| `ANOMALY_INBOUND` | inbound anomaly threshold | default 5 |
| `ANOMALY_OUTBOUND` | outbound anomaly threshold | default 4 |
| `REPORTING_LEVEL` | CRS reporting level | default 2 |
| `AUDIT_ENGINE` | `SecAuditEngine` | `On`, `RelevantOnly`, `Off` |
| `AUDIT_LOG_PARTS` | `SecAuditLogParts` | `ABCFHZ` |

`docker-compose.yml` renames `WAF_ENGINE` to `MODSEC_RULE_ENGINE` because that is the
name the image entrypoint reads, and it also maps `AUDIT_ENGINE` and `AUDIT_LOG_PARTS` to
`MODSEC_AUDIT_ENGINE` and `MODSEC_AUDIT_LOG_PARTS`. The `.env` names are the ones the
operator sets; the `MODSEC_` names are the ones visible inside the container.

`PARANOIA` is also set to the same value as `BLOCKING_PARANOIA` in `docker-compose.yml`,
because CRS 3 rule code still reads the legacy name and the image may ship both.

### dvwa

Image `ghcr.io/digininja/dvwa:latest`. Apache and PHP serving DVWA, configured with
`DB_SERVER=dvwa-db` and `DEFAULT_SECURITY_LEVEL=low`. The low level is forced so that
the payload matrix is the only thing between the attacker and the data. The health
check opens a TCP connection to port 80 with the PHP CLI, so no extra tooling is needed
in the image.

### dvwa-db

Image `mariadb:10.11`. Holds the DVWA schema in the named volume `dvwa-db-data`.
The health check uses `healthcheck.sh --connect --innodb_initialized`, which is why
`dvwa` starts only after the database accepts connections.

### tooling

`tools/wafctl.py` is the operator interface: `up`, `down`, `reset`, `status`, `logs`,
`setup`, `init`, `attack`, `fp`, `bench`, `evidence`, `selftest`. Helpers live in
`tools/wafkit/` (`config`, `dockerctl`, `dvwa`, `payloads`, `audit`, `bench`,
`evidence`). The `Makefile` wraps the same commands. The tooling does not start its own
containers; it shells out to `docker compose` with the requested engine and paranoia
level, so the state under test is always visible in `docker compose config`.

## ModSecurity processing phases

ModSecurity evaluates rules in five phases. CRS hooks into each of them by file name.

| Phase | Inspects | CRS hook point | Notes |
| --- | --- | --- | --- |
| 1 | request headers, URI, method, arguments in the query string | 901, 905, 911, 913, 920, 921, 930, 931, 941, 942, 943 | cheap, runs before the body is read |
| 2 | request body: form fields, JSON, multipart, cookies | 930, 931, 932, 933, 941, 942, 943, then 949 | most attack payloads in this lab are POST bodies, so phase 2 does the work |
| 3 | response headers | 950 to 956 | data leak, error disclosure |
| 4 | response body | 950 to 956, then 959 | needs `SecResponseBodyAccess`, off by default in the image |
| 5 | nothing, logging only | 980, 999 | final score correlation and the audit log trailer |

Phase 2 only sees a body if ModSecurity is allowed to read it. The image config keeps
request body access on with a size limit; a body larger than the limit is not inspected
and this is one of the documented gaps in `docs/limitations.md`.

## Anomaly scoring

CRS rules are mostly non-disruptive. A rule that matches does not deny the request by
itself, it adds points to a transaction score. The score is kept per paranoia level and
then summed into `TX:INBOUND_ANOMALY_SCORE` and `TX:OUTBOUND_ANOMALY_SCORE`.

Points come from the rule severity:

| Severity | Points |
| --- | --- |
| CRITICAL | 5 |
| ERROR | 4 |
| WARNING | 3 |
| NOTICE | 2 |

At the default `ANOMALY_INBOUND=5`, one CRITICAL match is enough to block. This is why
the default configuration in this lab is aggressive, and why the false positive work in
`make fp` matters.

Rule sets used in this lab:

| Set | File prefix | Covers | Phase |
| --- | --- | --- | --- |
| Protocol enforcement | 920 | content type, content length, host header, accept header, user agent | 1 |
| Local file inclusion | 930 | path traversal, `/etc/passwd`, wrapper prefixes | 1, 2 |
| Remote file inclusion | 931 | remote URLs in parameters | 1, 2 |
| Remote command execution | 932 | shell metacharacters, command substitution | 2 |
| PHP injection | 933 | `php://` wrappers, `eval`, dangerous functions | 2 |
| Cross site scripting | 941 | script tags, event handlers, `javascript:` | 1, 2 |
| SQL injection | 942 | comment sequences, boolean logic, `union select`, time based | 1, 2 |
| Session fixation | 943 | session identifiers in URLs and cookies | 1, 2 |
| Scoring | 949 | inbound blocking evaluation | 2 |

The four attack categories in `tools/wafkit/payloads.py` (sqli, xss, lfi, rce) map to
942, 941, 930, and 932 respectively. 920, 931, 933 and 943 are active as well, so a
payload can be caught by a neighbouring set. That is expected and is why the results
table records matched rule ids rather than a single rule per payload.

## Why blocking happens at 949110 and 980170

The scoring rules only increment counters. Two evaluation rules turn the counters into
a decision:

| Rule | Direction | Phase | Action |
| --- | --- | --- | --- |
| 949110 | inbound | 2 | if `TX:INBOUND_ANOMALY_SCORE` >= `ANOMALY_INBOUND`, deny with status 403 |
| 980170 | outbound / correlation | 5 | if `TX:OUTBOUND_ANOMALY_SCORE` >= `ANOMALY_OUTBOUND`, deny; also records both final scores |

Consequences worth knowing before reading the logs:

- A blocked request stops in phase 2. Phase 3, 4 and 5 rules never run for it, so the
  audit log has no response body and no outbound score.
- The 403 is produced by the evaluation rule, not by the individual signature rule.
  Searching the log for `949110` tells you the request was blocked, searching for
  `942100` tells you which signature fired.
- Because 980170 runs in phase 5, a request that is allowed but scored still produces a
  log entry with a non-zero score. That is the interesting case for tuning: a score of
  4 is one point away from a false positive at `ANOMALY_INBOUND=5`.
- The default action in CRS is `pass` with logging. Only the evaluation rules deny, so
  changing `WAF_ENGINE` to `DetectionOnly` leaves all signatures running and only
  removes the deny.

## Engine states

| `WAF_ENGINE` | Rules evaluated | Requests blocked | Purpose |
| --- | --- | --- | --- |
| `Off` | no | no | baseline: what the application does with no WAF in the path |
| `DetectionOnly` | yes | no | visibility: which rules would fire, with no user impact |
| `On` | yes | yes, when the score crosses the threshold | protection, and the state the report recommends |

The matrix runs every payload in all three states. `Off` proves the payload is actually
dangerous, `DetectionOnly` proves the rule coverage, `On` proves the block. Reporting
only the `On` column would hide both false negatives and false positives.

`Off` also means no audit log entries for rule matches, because nothing is evaluated.
An empty audit log in `Off` mode is correct behaviour, not a fault.

## Rule file order and the three mounts

Only three files are mounted into `/etc/modsecurity.d/owasp-crs/rules/`. Everything
else comes from the pinned image.

| Mounted file | Position in rule order | Phase | Purpose |
| --- | --- | --- | --- |
| `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` | before CRS request rules | 1, 2 | lab specific exclusions, allowlists, and any score adjustment that must happen before 949110 |
| `REQUEST-990-LAB-CUSTOM-RULES.conf` | after 949110, before the response rules | 2 | hand written rules, ids from 1000001 up, for example blocking probes for `/.git/` and `.env` |
| `RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf` | last | 4, 5 | exclusions for response side rules |

Load order is lexical, so `900` < `949` < `990` < `999`. Two practical rules follow:

1. A rule in `990` runs after the inbound evaluation. It must use a direct disruptive
   action such as `deny,status:403`; incrementing the score there is too late to be
   counted by 949110.
2. A rule that needs to contribute to the anomaly score before the decision belongs in
   `900`, or the score must be added explicitly in the custom rule.

`REQUEST-900` and `RESPONSE-999` exist in the image and are replaced by the bind
mounts. `REQUEST-990` is a new file; the image includes `rules/*.conf`, so a new file
with a name in the right range is picked up without touching the image.

The custom rules are intentionally few. A rule set that grows without a written reason
per rule becomes unmaintainable, and every added rule is a new false positive source.

## Audit log design

The audit log is JSON, written to stdout, so the container log is the evidence source:

```sh
docker compose logs waf
docker compose logs waf | grep -F '"ruleId":"949110"'
```

`AUDIT_ENGINE=On` logs every transaction, not only the blocked ones, because a false
negative is defined by a transaction that was allowed. `AUDIT_LOG_PARTS=ABCFHZ` selects:

| Part | Content | Why it is on |
| --- | --- | --- |
| A | audit log header, timestamp, transaction id | correlation with the request |
| B | request headers | user agent, content type, cookies |
| C | request body | the payload for POST based attacks, this is the reason `C` was added |
| F | response headers | status code, whether a redirect or a block |
| H | trailer, final scores and action | the anomaly score and the decision |
| Z | final boundary | required terminator |

Parts `E` and `K` (response bodies) are deliberately off. They would add volume and
would copy application output, including anything sensitive, into the log.

The audit record is the only place where the score and the matched rule ids appear
together. `tools/wafkit/audit.py` parses those records and produces the per payload
rows in `docs/results.md`. The log lives in the Docker json-file driver, so retention is
whatever the driver keeps and `docker compose down` does not delete it, but
`make clean` and log rotation do. See `docs/limitations.md`.

## Why these image tags

`owasp/modsecurity-crs:4.31.0-nginx-alpine-202612140612` is pinned to a dated tag. The
tag encodes the CRS version (4.31.0), the connector (nginx), the base image (alpine) and
the build date. The upstream project also publishes moving tags such as `latest` and
`4`, and those change content without a version change, which would make two runs of
`make evidence` incomparable. The dated tag is the reproducibility unit for this lab:
the rule set, the connector and the ModSecurity version are the same on every machine
that runs the compose file.

Residual risks, stated so they are not discovered later:

- The tag is not a digest. Upstream could in principle rebuild the same tag. Recording
  the digest with `docker image inspect --format '{{index .RepoDigests 0}}'` in
  `docs/results.md` closes that gap for a specific run.
- `dvwa` is on `latest` on purpose: it is the target application, not part of the
  control under test, and pinning it would hide upstream changes to the application.
  The digest of the DVWA image used for a measurement must be recorded next to the
  results.
- `mariadb:10.11` is pinned to a minor line, not to a patch version, because the schema
  does not depend on the patch level.

`CRS_TAG`, `DVWA_TAG` and `MARIADB_TAG` in `.env` override the defaults. A tag bump is a
deliberate change with a new evidence run, not an incidental one.
