# TCVN 11930:2017 mapping, level 2 to 3

TCVN 11930:2017, "Công nghệ thông tin - Các kỹ thuật an toàn - Yêu cầu cơ bản về an toàn hệ thống
thông tin theo cấp độ", sets basic security requirements for an information system according to its
security level. Level 2 is clause 6 (6.1 management, 6.2 technical) and level 3 is clause 7
(7.1 management, 7.2 technical).

This table maps the lab to the control areas a WAF touches. It is a self-assessment, not a
certification.

## How to read this table

- **Clause numbers come from the group's copy of TCVN 11930:2017.** Level 2 is clause 6 and level 3
  is clause 7. A notation such as `(d)` or `(a, c)` means item d, or items a and c, of that clause.
- **The requirement column is a short English paraphrase.** The Vietnamese wording in the standard
  prevails; the paraphrase is there to make the table readable.
- **Level 2 and level 3 are not the same requirement set.** Where a requirement only exists at level
  3, the paraphrase says so.
- **Evidence must be real.** A screenshot of a `403`, an audit log extract with the rule id, or a
  command output. A description of what the configuration would do is not evidence.
- **Scope.** Clauses about organisation and people (policy, staffing, awareness, drills) and levels 4
  and 5 are outside this lab.

## Mapping

| Control area | Clause | What the standard asks for (paraphrase) | How this lab implements it | Evidence to attach | Status |
| --- | --- | --- | --- | --- | --- |
| Input validation and web attack prevention | 6.2.3.4; 7.2.3.6 | Level 2, 6.2.3.4: validate the input data before processing. Level 3, 7.2.3.6: validate input and output, protect the application against SQL injection, OS command injection, RFI, LFI, XPath injection, XSS and CSRF, and control application errors and error messages | OWASP CRS 4.31.0 in front of DVWA: 942 for SQL injection, 941 for XSS, 930 and 931 for file inclusion, 932 and 933 for command and PHP injection. Blocking is by anomaly score, `ANOMALY_INBOUND=5`, blocking paranoia level raised from 1 to 2 during tuning. The `On` column of the attack matrix is the control in action | `docs/results.md` attack matrix, `On` state; screenshot of the `403`; audit log extract showing `949110` plus the signature rule id | Implemented as a compensating control, see `docs/limitations.md` |
| Security logging and retention | 6.2.1.4; 6.2.2.3; 6.2.3.3; 7.2.1.4; 7.2.2.3; 7.2.3.3 | Logs must cover connection time, network information (IP address, port), the action taken on the connection (allow, block), login events, errors and configuration changes. Time must be synchronised with a time server. Keep logs at least 1 month at level 2 and 3 months at level 3, stored and managed centrally at level 3 | `AUDIT_ENGINE=On` logs every transaction, `AUDIT_LOG_PARTS=ABCFHZ` includes the request body, JSON format, written to stdout and collected by `docker compose logs`. Records carry timestamp, transaction id, matched rule ids, anomaly scores and the action taken | `docker compose logs waf` extract for one blocked payload; the same extract parsed into a table by `tools/wafkit/audit.py`; the configured values from `docker compose config` | Partial: retention is whatever the Docker log driver keeps, there is no archive and no defined retention period |
| Monitoring and alerting | 6.1.5.4 (d); 7.1.5.6; 7.1.5.8 (d) | Level 2, 6.1.5.4 (d): monitor, detect and warn about security incidents. Level 3, 7.1.5.6 and 7.1.5.8 (d): operate a monitoring system, send logs from the monitored components to it, follow up and alert on detected incidents | Detection exists: the audit log records the score and the matched rules, and `make status` shows the stack state. There is no alerting component. Alerts would require a collector and a rule set on top of the log | Audit log lines with a non-zero score in `DetectionOnly`; a written procedure describing how an operator would notice a block today (`grep` on the log) | Gap: detection yes, alerting no |
| Configuration management and reproducibility | 6.1.4.1; 6.1.5.1 (b, c); 7.1.4.1; 7.1.5.1 (c, d) | Keep design documentation and a security plan (6.1.4.1, 7.1.4.1). Control access to and management of system configuration, and update and back up configuration files (6.1.5.1 b, c; 7.1.5.1 c). Level 3: harden the configuration before putting the system into operation (7.1.5.1 d) | Everything is in Git: `docker-compose.yml`, `.env.example`, the three mounted rule files. The WAF image is pinned to a dated tag, so the rule set is fixed. A clean machine reproduces the same stack with `git clone`, `cp .env.example .env`, `make up`, `make init` | `git log` and the release tag; `docker compose config` output; `docker image inspect` digest for the WAF image; a rebuild from an empty directory | Implemented, with the caveat that `.env` itself is not committed and the DVWA image is on `latest` |
| Access control on the management surface | 6.2.1.6 (c); 6.2.3.2 (a, c); 7.2.1.7 (a, c, đ); 7.2.3.2 (c) | Allow management connections only from restricted network addresses, use secure connections for remote administration, and authenticate the administrator. Level 3: separate administrative privileges between accounts (7.2.1.7 a, c, đ) | All published ports are bound to `127.0.0.1`, so the stack is not reachable from the LAN. The WAF management surface is the container itself, reachable only through the local Docker daemon. DVWA credentials are lab only and documented as such | `docker-compose.yml` port bindings; `docker compose ps` output showing `127.0.0.1:8080` and `127.0.0.1:8081`; a connection attempt from another host that fails | Implemented for the lab. Not a model for production, where the management plane needs authentication and network segmentation |
| Patch and rule update process | 6.1.5.1 (b); 6.2.1.5 (b); 6.2.2.4 (d); 7.1.5.7; 7.2.1.5 (b); 7.2.2.4 (d, đ) | Update intrusion detection signatures periodically (6.2.1.5 b; 7.2.1.5 b). Have a plan to patch and remediate vulnerabilities in the operating system and system services (6.2.2.4 d; 7.2.2.4 d). Level 3: manage vulnerabilities (7.1.5.7) and remediate them before putting servers into use (7.2.2.4 đ) | The CRS version is visible in the image tag and in the container, the update path is a deliberate tag bump in `.env` followed by a new `make evidence` run, and the unit tests plus `selftest` catch a broken configuration after an update | The tag history in Git; `docker compose exec waf` output showing the CRS version; the diff of `docs/results.md` before and after an update | Process defined, not yet exercised on a schedule |
| Backup and recovery of the lab | 6.1.5.1 (b); 6.1.5.3; 6.2.4.2; 7.1.5.3; 7.2.4.3 | Back up configuration files, operating system backups and databases, and keep a restore procedure for after an incident (6.1.5.3; 7.1.5.3). Level 3: classify the backed up data and keep backups on independent storage (7.2.4.3 b, c) | The configuration is recoverable from Git. The database is disposable by design and is rebuilt by `make init`. Recovery was tested as "clone into an empty directory and start", not as a restore of a database backup | The rebuild transcript on a clean machine; `git clone` plus `make up` plus `make init` output; note that no database backup exists because the data is generated | Partial: configuration recovery yes, data backup no |

## How to use this table

1. Attach evidence that a reviewer can open without running anything: a log extract, a screenshot, or a
   command output with the date visible.
2. Keep the `Status` column honest. Where the status is `Gap` or `Partial`, keep it that way. A mapping
   table that claims full coverage of a control area with no alerting component is the first thing a
   reviewer will challenge.
3. Regenerate results with `make evidence` first, then update the evidence column with the real run.
4. Do not edit clause numbers without checking the standard again. If a requirement changes level
   between clauses 6 and 7, say so in the paraphrase.

## What this table does not claim

The lab implements a web application firewall and its evidence pipeline. It does not implement a full
information security management system, and the seven rows above are only the control areas that a
WAF touches. Clause numbers and paraphrases must be checked against the official TCVN 11930:2017 text
before submission; the Vietnamese wording prevails.
