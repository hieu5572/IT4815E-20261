# TCVN 11930:2017 mapping, level 2 to 3

This table maps the lab to the control areas of TCVN 11930:2017 that the project claims
to address. It is a framework, not a finished compliance statement.

## Read this before filling the table

- **Clause numbers are not included here on purpose.** They must be copied from the
  official TCVN 11930:2017 text the group holds. Every cell in the `Clause` column is a
  placeholder of the form `<dieu-khoan>` and must be replaced, for example
  `<dieu-khoan-1>`, `<dieu-khoan-2>`. Do not guess a number and do not copy one from a
  secondary source such as a blog or a slide deck.
- **The "what the standard asks for" column is a paraphrase**, written to make the
  mapping readable. It is not a quotation. Before submission, compare each paraphrase
  with the official wording and correct it if it drifts.
- **Level 2 and level 3 are not the same requirement set.** Where a control area is
  only required at level 3, say so in the `Status` column instead of implying the lab
  meets both levels.
- **Evidence must be real.** A screenshot of a `403`, an audit log extract with the rule
  id, or a command output. A description of what the configuration would do is not
  evidence.

## Mapping

| Control area | What the standard asks for (paraphrase) | How this lab implements it | Evidence to attach | Clause | Status |
| --- | --- | --- | --- | --- | --- |
| Input validation and web attack prevention | Web facing applications must validate input and resist injection of code or commands, including SQL injection, cross site scripting, file inclusion and command injection | OWASP CRS 4.31.0 in front of DVWA: 942 for SQL injection, 941 for XSS, 930 and 931 for file inclusion, 932 and 933 for command and PHP injection. Blocking is by anomaly score, `ANOMALY_INBOUND=5`, blocking paranoia level raised from 1 to 2 during tuning. The `On` column of the attack matrix is the control in action | `docs/results.md` attack matrix, `On` state; screenshot of the `403`; audit log extract showing `949110` plus the signature rule id | `<dieu-khoan>` | Implemented as a compensating control, see `docs/limitations.md` |
| Security logging and retention | Security relevant events must be logged, the log must identify what happened and when, and it must be kept for a defined period | `AUDIT_ENGINE=On` logs every transaction, `AUDIT_LOG_PARTS=ABCFHZ` includes the request body, JSON format, written to stdout and collected by `docker compose logs`. Records carry timestamp, transaction id, matched rule ids, anomaly scores and the action taken | `docker compose logs waf` extract for one blocked payload; the same extract parsed into a table by `tools/wafkit/audit.py`; the configured values from `docker compose config` | `<dieu-khoan>` | Partial: retention is whatever the Docker log driver keeps, there is no archive and no defined retention period |
| Monitoring and alerting | Attacks and security events must be detected and someone must be alerted within a defined time | Detection exists: the audit log records the score and the matched rules, and `make status` shows the stack state. There is no alerting component. Alerts would require a collector and a rule set on top of the log | Audit log lines with a non-zero score in `DetectionOnly`; a written procedure describing how an operator would notice a block today (`grep` on the log) | `<dieu-khoan>` | Gap: detection yes, alerting no |
| Configuration management and reproducibility | Security configuration must be controlled, documented and reproducible | Everything is in Git: `docker-compose.yml`, `.env.example`, the three mounted rule files. The WAF image is pinned to a dated tag, so the rule set is fixed. A clean machine reproduces the same stack with `git clone`, `cp .env.example .env`, `make up`, `make init` | `git log` and the release tag; `docker compose config` output; `docker image inspect` digest for the WAF image; a rebuild from an empty directory | `<dieu-khoan>` | Implemented, with the caveat that `.env` itself is not committed and the DVWA image is on `latest` |
| Access control on the management surface | Administrative interfaces must be restricted to authorised users and not exposed to untrusted networks | All published ports are bound to `127.0.0.1`, so the stack is not reachable from the LAN. The WAF management surface is the container itself, reachable only through the local Docker daemon. DVWA credentials are lab only and documented as such | `docker-compose.yml` port bindings; `docker compose ps` output showing `127.0.0.1:8080` and `127.0.0.1:8081`; a connection attempt from another host that fails | `<dieu-khoan>` | Implemented for the lab. Not a model for production, where the management plane needs authentication and network segmentation |
| Patch and rule update process | Software and rule sets must be updated on a defined schedule and the applied version must be known | The CRS version is visible in the image tag and in the container, the update path is a deliberate tag bump in `.env` followed by a new `make evidence` run, and the unit tests plus `selftest` catch a broken configuration after an update | The tag history in Git; `docker compose exec waf` output showing the CRS version; the diff of `docs/results.md` before and after an update | `<dieu-khoan>` | Process defined, not yet exercised on a schedule |
| Backup and recovery of the lab | Configuration and data must be recoverable after loss, with a tested recovery | The configuration is recoverable from Git. The database is disposable by design and is rebuilt by `make init`. Recovery was tested as "clone into an empty directory and start", not as a restore of a database backup | The rebuild transcript on a clean machine; `git clone` plus `make up` plus `make init` output; note that no database backup exists because the data is generated | `<dieu-khoan>` | Partial: configuration recovery yes, data backup no |

## How to fill this table

1. Open the official TCVN 11930:2017 text and find the clause that corresponds to each
   control area. Read the requirement, not only the heading.
2. Replace `<dieu-khoan>` with the clause number, in the same notation the standard
   uses.
3. Correct the paraphrase in column two so it matches the official wording.
4. Check whether the clause applies at level 2, at level 3, or at both, and put that in
   the `Status` column.
5. Attach evidence that a reviewer can open without running anything: a log extract, a
   screenshot, a command output with the date visible.
6. Where the status is `Gap` or `Partial`, keep it that way. A mapping table that claims
   full coverage of a control area with no alerting component is the first thing a
   reviewer will challenge.

## What this table does not claim

The lab implements a web application firewall and its evidence pipeline. It does not
implement a full information security management system, and the seven rows above are
only the control areas that a WAF touches. Clause numbers, level applicability, and the
official wording are the group's responsibility.
