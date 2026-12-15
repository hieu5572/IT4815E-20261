# Evidence checklist

Run this once the stack is up. Each row is one artefact the report and the video
need. Save screenshots in `docs/images/` with the name in the last column.

| # | What to show | Command or action | File |
|---|---|---|---|
| 1 | Baseline: attacks work without the WAF | `make up ENGINE=Off`, `make init`, `python tools/wafctl.py attack --save` | `s0-attack-table.png` |
| 2 | Baseline: data leak in the browser | open `http://localhost:8080/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit` | `s0-sqli-browser.png` |
| 3 | Detection only: same payload passes, log records it | `make up ENGINE=DetectionOnly`, `make init`, `python tools/wafctl.py attack --category sqli`, then `python tools/wafctl.py logs --tail 120` | `s1-audit-json.png` |
| 4 | Blocking: 403 and the rule id | `make up ENGINE=On`, `make init`, same URL as row 2 | `s2-403.png` |
| 5 | Blocking: audit entry for the block | `python tools/wafctl.py logs --tail 120` | `s2-audit-json.png` |
| 6 | All four categories blocked | `python tools/wafctl.py attack` | `s2-attack-table.png` |
| 7 | False positives on the benign set | `make fp` | `fp-table.png` |
| 8 | Custom rules fire | `curl -i http://localhost:8080/.git/config` | `custom-rule-403.png` |
| 9 | Latency and throughput | `make bench`, or the bench table from `make evidence` | `bench-table.png` |
| 10 | Full comparison | `make evidence` | `docs/results.md` |
| 11 | Reproducibility | `docker compose config --quiet`, `git log --oneline` | `compose-config.png` |
| 12 | TCVN mapping proof | screenshots of `docker-compose.yml`, the three rule files, and one audit entry | `tcvn-*.png` |

Notes

- Screenshot tool on Windows: `Win+Shift+S`.
- The audit log is JSON on stdout, one object per transaction. `logs --tail` is
  enough for the report, `make evidence` stores the full run in `evidence/`.
- `evidence/` and `docs/images/` are for local use. Only `docs/images/` is
  committed, and only the few screenshots the report really cites.
