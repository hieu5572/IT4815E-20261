# Limitations

This lab is a course project, not a production deployment. The list below is what the
report is expected to admit, and each item is written so it can be challenged in a
review rather than hidden.

## The WAF is a compensating control, not a fix

A web application firewall sits in front of the application and rejects requests that
look like attacks. It does not change the SQL query in DVWA, it does not escape the
output, and it does not remove the vulnerable endpoint. If the WAF is removed, misplaced,
or switched to `DetectionOnly`, the application is exactly as exploitable as before.

In a real environment the correct order is: fix the code, then add the WAF as a second
layer while old code is still in service. This lab uses DVWA on purpose, so the
application layer is unfixable by design and the WAF is the only control. That makes the
demonstration clean and makes the architecture unsuitable as a template for a real
deployment.

## False positives versus paranoia level

The anomaly threshold and the paranoia level are in direct tension.

- At `ANOMALY_INBOUND=5` and blocking paranoia level 1, a single CRITICAL match blocks
  the request. Coverage is narrow and false positives are few.
- Raising the blocking level to 2 or 3 adds signatures, which catches more of the
  obfuscated payloads and also flags more legitimate input. A parameter that carries a
  path, a code sample, an HTML fragment, or a sentence with an apostrophe and a SQL
  keyword can cross the threshold.

There is no universally correct setting. The honest output of this project is the pair of
numbers: false positives at PL1 and at PL2, measured with the six benign requests in
`tools/wafkit/payloads.py`. Six benign requests is a small sample. It is enough to show
the direction of the trade off, not enough to estimate a false positive rate for a real
application, which would need a real traffic corpus.

## What the first run in the lab showed

Measured on 2026-12-15 on the lab host, blocking paranoia level 1, anomaly threshold 5:

- 12 of 12 attack payloads were blocked in the `On` state, 11 of 12 payloads had a visible
  impact in `Off` and `DetectionOnly`, and 0 of 6 benign requests were blocked in any state.
  The same 6 benign requests were also passed at paranoia level 2.
- The rule ids that fired are not the textbook examples. `942100` matched every SQL payload,
  the rest of the score came from CRS 4.31 rules such as `942190`, `942270` and `942360`.
  The per payload list in `docs/results.md` comes from the audit log, not from expectations.
- A manual probe found a false negative. `127.0.0.1 | id` reached the application at both
  paranoia level 1 and level 2, while `127.0.0.1 | whoami` was blocked at level 1 and
  `127.0.0.1 && id` was only blocked at level 2. Coverage depends on the command list inside
  the rule set, not on the shell operator alone. This is the clearest argument that the WAF
  does not replace input validation.
- The latency run shows p99 close to 2 s in all three states while p95 stays under 50 ms.
  That is one slow request per run, present with and without the WAF, most likely connection
  setup on the Windows host. p95 is the number to compare.

## Encoding, parsing and body gaps

CRS inspects what ModSecurity has been able to decode. Everything it cannot decode is
invisible to it.

- **Double and unusual encoding.** Some payloads survive because the target decodes them
  after ModSecurity has seen a different representation. The payload matrix includes a
  small number of encoded variants; it is not an exhaustive study.
- **Content types outside the normals.** Form bodies (`application/x-www-form-urlencoded`
  and `multipart/form-data`) and JSON are handled. A body declared with a content type
  the parser does not treat as parsable, or a body sent without the matching header, may
  not be inspected.
- **JSON handling.** JSON is inspected but the set of parsed fields depends on the CRS
  version and on the request being well formed. A nested structure, an unusual charset,
  or a duplicate key can change what the rule sees.
- **Body size limits.** A request body above the configured limit is not read in full,
  so its tail is not inspected. The lab keeps the image default and does not tune it.
- **Compressed and chunked bodies.** Behaviour depends on the connector. It is not
  covered by the matrix and no claim is made about it.
- **Uploads.** File upload content is not inspected by the rules enabled here.

## Business logic and authenticated abuse

The WAF has no model of the application. The following are outside its reach:

- A logged in user performing actions they are authorised to perform, but for the wrong
  reason: a legitimate endpoint called in the wrong order, a price parameter edited
  within the allowed type, an identifier incremented to reach another user's record.
- Brute force of the DVWA login, credential stuffing, session replay. Some session rules
  (943) exist, but the lab does not test authentication abuse.
- Data exfiltration through responses the application is entitled to send. Response body
  inspection is off in this stack, and even when on, it does not know which data the
  user should have seen.

DVWA is forced to `low` security, so the application has no authorisation checks worth
attacking. The lab therefore cannot demonstrate this class of failure at all, only state
that the WAF does not cover it.

## Timings measured on a laptop are not production data

`make bench` measures latency and throughput of the whole stack on one machine, with the
client, the WAF, the application and the database sharing CPU, memory and disk. The
numbers that come out are useful for one purpose: comparing the three engine states on
the same machine in the same session.

They are not usable as capacity planning input, because:

- the client competes with the server for CPU, which distorts latency at higher
  concurrency;
- Docker Desktop on Windows and macOS adds a virtual machine boundary that a Linux
  server does not have;
- the result depends on how much time the stack spends in DVWA and MariaDB, not only in
  the WAF;
- a laptop CPU throttles, and the measurement window is short.

The report must therefore present the comparison as relative (Off versus DetectionOnly
versus On on this host) and label the absolute figures as host specific. The host
specification belongs in `docs/results.md` next to the numbers.

## Single node, no high availability

One WAF container, one application container, one database container. There is no
replica, no load balancer, no health based failover and no shared state. Consequences:

- the WAF is a single point of failure. If it stops, the site is down. This is the
  opposite of the usual "WAF protects availability" argument, and it is a real cost of
  putting one in the path.
- `restart: unless-stopped` restarts a crashed container, it does not fail over.
- the audit log is local to the node. If the node is lost, the log is lost with it.
- no rate limiting or connection draining is configured at the edge.

## The audit log on stdout is not a durable store

The audit log goes to stdout and is collected by the Docker json-file driver. That means:

- retention is whatever the driver keeps. There is no rotation policy, no archive, no
  off host copy, and no defined retention period. A compliance requirement for a
  retention window cannot be met with this setup.
- `make clean` and `docker compose down --volumes` do not delete the log, but log
  rotation and a recreated container can. Evidence must be exported, not read later from
  the running container.
- there is no integrity protection. Anyone with access to the Docker daemon can read and
  edit the log file.
- there is no alerting on top of it. Detection is a `grep` away, response is manual.

The correct production shape is a collector (for example a log shipper) forwarding to a
central store with retention and access control. That is out of scope here and is listed
in the next steps.

## Coraza was studied, not deployed

Coraza is the Go implementation of the ModSecurity engine and it embeds well in Go
services. It was evaluated on paper as an alternative to ModSecurity v3 plus nginx:

- it would remove the nginx connector from the path and the C extension from the stack;
- it would allow the WAF to be embedded in an application, which fits a service written
  in Go;
- it is not a drop in replacement for every ModSecurity feature, and the CRS coverage
  differs in the details.

It was not deployed because of the time box. Getting Coraza running with CRS, wiring the
same audit output and rerunning the full matrix would have consumed the remaining
schedule, and a second engine with a half finished evidence pipeline would have weakened
the report rather than strengthened it. The comparison in the report is therefore a
reasoned one, not a measured one, and it is labelled as such.

## What we would do next

In rough order of value for effort:

1. **Add a real traffic corpus for false positive work.** The six benign requests should
   be replaced or supplemented by recorded legitimate traffic, so the false positive
   number means something.
2. **Exercise the update path.** Bump the CRS tag once, rerun `make evidence`, and show
   the diff in results plus the unit tests still passing. That turns the documented
   process into a tested one.
3. **Ship the audit log off the node.** A collector plus a central store with retention,
   then a small alerting rule on a high score, which closes the monitoring gap in the
   TCVN mapping.
4. **Broaden the bypass study.** A larger encoded and obfuscated payload set, and an
   explicit test of JSON and multipart edge cases, so the gaps above become measured
   rather than assumed.
5. **Try Coraza behind the same harness.** Same payloads, same audit schema, same bench,
   so the two engines can be compared with numbers instead of arguments.
6. **Two WAF instances behind a load balancer.** Enough to show the availability story
   and to measure what a shared configuration costs.
