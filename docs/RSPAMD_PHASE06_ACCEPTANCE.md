# Prompt 06 — MIME/CID 100-MiB performance and integrity acceptance

Date: 2026-12-12  
Branch: dev ONLY; no beta/main promotion or Mailcow/WAL-TEST-01 deployment.  
Source under test: 96ad6c2078ae9a47b0255767959266f82bf91d3b  
GitHub Actions evidence: https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/49033747871

## Summary and gate

**PASSED: isolated Lua synthetic MIME/CID logic, byte integrity and resource-bounded
execution. NOT YET CERTIFIED: native Rspamd 4.2.3, real Mailcow SMTP, concurrency
10 with materialized 100-MiB messages, final-recipient DKIM or production
capacity.** A green advisory CI is NOT approval to increase live limits.

The 50-MiB input/output default remains in effect. Larger messages require
explicit max_message_size_mib/max_output_size_mib options introduced in
Prompt 05, with a staged example of 100/120 MiB. Runtime defaults, parser
guards, 256-part cap, CID asset count/size caps, authentication and domain
failure policies are unchanged by this prompt.

## 1. Evidence executed on dev

| Class | Input MIME sizes | Concurrency | Result | What it establishes |
|---|---|---|---|---|
| Virtual CID | 50, 75, 95, 100 MiB | 1, 5, 10 | PASS | Native-like length checking, unchanged userdata identity, reject over limit without materializing |
| Virtual multipart | 50, 75, 95, 100 MiB | 1, 5, 10 | PASS | Header-framing and byte-budget logic using virtual source-owned views |
| Materialized CID | 50, 75, 95, 100 MiB | 1; plus 5 at 50 | PASS | Lua 5.1 process memory/CPU with synthetic MIME bytes |
| Materialized multipart | 50, 75, 95, 100 MiB | 1; plus 5 at 50 | PASS | Output byte budgets with actual synthetic encoded attachment bytes |
| Materialized multipart + CID | 50, 75, 95, 100 MiB | 1; plus 5 at 50 | PASS | Combined adapter module path under process address-space caps |
| SHA-256 integrity | 1, 25, 50, 75, 95, 100 MiB | 1 | PASS | Encoded AND decoded SHA-256 of unchanged attachment, CID framing, two signable text leaves |
| Python email MIME parser | 1, 25 MiB | 1 | PASS | Parsed nested MIME tree, attachment part, managed image and text signatures |

- All **24 virtual matrix cells** executed with two repetitions, totalling
  **256** synthetic worker executions; **zero skipped**.
- From the **36 materialized matrix cells**, **15 executed and passed**, **21
  explicitly SKIPPED** by the configurable memory-prediction guard. The
  actually executed combinations comprised 27 physical worker processes
  (50 MiB at 1 and 5 workers; 75/95/100 MiB at 1 worker for each of three
  adapter modes). Skips are **not passes**.
- All **six materialized SHA-256 cases passed**, with source and rewritten
  attachment encoded/decoded digests identical. This test generates entirely
  synthetic fixtures and deletes EML files after checking. CI artifacts
  contain only measurements/hashes, not mail content.
- Hashing of attachment data and MIME boundary/section verification use a
  streaming scan for 50-100 MiB. Only 1 and 25 MiB use Python's full
  in-memory email parser.
- The synthetic Lua-5.1 measurement invokes adapter modules with mocked
  Rspamd task objects; its RSS includes fixture allocations. There is NO
  native task memory pool, rspamd worker process, Postfix submission, DKIM
  signature or real end-to-end network hop in this suite.

### Example physical single-process resource measurements

The numbers below are **individual process peak RSS**, not Rspamd production
RAM requirements. Modes share most of their synthetic base fixture memory.

| Synthetic encoded MIME size | MIME+CID process RSS peak |
|---|---:|
| 50 MiB | 235.2 MiB |
| 75 MiB | 356.5 MiB |
| 95 MiB | 478.2 MiB |
| 100 MiB | 493.3 MiB |

Runner memory limits are deliberately strict: the standalone profiler
budgeted 2,400 MiB predicted aggregate and 1,536 MiB address space per worker.
Physical 100 MiB × 5 or × 10 were **not** executed. A low measured virtual
case RSS is not evidence that a materialized 10-worker load fits memory.

## 2. Reproduction

Run in a disposable Linux environment after checking out the exact dev SHA.
No live mailserver or customer message is needed.

1. Install Lua 5.1 and Python 3; syntax-check the virtual and integrity Lua
   cases with luac5.1 -p.
2. Run the exact workflow at
   [consolidated diagnostics workflow](../.github/workflows/diagnostics.yml) (manual task `rspamd-load` on `dev`).
   The workflow enforces limits using RLIMIT_AS and conservative preflight
   budget prediction, plus timeouts. Its three job artifacts are:
   phase06-virtual-SHA, phase06-materialized-SHA,
   phase06-integrity-SHA.
3. Use JSON source_sha, coverage.executed_cells, coverage.skipped_cells,
   process RSS and hashes to compare subsequent revisions.
   Skipped cells must not count toward acceptance coverage.

No generated EML, API key, production user attribute or customer data may be
uploaded to GitHub. All workloads use deterministic example.invalid senders.

## 3. Native Mailcow/Rspamd/SMTP/DKIM acceptance remains BLOCKED

A separate **authorized, disposable Mailcow test installation** is required
before raising any production threshold. Mandatory matrix (all sizes refer to
**on-wire encoded MIME bytes**, not file size):

- Real Rspamd 4.2.3 instance with the exact adapter SHA. Confirm Rspamd
  version and Mailcow upstream release, test the actual Lua APIs and native
  task:set_message(table), actual worker pools, temporary failure behavior,
  MIME parsing and Postfix integration.
- Actual SMTP Submission via SOGo: 50/75/95/100 MiB with real binary
  attachments and HTML/plain alternatives; run 1, 5 and 10 concurrent
  deliveries on an isolated host **only after sizing its RAM and storage**.
  Do not force 100 MiB × 10 onto a memory-constrained runner or production.
- Repeat plain, HTML, new mail, reply and forward, including quoted history,
  UTF-8/encoded headers, CID/no CID, binary files and protected (signed/
  encrypted) messages. Verify exact attachment SHA-256 at **recipients**,
  complete MIME tree, no duplicate signatures and no leaked engine message
  content. Reject unsupported MIME safely.
- Collect p50/p95/p99 end-to-end SMTP DATA/EOM latency, 4xx/5xx rates,
  Rspamd worker RSS and process peak, aggregate container/cgroup memory,
  GC time, CPU, throughput, queue depth, disk and OOM events for every
  completed cell. Guard host/container with explicit OOM limits and timeouts.
- Independently check Postfix message_size_limit, Rspamd message/memory
  limits, proxy/SMTP size boundaries, client upload limits and allocated
  message expansion headroom. The OpenSigWeave setting does not override
  Postfix/Rspamd limits. For a 100-MiB input target and 120-MiB output limit,
  independently size each upstream/downstream layer.
- Verify valid downstream DKIM signing and recipient Authentication-Results
  **after** rewriting; ensure any pre-existing DKIM/ARC, encrypted and
  protected messages remain unchanged or are skipped as specified. A local
  DKIM header alone is not proof of verification by the recipient.
- Test Enabled/Disabled domain failure policies, malformed headers, timeout,
  engine unreachable, Rspamd errors and above-limit messages. Confirm
  required signatures cause temporary SMTP rejection before delivery, and
  optional/off messages are delivered unchanged per existing policy.
  Confirm the known full-adapter outage gap is covered by independently
  tested Mailcow enforcement before claiming fail-closed in all outages.

**Release gate:** do not change production defaults, promote to beta/main,
touch WAL-TEST-01 or certify 100-MiB mail support until the complete native
matrix above has archived sanitized, auditable evidence. If a host is too
small for a requested physical cell, record it as untested; do not make a
performance or availability claim for that cell.
