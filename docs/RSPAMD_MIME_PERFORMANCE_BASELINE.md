# Rspamd MIME performance baseline — phase 01

Date: 2026-12-12  
Repository: VeiglbergTech/OpenSigWeave, branch dev  
Inspected base HEAD: `ec2958810a8e6c751642bdf58f38d1a431b6e762`  
Status: **source audit completed; initial native and production measurements NOT available**.  
Scope: benchmark harness and documentation only; production adapters remain unchanged.

## 1. Current implementation and limits

- `adapters/mailcow/rspamd/opensigweave.lua`: select/inject locally, call engine for signature metadata and assets only, then pass finished message to `task:set_message`; standalone and multipart paths are separate. A complete email must never be sent to the engine.
- `adapters/mailcow/rspamd/opensigweave_mime.lua`: preflight and rewrite, 50 MiB input cap and 256 MIME parts; 65,536-byte individual part raw-header cap. Unchanged MIME body chunks can remain in their original representation; modified text is encoded anew.
- `adapters/mailcow/rspamd/opensigweave_cid.lua`: max six managed CID assets, 3 MiB base64 per image and 6 MiB aggregate, 50 MiB output cap; currently materializes mixed chunks with `tostring` and `table.concat`, then splits full message into headers/body, and finally concatenates the wrapped message again.
- `adapters/mailcow/rspamd/opensigweave.lua`: max 256 KiB top-level headers; CID API response size is separately bounded. Domain failure policy and the guard are intentionally not modified.
- Existing fixture/compatibility checks: `tests/rspamd_cid_test.lua`, `tests/rspamd_mime_matrix_test.lua`, `tests/rspamd_multipart_test.lua`, `tests/rspamd_injection_test.lua`, `tests/verify_rspamd_*.py`, and `.github/workflows/tests.yml`. Python fixture parsing is not native Rspamd coverage.

The first limit is measured on the entire received MIME wire message, not original file bytes. A 100-MiB input cannot be promised a <=100-MiB output after adding a signature/CID.

## 2. High-impact copy paths (source-confirmed, not memory measurements)

| Path | Observed operation | Implication |
| --- | --- | --- |
| `opensigweave_cid.lua:40-65` | `tostring` every opaque chunk, then `table.concat` | Potential large Lua copies before wrapping |
| `opensigweave_cid.lua:67-71` | `message:sub` for header and whole body | Another potentially large body copy |
| `opensigweave_cid.lua:166-190` | Re-emit CID headers/assets and `table.concat(chunks)` | Another fully materialized Lua message |
| `opensigweave_mime.lua:288-333` | `tostring(task:get_rawbody())` and `tostring(part:get_raw_content())` to validate suspicious boundary prefixes | Source-proof safety path: **do not remove** unless an equivalent independent validation is proven |
| `opensigweave_mime.lua:613-630` | `tostring(task:get_rawbody())` and scans for first/last root delimiters | Full-body materialization for preamble/epilogue |
| `opensigweave_mime.lua:632-715` | Chunk table; raw unchanged content reused | Good baseline for partial copy avoidance |
| `opensigweave.lua:1076-1260` | Separate flat/plain/HTML and multipart paths | Repeated materializations are candidates for targeted profiling |

Distinct data sources can share storage; the number of explicit copies cannot be translated to peak RSS without measurement. Lua GC heap excludes Rspamd native message pools.

## 3. Rspamd 4.2.3 API/source review

Version-tagged original source:
- https://raw.githubusercontent.com/rspamd/rspamd/4.2.3/src/lua/lua_task.c
- https://raw.githubusercontent.com/rspamd/rspamd/4.2.3/src/lua/lua_text.c
Documentation:
- https://docs.rspamd.com/lua/rspamd_task/#method-taskset_messagemsg
- https://docs.rspamd.com/lua/rspamd_text/

The **4.2.3 native C implementation** of `lua_task_set_message` accepts a table containing Lua strings and `rspamd_text` objects. For table input it sums all chunk lengths, allocates a contiguous `rspamd_mempool_alloc(task->task_pool, final_len)` buffer and copies each chunk with `memcpy`; it then reparses the message. **This is not zero-copy.** The performance opportunity is to avoid additional *Lua* materializations before this unavoidable native copy.

In version 4.2.3 `rspamd_text:sub` and `span` create views with `lua_new_text(..., FALSE)`, requiring care about ownership/lifetime; `rspamd_text:str` / `tostring` creates a Lua string copy. `rspamd_text.fromtable` allocates and concatenates into a new owned text, not zero-copy.

**Compatibility limitation:** the published documentation can describe newer releases. All version-sensitive behavior above was checked against the exact upstream 4.2.3 tag, but local execution with the native version is still unverified. Rspamd 4.3.1 release notes report an unrelated bug fix to argument indexing in `task:set_message`; retest when updating Rspamd.

## 4. Reproducible *standalone Lua* harness

Files:
- `tests/rspamd_mime_bench_case.lua`: deterministic synthetic MIME input of **exact complete wire-message size**, with long encoded attachment and optional CID; exercises production CID/MIME Lua modules through mocks.
- `scripts/benchmark_rspamd_mime.py`: Linux process RSS/CPU/wall-clock collector, repeats, bounded concurrency, JSON results and capacity skip.
- `tests/test_rspamd_mime_benchmark.py`: argument, metrics, 1 MiB smoke and known 51 MiB limit behavior.

Requirements: Linux, Python 3, Lua 5.1. No Mailcow, Rspamd daemon, production credentials or network. Run from repository root:

```bash
python3 -m unittest tests.test_rspamd_mime_benchmark -v
python3 scripts/benchmark_rspamd_mime.py --source-sha ec2958810a8e6c751642bdf58f38d1a431b6e762 --sizes-mib 1,10,15,25,50 --concurrency 1 --repeats 3 --memory-budget-mib 2048 --output /tmp/opensigweave-rspamd-baseline.json
```

On an **isolated disposable high-memory host only**, after checking available RAM and worker limits:

```bash
python3 scripts/benchmark_rspamd_mime.py --full-matrix --repeats 3 --memory-budget-mib 16384 --address-space-mib 2048 --output /tmp/opensigweave-rspamd-full-baseline.json
```

The conservative guard estimates eight times input size times concurrency and **skips** combinations above `--memory-budget-mib`. A process is also bounded by `RLIMIT_AS`, a per-child timeout and a maximum 10 worker concurrency. These limits are not a replacement for container/cgroup memory enforcement. Run only on an isolated host, with available memory and process scheduling checked separately.

Modes: `mime` (MIME chunk assembly without native `set_message`), `cid_string` (CID from complete Lua string), `cid_chunks` (CID from Lua string chunks), `mime_cid` (MIME rewrite then CID wrapper). No fake userdata is called equivalent to real `rspamd_text`. Synthetic fixtures never enter the repository and JSON includes only measurements and finite error classes.

For comparison, always use the **same host, Rspamd/Lua version, fixture generator, CPU/RAM limits, process concurrency, repeat count, and source SHA**. `ru_maxrss` is process-wide peak RSS (KiB on Linux), including fixture preparation; it is **not adapter-only incremental memory**. GC is reported at end, not peak. Sampled concurrent RSS is approximate and can miss brief peaks.

## 5. Measurements, gaps and next phase

| Evidence | Status |
| --- | --- |
| Exact source inspection: CID string copies | Confirmed |
| Exact source inspection: 4.2.3 native contiguous copy | Confirmed |
| Standalone Lua benchmark program | Implemented, still requires execution in a Lua 5.1 environment |
| Baseline 1/10/15/25/50/75/95/100 MiB and concurrency 1/2/5/10 | Pending |
| Real 4.2.3 `rspamd_text` lifecycle and memory measurements | Pending |
| Native `task:set_message` allocation and full Milter transfer | Pending |
| Mailcow/SOGo live verification and DKIM | Not part of phase 01; pending |

Required before using phase 02 gains as evidence: archive JSON in an approved non-public CI artifact or operator-controlled test location; run the same inputs against current 4.2.3 native Rspamd in a disposable environment. Do **not** infer exact memory multiplier or safe concurrency from standalone mock output alone.

Next phase candidate: CID wrapping without `tostring`/full-message `table.concat` in Lua; preserve unchanged `rspamd_text` chunks through the last call to `task:set_message`, while retaining the final native materialization. Exact MIME-integrity, CID collision, header validation and failure policy must remain unchanged.

The read-only advisory workflow `.github/workflows/rspamd-mime-baseline.yml` separately runs small standalone Lua measurements and uploads a seven-day JSON artifact on `dev`; this is not a native Rspamd CI integration or a release gate. The full 100 MiB/concurrency matrix remains operator-controlled and capacity-gated.


## Phase 02 — CID chunk preservation (2026-12-12)

Implementation: `adapters/mailcow/rspamd/opensigweave_cid.lua` now exposes `wrap_chunks(task, message, assets)`, which returns a mixed array of Lua strings and original `rspamd_text` views. The production injector `adapters/mailcow/rspamd/opensigweave.lua` sends this array directly to `task:set_message`. The legacy `wrap` API deliberately continues to return one Lua string for compatibility tests/callers; **do not use it as the production performance path**.

- Validate every outgoing chunk's type and byte length before examining its contents; reject sparse/associative sequences.
- Only inspect a bounded (<=256 KiB) leading MIME header region, including terminators crossing chunks; never stringify the whole original MIME body.
- Preserve attachment and unmodified body userdata by identity. If the boundary between headers and body cuts through a userdata object, use Rspamd 4.2.3's non-owned `rspamd_text:sub` view. Do not retain such views after the current Rspamd task finishes.
- Examine at most two trailing newline bytes across userdata/chunk boundaries.
- Keep existing asset validation, Content-ID collision checks, 256-part ceiling, base64 folding, and the 50-MiB input/output cap. An additional exact final serialized-length check protects `task:set_message`.
- Tests compare legacy and chunk output **byte-for-byte**, exercise split CRLFCRLF terminators, and prove that a 5-MiB userdata attachment is forwarded without a full `tostring`. The previous Python email-parser fixtures still validate the legacy representation; the additional chunk equality checks guard their shared serializer. Native Rspamd is **not** instantiated in this Lua mock test.

### Standalone memory measurements

The independent GitHub Actions benchmark compared phase-01 and phase-02 commits, each with synthetic encoded attachments, Lua 5.1 and concurrency=1; two runs per sample. These are whole-process peak RSS values, including synthetic fixture allocations; **not native Rspamd/Rspamd task pool**.

| Message | Legacy CID chunks: phase 01 | Chunked CID: phase 02 | Peak RSS reduction | Legacy MIME+CID: phase 01 | Chunked MIME+CID: phase 02 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10 MiB | 71.8 MiB | 49.3 MiB | 31.3% | 80.9 MiB | 49.2 MiB |
| 15 MiB | 102.3 MiB | 71.6 MiB | 30.0% | 115.3 MiB | 71.7 MiB |
| 25 MiB | 174.7 MiB | 118.3 MiB | 32.3% | 185.5 MiB | 118.2 MiB |

Phase-01: commit `e388ea26a52c1c002d88e1a223ef725644138d2c`, benchmark workflow run 49022878615.
Phase-02 code: commit `c96a3e22c598697a78e7c8b5e022d7099efc34e6`, benchmark workflow run 49025007096.
The legacy `cid_string` control remains materially unchanged, supporting attribution to the chunk-return path rather than runner-wide performance drift. Source versions, machines, concurrency, and fixture shape should still be independently matched for performance regression gates.

Current blocking evidence: real Rspamd 4.2.3 native message pool RSS, DKIM behavior, Mailcow/SOGo live SMTP acceptance, full 50/75/95/100-MiB matrix and 5/10-way concurrency have **not** been measured. No production/beta deployment occurred. Do not interpret Lua mock measurements as safe 100-MiB operational capacity.


## Phase 03 — multipart MIME writer (2026-12-12)

The multipart serializer now uses native Rspamd 4.2.3 `rspamd_text:find` and `:sub` views for the top-level preamble and epilogue. It never needs a complete Lua string representation of `task:get_rawbody()` in the normal serialization path. MIME delimiter search uses byte-exact literal matching, including repeated closing delimiters. **Upstream 4.2.3's `:find(needle, init)` returns offsets relative to `init`**, so the adapter explicitly translates those results to absolute offsets. Header/part validators, content transfer encoding, signed/encrypted skips and the special SOGo handling have not been relaxed.

Boundary emission now reads at most two trailing bytes of `rspamd_text` attachments to decide whether to add CRLF; it never stringifies a full attachment. Raw multipart payloads are passed through as the original opaque objects. A missing/invalid/>50-MiB raw body fails closed, with an allowlisted diagnostic code and no contents in logs. The preceding `task:get_size()` 50-MiB limit remains intact.

The **rare SOGo single-header source-proof fallback** intentionally still uses full source representation for independent wire-level provenance verification. It is not replaced by parser-only acceptance, heuristics or an unsafe shortcut. This means some rare ambiguous malformed-looking SOGo messages retain extra memory cost until a distinct proven-equivalent security review. This optimization does not imply zero-copy overall; native `task:set_message(table)` still allocates a contiguous pool buffer and reparses the message.

New `tests/rspamd_mime_text_views_test.lua` checks (1) exact byte identity with the original string writer for preamble/epilogue, (2) multiple closer positions with 4.2.3-relative `find` offsets, (3) preserving a multi-MiB attachment userdata by identity and prohibiting full-body `tostring`, (4) bounded rejection before materialization, with no modification to existing SOGo negative regression fixtures. `mime_view` and `mime_cid_view` add advisory synthetic user-data-compatible benchmark cases in the isolated CI workflow.

Measured improvements to memory or throughput for native Rspamd, Mailcow or 50-100 MiB production traffic require a separate disposable Rspamd environment and do not follow from these mocks.


## Phase 04 — signature placement and flat-message assembly (2026-12-12)

The production Rspamd adapter now memoizes independently validated SOGo
forward/reply and pattern-based quote boundaries **within one decoded MIME
part**, invalidating its cache whenever marker/footer cleanup changes the
payload. The same content is no longer rescanned independently by the
idempotency check and final quote-placement operation. Existing nested HTML
context guards and reply chronology are preserved; merely seeing quoted
historical signatures never suppresses a new signature.

For the common case of an **absent selected signature**, a cheap literal
search rules out duplicates before allocating the entire authored prefix.
For HTML candidates, the original authored-prefix/comment removal checks
remain mandatory so invisible comments cannot forge prior signature insertion.
The last-authored-marker algorithm scans the original string and verifies
that **both the marker start and its end** precede the quote boundary.
Markers crossing into quoted history must not be used.

A prior eager task:get_rawbody()/tostring() call in the injector had no
consumers and allocated the whole raw MIME body unnecessarily. That call was
removed. The separate multipart writer still reads the original MIME via
bounded non-owning Rspamd 4.2.3 text views when required. For flat text/plain
conversion and flat HTML, task:set_message() now receives an ordered **table
of chunks**, avoiding construction of another full-size Lua output string.
The phase-02 CID wrapper also accepts these same chunks. Rspamd itself still
allocates a contiguous native message-pool buffer and reparses the message;
**zero-copy operation is not claimed**.

Regression evidence includes the pre-existing flat/HTML/multipart/SOGo/CID/
reply/forward/selector/integrity fixtures plus explicit asserts for native
chunk assembly, a single multipart rawbody read in error handling, and a
1-MiB HTML comment-idempotency test using Quoted-Printable soft-line-break
normalization. No validation, signature-selection or failure-policy rules
were weakened.

Advisory measurements: the separate Rspamd signature insertion standalone
benchmark runs the **actual adapter callback** with synthetic flat plain,
HTML and HTML-reply payloads of exactly 1/5/10 MiB. The runner records CPU,
wall clock, per-process peak RSS and concurrency 1/2 with two repetitions,
while retaining the original six-case MIME benchmark default. Its mocked
network and quoted-printable encoder are **not native Rspamd or SMTP**.
These metrics cannot establish safe production concurrency, SOGo/DKIM/Mailcow
behavior, or a new message size ceiling. A meaningful before/after speedup
requires measurements on comparable hosts and source versions.

Release rules: work is restricted to dev, with commit subjects marked
[no-beta-promotion]. No changes to beta, main, WAL-TEST-01 or live Mailcow.


## Phase 05 — configurable MIME input/output and resource safety (2026-12-12)

New settings in the existing Rspamd opensigweave section:
- max_message_size_mib: integer 1..100, DEFAULT 50; maximum original MIME wire
  message (base64 attachments already counted; not file payload size).
- max_output_size_mib: integer input..125, DEFAULT equal to input (50 on existing
  installs). Signatures, HTML alternative generation, quoted-printable encoding
  and CID wrapping may increase wire size. Example staged opt-in: input=100,
  output=120 MiB. This is not a production recommendation without testing.
- Invalid, fractional, negative, inconsistent or out-of-range options prevent
  adapter startup with a bounded diagnostic. Monitor configuration health and
  an independent enforcement guard: if Rspamd never loads this module, its
  runtime failure_policy alone cannot enforce mandatory signatures.

The per-instance policy is passed into MIME preflight/rewrite and CID wrapping;
a final message size guard checks every flat, multipart and CID output before
task:set_message. Mixed string/rspamd_text tables are validated without
stringifying native attachments, including dense keys, integer finite lengths,
byte budget and at most 4096 chunks. The multipart writer accumulates a bounded
chunk size total and rejects over-budget decoded and QP-encoded MIME text parts.
Input over policy, output over policy, malformed chunks and impossible limit
settings are rejected with fixed internal failure codes, never MIME contents.

The rare independent SOGo single-header source proof may require whole-body
comparison. To avoid huge additional Lua allocations, this special proof is
restricted to 64 MiB **before converting native text**. When the original MIME
headers are ambiguous and message size exceeds this guard, the adapter must
fail closed, rather than silently discarding the provenance check. Normal
well-formed MIME multipart messages can use the configured 100-MiB input cap.

Existing independent limits are unchanged: 256 MIME parts; 256 KiB top-level
and 65,536 bytes per MIME leaf header; six CID images, each at most 3 MiB
base64, 6 MiB aggregate; API response limits; authenticated sender gating and
original fail-closed domain policy. Full mail content never leaves Mailcow for
the signature Engine API; only signature metadata and bounded CID assets are
retrieved from it.

Tests use synthetic mock tasks and *virtual* 99-/125-MiB native-like userdata,
not large real allocations, and verify default 50-MiB behavior, configured
100-MiB eligibility, 100 MiB + 1 byte rejection, 120/125-MiB output ceilings,
invalid configuration rejection and no accidental attachment tostring.
Standalone Lua tests are not native Rspamd SMTP/DKIM/Mailcow acceptance.

Raising these knobs DOES NOT change Postfix message_size_limit, Rspamd limits,
container RSS, concurrency memory budgets, proxy limits or SMTP/DKIM behavior.
Test all layers on an isolated environment before enabling nondefaults.
The existing managed Mailcow installer/UI has not been validated for
persisting custom nondefault values: do not hand-edit a managed live block.
Do not promote to beta/main or deploy to WAL-TEST-01/live Mailcow under Prompt 05.


## Phase 06 — capacity and byte-integrity acceptance (2026-12-12)

The isolated 50/75/95/100 MiB capacity matrix, 1/5/10-worker virtual
scenarios, and 1/25/50/75/95/100 MiB synthetic MIME/CID SHA-256 checks
are recorded in [Phase 06 acceptance](RSPAMD_PHASE06_ACCEPTANCE.md).
No live Mailcow/Rspamd 4.2.3 SMTP load or final-recipient DKIM verification
was performed; the 100-MiB production release gate remains BLOCKED.
