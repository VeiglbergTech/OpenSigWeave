# Prompt 07 — Managed Mailcow capacity staging and preflight

**Status:** Implemented on dev, for an **isolated disposable Mailcow test
installation only**. This phase deliberately does NOT certify 100-MiB
production traffic. The native SMTP/DKIM performance acceptance gate in
[RSPAMD_PHASE06_ACCEPTANCE.md](RSPAMD_PHASE06_ACCEPTANCE.md) remains open.

## Why this is needed

Phase 05 added max_message_size_mib (1..100 MiB) and max_output_size_mib
(input..125 MiB) policies to the Rspamd Lua adapter. Phase 06 verified
synthetic memory and MIME/CID integrity cases. The managed Mailcow installer
did not yet support these options; changing them manually violated its
tamper-detection and rollback semantics.

Prompt 07 integrates both settings as an atomic pair into the managed
installer. No options means the existing effective 50/50-MiB default is
preserved, and an existing managed UCL block remains byte-identical.
An authorized staging operator may opt in to 100/120 MiB. Invalid, partial,
noninteger and inconsistent options are rejected before disk mutation.

Encrypted root-only state and generated UCL managed block preserve the
exact settings across prepare, reprepare and pinned updates. Locally edited
managed UCL remains rejected. Adoption of raised legacy settings requires
isolated staging acknowledgment. No server has been modified in this work.

## 1. Staging-only installer options

On a disposable, approved Mailcow VM with a **pinned SHA-256-verified**
OpenSigWeave source (normal installer safety checks apply):

    sudo python3 scripts/mailcow_setup.py prepare \
      --mailcow-root /path/to/disposable/mailcow-dockerized \
      --source /path/to/verified/opensigweave-source \
      --revision FULL_40_CHARACTER_COMMIT_SHA \
      --engine-url https://staging.example.invalid/api/v1/engine/signatures/ \
      --max-message-size-mib 100 \
      --max-output-size-mib 120 \
      --confirm-isolated-capacity-test

Both size flags MUST be supplied together. Increasing either limit above 50
requires --confirm-isolated-capacity-test. This is a declaration by the
operator, **not an automatic verification of isolation**. Do not copy this
command to production. Prepare/activate remain separate steps, as before.

If the flags are absent, new installations keep the 50/50-MiB default;
existing managed installations retain their saved limits. To deliberately
restore 50/50 MiB on the disposable staging instance, use both flags as 50.

Increasing OpenSigWeave's limits does not change Postfix
message_size_limit, Rspamd worker memory, SOGo upload limits, any proxy
limit or the container/cgroup capacity. Base64 means that a 100-MiB
on-wire message is not a 100-MiB raw binary file.

## 2. Read-only preflight on the disposable Mailcow host

After explicit configuration/activation by the authorized staging operator
(NOT done by this phase), run with root permissions to read managed state:

    sudo python3 scripts/phase07_mailcow_preflight.py \
      --mailcow-root /path/to/disposable/mailcow-dockerized \
      --expected-commit FULL_40_CHARACTER_COMMIT_SHA \
      --input-mib 100 --output-mib 120 \
      --confirm-isolated-stage --json

The preflight is nonmutating and never sends SMTP. It checks:
- Exact pinned installer revision, four SHA-256-verified managed adapter
  files and a root-private managed state file.
- Exact matching size settings in state and managed UCL block.
- Successful Rspamd configtest and an enabled OpenSigWeave plugin.
- Observable Rspamd daemon version.
- Presence of the Rspamd Milter in the global Postfix setting.
- Postfix's global message size limit covers configured rewritten output.

A passing result is READY_FOR_MANUAL_STAGING_TEST_ONLY, **never production
approved**. Missing dependencies, conflicting configuration, symlinks,
unknown state and unparseable module status are BLOCKED. Secrets and server
command output are never exported.

This global Postfix check is not proof of per-listener overrides. Follow
existing audit_mailcow_submission.py, check_mailcow_modules.py and independent
submission-Milter verification before claiming fail-closed operation.

## 3. Native acceptance still required

On an isolated staging Mailcow, follow the full Phase 06 test matrix:
50/75/95/100 MiB with 1/5/10 concurrent physical messages, only when
sufficient RAM/disk have been verified. Capture p50/p95/p99 SMTP DATA/EOM,
SMTP 4xx/5xx, Rspamd/Postfix RSS, CPU, throughput, queue depth, disk and
OOM events. Explicitly record unrun cells as UNTESTED, not PASS.

Exercise SOGo new/reply/forward, plain/HTML, CID/no CID, binary attachments
and protected/malformed MIME. Verify each attachment SHA-256 at recipients,
signature inserted exactly once, correct MIME structure and downstream DKIM
Authentication-Results after the rewrite. Test mandatory/optional signing,
engine timeout/unreachable, Rspamd failure and complete adapter outages.

Only sanitized evidence may be archived. A preflight pass alone cannot
authorize beta/main promotion or a production limit increase.

## 4. CI and reproducibility

Current coverage: [consolidated CI tests workflow](../.github/workflows/tests.yml), including `tests/test_phase07_mailcow_preflight.py`.

The workflow tests the real managed installer and the read-only preflight
against disposable filesystem fixtures and a mocked Docker command runner.
It does NOT run real Mailcow, SMTP, SOGo or DKIM tests.

Production release remains BLOCKED pending independently reviewed native
evidence and a separate authorized deployment decision.


## Beta promotion for controlled testing

The verified dev commit may be promoted to the **pre-release beta
branch** by the existing CI workflow for controlled testing, without
authorizing a 100-MiB production deployment. This does not bypass the
production acceptance gate: max_message_size_mib and max_output_size_mib
keep their unchanged **50/50-MiB defaults** unless a staging operator
explicitly and separately opts in to larger values.

The beta branch is an experimental pre-release, NOT an assertion that the
native 100-MiB SMTP/Mailcow/SOGo/DKIM performance matrix has passed.
Until that matrix passes, do not enable 100-MiB mail on production,
promote any 100-MiB capacity claim to a stable release, or infer that
a green CI replaces real recipient-side DKIM verification.
