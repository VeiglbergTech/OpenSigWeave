# Release 2 — operational status, minimal monitoring and diagnosis (Prompt 17)

## Truth boundaries (Administrator → System)

| Signal | Evidence | What it **does not** prove |
| --- | --- | --- |
| `/livez` | ASGI request handler responds | Database, disk, SMTP, signatures |
| `/readyz` | PostgreSQL SELECT 1 and signature/asset directories accessible | Identity provider, external adapter, mail acceptance |
| `/api/admin/system-status` | Administrator-only local DB/disk checks, counters and evidence states | External Mailcow state unless explicitly acknowledged |
| Authenticated Engine request | `last_authenticated_at`, per-adapter | Message mutation, final Postfix acceptance, mailbox delivery |
| Rspamd `/symbols` probe | Read-only registered injector symbol if reachable | Lua execution for a particular message or fail-closed enforcement |
| `scripts/check_mailcow_modules.py` | Mailcow-host filesystem + `rspamadm configdump -m` | Received test mail, DKIM, Rspamd availability during all SMTP |
| Core desired domain-policy fingerprint | Derived from current active domains and `signature_required` | Which version was installed on any Mailcow host |
| Host-installed policy snapshot | Validated protected local file and exact expected SHA-256 | Last timer success, delivery or SMTP handling |
| Independent support notifier | Aggregated incidents + durable pending outbox | SMTP safety or alert delivery until outbox is acknowledged |

The API uses explicit `not_configured`, `disabled`, `unknown`, `module_registered`,
`module_missing` and `stale` states; old activity is never automatically
converted into a system outage. `adapter_version=null` explicitly means the
runtime adapter version was not attestably observed. The internal adapter
contract version is **not** a deployed adapter version. An optional manual
Rspamd probe returns a random `probe_id`; a real Rspamd message-processing
failure instead logs its own `failure_id`, a bounded reason code and the
configured policy. Never confuse the two identifiers.

## Mailcow host checks (read-only)

Run from an authorized Mailcow host, not from the OpenSigWeave API process.
Neither command publishes or requires a public Rspamd controller port.

```bash
python3 scripts/check_mailcow_modules.py --mailcow-dir /path/to/mailcow --json
sudo python3 /usr/local/lib/opensigweave-mailcow/sync_domain_policy.py \
  --status \
  --output /path/to/mailcow/data/conf/rspamd/local.d/opensigweave-policy/policy.json \
  --expect-version DESIRED_64_HEX_FROM_ADMIN_SYSTEM --json
systemctl status opensigweave-mailcow-policy.timer
systemctl status opensigweave-mailcow-policy.service
```

The `--status --json` command returns `installed_v2` or
`version_mismatch` (exit 3); the offline policy **snapshot age** is the
time since the Core created that snapshot, not the timestamp of the last
successful synchronization or SMTP injection. An unchanged policy can be
downloaded repeatedly without rewriting the snapshot. Accordingly
`last_successful_sync_at` remains null until authenticated host-side
acknowledgment is designed and separately reviewed; do not infer it from
file modification time, the desired Core fingerprint or a quiet mail stream.

Mailcow's installed policy and activation state are host-local and not
verified by `Admin → System` from the web application. Record the comparison
and systemd service outcome during the authorized host preflight. Existing
`scripts/mailcow_setup.py status` also validates managed file checksums and
describes `configured-unverified` as **not** an SMTP acceptance result.

## Monitoring boundaries and safe diagnostics

The optional in-app monitor is off by default. When enabled it sends a bounded
read-only `GET /symbols` request to an administrator-configured private
**literal-IP** Rspamd controller, with a three-second timeout, disabled
environment proxies, and redirects refused. The existing preconfigured port
must remain private: do not expose it, install a new relay, require a second
Milter/Gate or change the SMTP failure path for observability. Manual probes
have separate correlation IDs, no mail-body access, no sender/subject/Header
collection and no secret-bearing remote exception text. The Rspamd adapter's
existing message failure IDs and typed reasons are the relevant SMTP
diagnostics and are **not** automatically joined to these health probes.

Support alerts are strictly optional and independent of SMTP. Relay
unavailability preserves the pending durable outbox, and the admin status
reports pending count without treating notifier failure as a new SMTP
dependency. Do not equate no recent events or idle mail periods with failure;
if enabled, alert status may be `active`, `stale`, `unavailable`, `ok` or
`not_configured`. Raw SMTP relay errors are not logged. Never put
Engine keys, mail bodies, external SMTP headers or foreign URLs into logs.

## Operational risks and next check

The exact deployed Rspamd modules, real SMTP path, and on-host policy
synchronization are not accessible to GitHub CI and remain **unverified**;
in particular, absence of the Rspamd enforcement Lua modules is a known
fail-closed limitation. No code change here claims to fix that architectural
gap. Per-worker monitor threads may perform redundant checks; no new
multinode scheduler has been introduced. Live mail acceptance, Outlook/SOGo/
Thunderbird compatibility, restart/failure and DKIM verification require
explicit later acceptance. Issues #14, #34 and #36 stay open.

Unit / regression commands in the repository test environment:

```bash
python -m unittest tests.test_operations_diagnostics
python -m unittest tests.test_adapter_monitor tests.test_monitor_scheduler
python -m unittest tests.test_domain_policy_sync tests.test_mailcow_module_health
python -m unittest tests.test_support_alert_notifier tests.test_support_alert_status
```
