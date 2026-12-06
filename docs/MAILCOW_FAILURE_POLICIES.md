# Mailcow failure policy and module health checks

> **Release-2 source/CI versus real evidence (Prompt 21, 2026-12-05):** [consolidated verified status and unresolved P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). Historical alpha observations, unit tests and disposable Docker do **not** certify complete Release-2 Mailcow operation or production use.


**Scope:** OpenSigWeave application/API unavailable while Mailcow, Rspamd and
the existing Milter keep working. This is not Rspamd-wide failure handling.

**Prompt 09 release-2 failure matrix and isolated SMTP test procedure:**
[Rspamd failure policy acceptance](RELEASE_2_TASK9_FAILURE_POLICY.md).
This includes bounded MIME preflight rejection and post-mutation integrity
handling; neither a successful CI run nor a local policy ACK is proof of
final SMTP acceptance.

**Release-2 P1 acceptance note:** Enabled + Signature required On is tested synthetically but still requires authenticated, listener-specific SMTP DATA/EOM evidence, including Postfix `milter_default_action=tempfail` where effective and unchanged inbound port 25. Disabled is unsigned pass on OpenSigWeave-specific errors only, subject to independent Postfix/Rspamd policy. Guard/module checks do not protect the joint failure where **all** OpenSigWeave Lua enforcement modules disappear while Rspamd still runs. This is explicitly unresolved fail-closed coverage, not successful delivery evidence.

## Two settings, one decision

The Mail Server **Failure Policy** has exactly two user-facing choices:

| Failure Policy | Domain: Signature required | OpenSigWeave unavailable |
| --- | --- | --- |
| Enabled | On | Request SMTP 4xx temporary rejection |
| Enabled | Off | Request SMTP 4xx temporary rejection |
| Disabled | On | Request SMTP 4xx temporary rejection |
| Disabled | Off | Accept unsigned **only** with verified local Off evidence |

Healthy OpenSigWeave continues normal signature processing in both modes.
`Signature required` is configured **for each domain**, independently of
the global Failure Policy. Effective Enabled is Global Enabled **OR** domain
Signature required On. A technical fault may pass unchanged only when Global
Disabled and a trusted local snapshot confirms Signature required Off.
An unknown sender domain, missing snapshot, invalid digest, or expired v1
snapshot cannot prove Off and therefore **temporarily rejects**.
This stricter rule also applies during migration of legacy fail-open setups.

The administrator-facing Mail Server UI stores the **desired** Failure Policy.
It does not remotely change Mailcow. The release-pinned Mailcow preparation
command includes `--failure-policy enabled|disabled`; after running preparation,
run activation and perform a real authenticated SMTP test. The Mailcow-local
`rspamd.conf.local` and managed installation state determine the actual policy.
Preexisting managed Mailcow deployments defaulted to Enabled; manual older
integrations may have Disabled and must be inspected before applying any update.

Legacy `strict`, `standard`, `light`, `tempfail` resolve to Enabled and
`none`, `fail_open` resolve to Disabled in the Lua adapter for upgrade
compatibility only. The UI never exposes these names. An invalid unrelated
value is refused rather than silently interpreted. Old managed installer state
without a policy field retains its historical Enabled setting.

The secure v2 domain-policy snapshot is a protected local copy installed
through authenticated HTTPS sync; see
[domain-specific offline behavior](MAILCOW_DOMAIN_FAILURE_POLICIES.md).
The digest is a consistency check, **not** a digital signature. Local required
overrides apply regardless of the global switch. An Off → On change is **pending** until
every relevant Mailcow host synchronizes and acknowledges the new policy
version. Earlier Off entries remain valid during a complete API outage.

The optional missing-injector guard obeys the same OR decision per sender:
global Disabled does not bypass domain Signature required On. Neither guard nor injector can guarantee policy enforcement if
Rspamd itself is down, its modules are both absent, or the Milter is bypassed.
An error after **partial MIME/message mutation** is a separate integrity case
which may still require temporary rejection to avoid delivering corrupted mail.

### Configured Rspamd example (manual integration)

~~~ucl
opensigweave {
    api_url = "https://signature.example.test/api/v1/engine/signatures/";
    engine_api_key = "<your-existing-engine-key>";
    failure_policy = "enabled";
    domain_policy_file = "/etc/rspamd/local.d/opensigweave-policy/policy.json";
}
opensigweave_guard {
    enabled = true;
}
~~~

Do not replace real URLs or keys with placeholders. Managed Mailcow installs
use the host setup helper, rather than copying this fragment over existing
configuration.

## Host-side module health checks

Run on the **Mailcow host**, outside the OpenSigWeave application container:

~~~bash
python3 /opt/OpenSigWeave/scripts/check_mailcow_modules.py \
  --mailcow-dir /opt/mailcow-dockerized --policy enabled
~~~

The check uses Docker Compose to confirm the Rspamd container can read
`opensigweave.lua`, `opensigweave_guard.lua`, `opensigweave_mime.lua` and
`opensigweave_cid.lua`. It checks `rspamadm configdump -m` for both enabled
modules and their failure status. For `disabled`, the guard may intentionally
be inactive.

Exit codes: **0** = required files/modules present, **1** = a required
module is missing or disabled, **2** = inspection failed or returned
unrecognized output. Use `--json` for monitoring; exit 2 must be treated
as UNKNOWN, never as success.

Example opt-in root cron entry on the Mailcow host to log failures every
five minutes (adjust paths for your installation):

~~~cron
*/5 * * * * /usr/bin/python3 /opt/OpenSigWeave/scripts/check_mailcow_modules.py --mailcow-dir /opt/mailcow-dockerized --policy enabled --json >/var/log/opensigweave-modules.json || /usr/bin/logger -p daemon.err 'OpenSigWeave Mailcow module health check failed or unavailable'
~~~

The check needs only read-only Compose inspections but Docker daemon
access is highly privileged. Do not mount the Docker socket inside the
OpenSigWeave web application. Run it on a trusted host account.

**Limits:** `rspamadm configdump -m` evaluates configuration, not the precise
state of the currently running worker. Files/module configuration can pass
while signature insertion is broken. The checker cannot reject emails.
After updating Mailcow, Rspamd, or the integration, additionally test an
authenticated SMTP submission and verify exactly one signature in the
received message (plus DKIM where relevant).

A `rspamadm configtest -s` is useful separately, but may fail because of
unrelated Mailcow symbol dependencies (for example
`LOCAL_BL_ASN -> MAILCOW_WHITE`). Do not treat that alone as proof that
OpenSigWeave's modules failed to load.

## Postfix SMTP temporary failures

For `enabled`, set `milter_default_action=tempfail` on the actual
authenticated submission listeners to protect against Rspamd itself
becoming unavailable. Inspect effective settings, not just main.cf:

~~~bash
cd /opt/mailcow-dockerized
python3 /opt/OpenSigWeave/scripts/audit_mailcow_submission.py \
  --postconf-command "docker compose exec -T postfix-mailcow postconf" \
  --expected-milter rspamd
~~~

Do not blindly change inbound port 25. This audit checks Milter wiring,
not signature insertion. In `disabled` mode, an unavailable Rspamd Milter
may still trigger Postfix temporary rejection depending on its own policy.

See [Mailcow/Rspamd integration](MAILCOW_RSPAMD_INTEGRATION.md) and
[acceptance tests](MAIL_USAGE_ACCEPTANCE_MATRIX.md).

## Architecture scope

The normal Mailcow adapter ends at Rspamd. OpenSigWeave does not require a
second host-side Submission Gate/Milter, PyMilter package or dedicated
mail-processing daemon for Mailcow.

The historical independent proof prototype is retained only as research for a
future standalone Postfix/Milter adapter. Its absence is not a Mailcow
Release-2 blocker.

Monitoring, module checks and optional support alerts are operational aids.
They must not become a second dependency for accepting or rejecting mail.

See [mail adapter architecture](MAIL_ADAPTER_ARCHITECTURE.md) and
[Mailcow/Rspamd integration](MAILCOW_RSPAMD_INTEGRATION.md).
