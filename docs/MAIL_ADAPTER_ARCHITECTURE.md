# OpenSigWeave mail adapter architecture

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


## Product goal

OpenSigWeave is a mail-server-independent signature management platform. The
core product owns identities, domains, signature selection, rotation, policy,
audit and the versioned engine API. A mail server integration is an adapter,
not part of the core architecture.

The design optimizes for predictable operation, portability and maintainable
deployments. It does not add a second enforcement or monitoring plane merely to
prove that the first adapter is alive.

## Architecture principles

1. **Mail-server-independent core**
   - FastAPI/PostgreSQL and the signature engine do not depend on Mailcow,
     Postfix, Rspamd or systemd.
   - Adapter-facing APIs are versioned and capability-driven **internally** for Release 2; no public compatibility window or external adapter SDK is promised.

2. **Thin native adapters**
   - Each supported mail platform uses its native extension point where
     possible.
   - Mailcow uses Rspamd Lua.
   - A future standalone Postfix integration may use a Milter.
   - Other mail servers may use their own supported filtering or hook API.

3. **No mandatory second enforcement plane**
   - A Mailcow installation does not require an additional OpenSigWeave
     host Milter, Submission Gate, PyMilter package or dedicated systemd
     mail-processing service.
   - Monitoring may detect failures, but monitoring is not placed in the
     SMTP data path solely to verify the adapter.

4. **Explicit failure semantics**
   - `failure_policy = "enabled"`: technical OpenSigWeave processing errors
     detected by the adapter request a temporary SMTP failure where the mail
     platform supports it.
   - `failure_policy = "disabled"`: OpenSigWeave-specific outages may allow
     unsigned delivery.
   - Per-domain `Signature required` remains independent of the global
     failure policy.
   - The product documents platform-specific limits instead of claiming
     guarantees the platform cannot provide.

5. **Mail delivery must not depend on observability**
   - Structured logs, health state and optional alerts are operational tools.
   - A separate support notifier or external relay is not required for normal
     mail delivery.
   - Alert delivery failure must never become a second reason to block mail.

6. **Deployment stays boring**
   - Prefer containerized OpenSigWeave core services.
   - Mail-server-side files are limited to what the selected adapter actually
     needs.
   - Avoid additional host packages and long-running host daemons unless a
     specific adapter inherently requires them.

## Component responsibilities in Release 2

| Component | Owned responsibilities | Explicit boundary |
| --- | --- | --- |
| Core (FastAPI/PostgreSQL) | Domains, identities, signature storage, selection, rotation, schedules, policy, audit, migrations | No Mailcow, Postfix, Rspamd or systemd coupling |
| Engine service / internal versioned API | Normalize sender and selectors, resolve, sanitize and render signatures, report technical errors | Versioned endpoint exists for current integrations but is an **internal contract**, not a public stability guarantee |
| Mailcow/Rspamd Lua adapter | Trusted submission context, MIME mutation, reply/forward placement, local technical error translation | No duplicated signature selection; no second host-side proof Milter |
| Mailcow host integration | Release-pinned adapter files, managed Rspamd config, protected engine key, policy snapshot, config validation, rollback | A policy synchronization timer is configuration management, **not** a mail-processing daemon |
| Administration / monitoring | Desired domain policies, selected adapter, health and activity status, optional logs/alerts | UI settings do not directly update Mailcow; monitoring cannot block SMTP |
| Postfix/Mailcow | Authentication and sender authorization, existing Rspamd Milter and listener-specific failure behavior, final DKIM | Inbound port 25 must not be implicitly modified |

An authenticated Engine API request or a healthy monitoring result is not
evidence of successful final SMTP signing. Live receipt and DKIM verification
remain separate acceptance requirements.

## Mailcow / Rspamd adapter

The supported Mailcow path is:

```text
Authenticated SMTP submission
          |
       Postfix
          |
        Rspamd
          |
   OpenSigWeave Lua adapter
          |
   OpenSigWeave Engine API
```

The Rspamd adapter owns signature injection and adapter-local failure handling.
Postfix continues to use Rspamd through Mailcow's normal Milter integration.
For installations choosing fail-closed behavior, the effective authenticated
Submission listeners should use `milter_default_action=tempfail` so a complete
Rspamd Milter outage does not silently bypass filtering.

The optional `opensigweave_guard.lua` can detect a missing injector while
Rspamd is otherwise running. It is defense in depth, not an independent
security boundary.

### Accepted residual risk

Without a second independent enforcement component, OpenSigWeave cannot
guarantee detection of every possible corrupted Mailcow/Rspamd configuration.
For example, if Rspamd is healthy but all OpenSigWeave enforcement modules are
simultaneously removed or disabled, an unsigned message may be accepted.

This is an explicitly documented operational/configuration failure, not a
reason to introduce a mandatory second Milter for the Mailcow adapter.
Configuration validation, update tests, module health checks and real SMTP
acceptance tests are the appropriate controls.

## Adapter contract

Every production adapter should expose or document the same logical
capabilities even if the implementation differs:

- authenticated sender determination;
- HTML/plain-text signature injection;
- reply/forward placement;
- attachment and signed/encrypted-message safety;
- per-domain signature-required behavior where supported;
- technical failure result (temporary reject or documented fail-open);
- last successful processing/health signal;
- adapter/version metadata for support and upgrades.

The administration UI may show a capability matrix instead of pretending all
mail servers provide identical guarantees.

## Future adapters

A standalone Postfix Milter is a valid future adapter when a server does not
already provide Rspamd or another suitable native hook. The existing
experimental Submission Gate/Milter research may be reused for that adapter,
but it is not part of the normal Mailcow deployment.

Possible future integrations include:

- standalone Rspamd;
- Postfix/Milter;
- Exim-compatible filtering;
- other server-native hook/filter APIs.

Future adapters may be versioned and released independently after separate
review and end-to-end testing. Release 2 does **not** guarantee a stable public
third-party adapter API, compatibility window or SDK.

## Scalability

The core should remain horizontally scalable:

- stateless API/application instances where practical;
- PostgreSQL as the authoritative transactional store;
- shared/object storage for signature assets when multi-instance deployment
  requires it;
- no session or adapter state tied to one application worker;
- idempotent migrations and versioned adapter API compatibility;
- health and audit data that can be aggregated across multiple instances.

Adapter scaling follows the mail platform. OpenSigWeave must not require every
mail server to run the same sidecar, daemon or operating-system package.

## Release 2 scope

Release 2 for Mailcow is complete when the Rspamd adapter itself is accepted in
a real isolated Mailcow environment:

- normal HTML/plain-text injection;
- SOGo, Thunderbird and Outlook;
- replies and forwards;
- no duplicate signature in the tested processing path;
- CID/attachments and MIME integrity;
- DKIM validation after processing;
- Enabled/Disabled failure policy;
- engine/API/TLS/DB failure tests;
- Rspamd outage behavior through the existing Postfix Milter path;
- per-domain required/optional behavior;
- install/update/rollback of the managed Rspamd adapter;
- conservative handling of **outbound system-generated emails**, trusted sender classification, explicit inbound/DSN/bounce exclusions and the class-by-class lab matrix in [Mailcow system-mail policy](MAILCOW_SYSTEM_MAILS.md); isolated real-Mailcow acceptance remains unproven.

The following are **not Release-2 requirements** for Mailcow:

- an independent OpenSigWeave Submission Gate;
- a second host-side Milter after Rspamd;
- `python3-milter` / PyMilter on the Mailcow host;
- dedicated OpenSigWeave mail-processing systemd services;
- a second full-stack transaction/rollback framework for those services;
- mandatory out-of-band support alert delivery.

## Experimental hardening code

Experimental Submission Gate/Milter code may remain in the repository as
research for a future generic Postfix adapter. It must not be wired into the
normal Mailcow installer, presented as required Mailcow hardening, or used as a
Release-2 promotion gate without a separate product decision.

## Native HTTPS and adapter transport separation

Release-2 standalone portal TLS can be served inside the existing non-root OpenSigWeave container using the persistent `opensigweave-tls` volume, or by an existing reverse proxy. **This is not a second Mailcow Milter, Submission Gate or universal adapter transport guarantee.** The server's self-signed portal certificate is not the distinct future adapter mTLS certificate, and a mailserver adapter must explicitly trust and validate its configured server identity without disabling TLS verification. The Rspamd-enforcement double-module-absence risk remains unmitigated by portal HTTPS. See [NATIVE_HTTPS.md](NATIVE_HTTPS.md).
