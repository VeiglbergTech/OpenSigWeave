# Issue #14 independent Submission Gate — archived Mailcow hardening research

> **Architecture decision (2026-12-02):** this design is no longer a required
> part of the Mailcow integration or Release 2. See
> [mail adapter architecture](MAIL_ADAPTER_ARCHITECTURE.md).

## Decision

OpenSigWeave is being developed as a mail-server-independent product. Mailcow
uses its native Rspamd integration instead of gaining a second OpenSigWeave
mail-processing stack on the host.

The normal Mailcow deployment therefore does **not** require:

- an OpenSigWeave Submission Gate;
- a second OpenSigWeave Milter after Rspamd;
- PyMilter / `python3-milter` on the Mailcow host;
- dedicated gate/milter systemd services;
- host listener ports for those services;
- a second full-stack update/rollback journal for those services.

The previous implementation work was useful to prove the limits of relying on
one filtering layer, but the operational cost is disproportionate for the
normal Mailcow adapter.

## Supported Mailcow model

The production path is intentionally simple:

```text
Authenticated SMTP -> Postfix -> Rspamd -> OpenSigWeave Lua -> Engine API
```

The OpenSigWeave Rspamd adapter handles signature injection and its own
technical error paths. Where fail-closed behavior is selected, Mailcow/Postfix
should use an effective `milter_default_action=tempfail` on authenticated
submission paths so a complete Rspamd Milter outage does not silently bypass
filtering.

The optional `opensigweave_guard.lua` remains defense in depth for the case
where the main injector is missing while Rspamd itself still runs.

This model deliberately accepts the documented residual risk that a severely
corrupted Rspamd configuration in which all OpenSigWeave enforcement modules
are simultaneously absent or disabled can accept an unsigned message.

## What remains useful from this research

The experimental Submission Gate and Milter concepts remain relevant to a
**future standalone Postfix/Milter adapter**. A mail server without Rspamd or
another suitable native hook may legitimately need a Milter as its primary
OpenSigWeave adapter.

Reusable concepts include:

- authenticated-submission scoping;
- keeping inbound port 25 independent;
- temporary SMTP rejection for technical adapter failures;
- bounded parsing and message-size handling;
- deterministic correlation IDs;
- explicit Milter ordering;
- safe rollback of adapter-owned Postfix configuration;
- negative tests for Milter disconnects.

They should be redesigned as a first-class Postfix adapter rather than
installed as a second enforcement layer behind the Mailcow/Rspamd adapter.

## Monitoring

OpenSigWeave should expose useful health and structured error information, but
monitoring is not a second mail-processing plane.

Recommended operational signals are:

- last successful adapter request;
- adapter/version metadata;
- recent technical error class and correlation ID;
- policy synchronization status;
- optional external alerting chosen by the operator.

Mail acceptance must not depend on successful delivery of a support alert.

## Release-2 acceptance

Issue #14 now focuses on the failure behavior of the existing Mailcow/Rspamd
adapter:

1. successful signature injection for required domains;
2. intentional unsigned behavior for optional domains;
3. temporary failure for engine/API/TLS/database errors when Failure Policy is
   Enabled and the domain requires a signature;
4. Rspamd-unavailable behavior through Mailcow's existing Postfix Milter path;
5. no change to unauthenticated inbound mail behavior beyond Mailcow's existing
   configuration;
6. real SOGo, Thunderbird and Outlook SMTP tests;
7. intact MIME, attachments and DKIM;
8. recovery after the induced failure without duplicate processing.

A second independent Milter is not required to close Issue #14.

## Experimental use

If the historical gate/Milter prototype is tested for research, keep it on an
isolated environment. It must not be presented as supported Mailcow production
deployment and must not be used to justify a Release-2 Mailcow promotion.

Any future standalone Postfix adapter requires its own architecture review,
installer, update/rollback contract and end-to-end acceptance.
