# Release 2 – architecture consolidation decision matrix

**Prepared:** 4 December 2026, Prompt 02  
**Input baseline:** `dev` `14b0446668c584b076a6e45899b763b8f702d8ce` (Prompt 01)  
**Scope:** Minimal architecture/documentation cleanup, not a feature implementation,
live SMTP acceptance, or release approval.

The canonical architecture is
[MAIL_ADAPTER_ARCHITECTURE.md](MAIL_ADAPTER_ARCHITECTURE.md).
The table distinguishes a historical assumption from the current product
decision, the affected code, and the actual Prompt-02 treatment.

| Old assumption / gap | Release-2 decision | Source | Treatment |
| --- | --- | --- | --- |
| Beta updated via manually merged PR | Eligible green dev SHA is promoted only by the scoped App, non-forced fast-forward | `auto-promote-beta.yml`, `scripts/auto_promote_beta.py`, old `BRANCH_STRATEGY.md` | Correct policy documentation; workflow unchanged |
| Source commit tagged `[no-beta-promotion]` still automatically reaches beta | Opt-out leaves beta intentionally behind; no manual catch-up | `auto-promote-beta.yml`, `CI_ARCHITECTURE.md` | Document behavior |
| All branches remain unprotected | All three currently protected; six active Rulesets | Live GitHub Rulesets, old CI document | Replace stale state; recheck before release |
| Green CI automatically authorizes main | Main requires maintainer authorization, beta live evidence, manual PR | `promotion-policy.yml`, draft PR #37 | Document separate authorization |
| Mailcow requires second independent Gate/Milter | Native authenticated Submission -> Postfix -> Rspamd -> Lua -> Engine | `adapters/mailcow/mailcow_setup.py`, `adapters/mailcow/rspamd/opensigweave.lua` | Already compliant, no code change |
| Mailcow needs host PyMilter, proof systemd services or a new container | No such additional Mailcow mailflow dependency; optional policy-sync timer retained | `adapters/mailcow/mailcow_setup.py`, `scripts/systemd/` | No component deleted or installed |
| Experimental Postfix compatibility tests are a mandatory second Mailcow gate | Research tests remain optional/path-filtered and never substitute real Mailcow acceptance | `postfix-milter-compat.yml`, `tests/test_independent_milter_audit.py` | Tests retained; CI left intact |
| Missing both enforcement Lua modules must always reject SMTP | Accepted, documented residual config risk; guard and monitoring cannot guarantee detection | `adapters/mailcow/rspamd/opensigweave_guard.lua`, `MAIL_USAGE_ACCEPTANCE_MATRIX.md` | Correct old unconditional blocker wording |
| Monitoring is required to accept mail | Diagnostics and notifications are operational, not SMTP enforcement | `core/adapter_monitor.py`, `core/monitor_scheduler.py` | Explicit responsibility boundary |
| Versioned `/api/v1` is a public stable adapter SDK | Versioned contract remains **internal for Release 2** | `core/engine_contract.py`, `ADAPTERS.md` | Clarify without breaking existing endpoint |
| Adapter selects signatures and resolves LDAP | Core/Engine owns identity, rules, rendering, rotation; adapter handles trusted transaction and MIME | `core/engine_service.py`, `adapters/mailcow/rspamd/opensigweave.lua` | Document ownership |
| Saving desired Failure Policy changes Postfix | Host policy changes only after verified operator application and live validation | `core/domain_failure_policy.py`, `adapters/mailcow/sync_domain_policy.py` | Preserve separation |
| System-generated outbound mail is already signed | Injector requires `task:get_user()`; safe eligible systemmail path remains unimplemented/unverified | `adapters/mailcow/rspamd/opensigweave.lua`, `tests/test_rspamd_contract.py` | P1 gap retained for later prompts |
| Application or Mailcow update tests prove all legacy recovery | Existing offline update/rollback logic still needs representative upgrades and cross-host restore | `scripts/update_manager.py`, `adapters/mailcow/mailcow_setup.py`, `CROSS_HOST_RESTORE_DRILL.md` | No false live certification |
| Successful current CI completes Release-2 security approval | Final actual GHCR registry manifest digest scan and approved release evidence still required | Issues #14, #34 and #36 | Leave all open |

## Component responsibility contract

1. **Core and data:** FastAPI, PostgreSQL, Alembic, LDAP/OIDC, domains,
   signature catalog, selection, rotation, rules, schedules, audit.
2. **Engine service:** shared normalization, rendering/sanitization and
   **internal** request/result/error contract. Do not fork signature selection
   into the mail-server-specific adapter.
3. **Transport adapter:** Mailcow Lua performs authenticated sender context
   handling, parsed MIME rewrite, placement and technical error mapping.
   Postfix/PyMilter and Stalwart remain experimental integrations.
4. **Mailcow host:** `mailcow_setup.py` manages release-pinned Rspamd assets,
   delimited config, protected local policy snapshot and optional synchronization
   timer; it must not alter inbound port-25 behavior or launch a second mailflow.
5. **Administration/observability:** desired settings, read-only status and
   optional alerts; no mail acceptance dependency on monitoring success.

## Deferred acceptance and risks

- Systemmail sender/provenance classification must not use a spoofable `From`
  or indiscriminately sign inbound, null sender, DSN or bounce messages.
  Scope and automated negative tests are required before implementation.
- Full real Mailcow SOGo/Thunderbird/Outlook, MIME/CID, final recipient DKIM,
  Rspamd/Engine failure, authenticated listener isolation, upgrade/rollback,
  backup/cross-host restore and realistic single-instance load remain open.
- Even with `Failure Policy = Enabled`, simultaneous loss of all OpenSigWeave
  enforcement modules in an otherwise healthy Rspamd can pass unsigned mail.
  This is an accepted operational residual risk; **do not claim universal
  fail-closed safety**.
- `beta` may advance only by its existing automated verified promotion.
  `main` and Release 2 remain unapproved. No changes were made to
  `OSW-TEST-01`. Issues #14, #34 and #36 remain open.

**Next:** Prompt 03 — refine internal adapter capabilities and technical
error semantics only where actual gaps are demonstrated.
