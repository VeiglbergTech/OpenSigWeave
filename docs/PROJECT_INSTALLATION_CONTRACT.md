# OpenSigWeave — installation, updates and onboarding contract

> **Managed source checkouts with osw.sh** use [the unified lifecycle](UNIFIED_LIFECYCLE.md).
> Use `./osw.sh install --beta` on approved Beta, `./osw.sh update` for the
> recorded channel and `./osw.sh repair` for the installed revision.
> Stable deployment and channel changes remain blocked. Separate install.sh
> and update.sh examples below apply only to older releases or bundles that ship them.


> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


**Project-wide product requirements.** Changes to the installer, updater,
mail adapters, admin portal and docs MUST preserve this contract. Do not
silently weaken it or count optional diagnosis as a required installation step.

## Installation: at most four copy/paste blocks

A fresh installation must require no more than **four terminal copy/paste
sections across the OpenSigWeave host and the mail server combined**.
Prerequisites such as Docker, firewall rules and DNS must be documented
upfront and not disguised as extra installer steps. Never claim that external
infrastructure setup is automatic when it is not.

**Counted ordinary Mailcow path:** (1) verified stable core download/installer
as one terminal block on the application host; (2) release-verified Mailcow
adapter preparation/diff with interactive confirmation as one mailserver
block; (3) explicit Mailcow adapter activation as one mailserver block.
**Three blocks total**, with one remaining within the four-block limit.
The browser's one-time administrator setup and mailserver selection happen
in the protected web wizard, not in additional terminal blocks. Docker,
private HTTPS reverse proxy, DNS and firewall prerequisites are external
infrastructure work documented before installation, not hidden commands.

Use an interactive, restart-safe installer that automatically creates secrets,
pulls the approved image, applies migrations and starts services. Configuration
of the local administrator and mail server belongs in a protected first-run
admin wizard, not additional terminal blocks. A one-time admin bootstrap token
must be required before the administrator account is created. The setup endpoint
must be unavailable once initialized, and never rely on a publicly accessible
unauthenticated default password.

The wizard should:
1. Set administrator email and password on first login/setup.
2. Select the mail-server type and adapter.
3. Display only the relevant server-side configuration instructions, with
   no more than the remaining total copy/paste block budget.
4. Verify the authenticated Engine connection before marking the
   configuration step complete; the SMTP/signature acceptance must remain
   explicitly **unverified** until separately evidenced by real mailflow.
   Setup completion is not SMTP completion.

Supported adapters and unavailable capabilities must be labeled truthfully.
Do not claim universal mail-server support merely because the core is
adapter-neutral.


## Explicit disposable beta rehearsal (not a stable release)

Only the existing, CI-promoted `beta` branch is eligible. A beta checkout
is **never** a Git-free published stable installer, and must not pull the
moving `alpha` GHCR image: `compose.build.yaml` builds locally from the
exact checked-out revision. Use a separate directory and Compose project,
private test DNS and mailboxes, and no existing production volumes. For a
disposable **development/test host**, after setting up Docker and a private
HTTPS reverse proxy, one example is:

```bash
git clone --branch beta --single-branch https://github.com/VeiglbergTech/OpenSigWeave.git opensigweave-beta-rehearsal
cd opensigweave-beta-rehearsal
./install.sh --channel beta --disposable-rehearsal --hostname beta-lab.example.test --allowed-hosts beta-lab.example.test
```

This beta rehearsal is a **separate path**, not a substitute for the approved
stable `main` installer. The explicit `--disposable-rehearsal` switch is
required for **fresh** beta installations. It generates an independent
`COMPOSE_PROJECT_NAME=osw-beta-<random>` inside the private .env, separating
named Docker volumes and container names from an ordinary installation.
The command rejects inherited `COMPOSE_FILE`, `COMPOSE_PROJECT_NAME`,
`DOCKER_HOST` and `DOCKER_CONTEXT` overrides. It must run on a dedicated
disposable Docker host; existing beta deployments without this marker are
legacy installations and must not be described as isolated. The default
127.0.0.1 bind is suitable only when
the test HTTPS proxy runs on the same host; specify a protected private
interface bind interactively for a proxy on another host. Do not copy
production `.env`, volumes, secrets, mail identities or adapter settings
into the rehearsal host. Do not point any live mail server at it. Since
unreleased beta source builds lack an approved published release tag, the
normal release-pinned Mailcow adapter commands are **intentionally
unavailable** in that image; do not make up a public download route for it.

## Emergency local administrator recovery (not normal onboarding)

After a browser-created local administrator exists, an authorized Docker
administrator can recover that account from an **interactive console**
without re-enabling `/setup` or creating a default administrator:

```bash
docker compose exec opensigweave python scripts/recover_local_admin.py --confirm-offline
```

The password is entered twice through hidden terminal prompts, never in the
command or a logged environment variable. The script refuses noninteractive
execution and missing accounts; it updates only the existing local database
password hash. This is an emergency action and **not** an additional
copy/paste block for normal installation. For older accounts defined only
in the protected host `.env`, use the established encrypted configuration
recovery procedure rather than creating a second administrator.

A password reset does not automatically revoke every already signed
browser-session cookie. If account compromise is suspected, rotate the
application session secret through a separately planned, backed-up
maintenance operation and recheck all dependent configurations. Keep an
offline backup of the protected `.env`, and do not publish the one-time setup
code or administrator password.

## Update: at most two copy/paste blocks

- `./update.sh` selects the **latest published main release** (including a
  pre-release if that is the only published main release), retrieves its exact
  Git release tag/commit and uses the matching GHCR image. Never use an
  arbitrary current main commit with an unrelated moving image tag.
- `./update.sh --beta` retrieves the latest `beta` branch commit, ensures
  the local source matches that commit and **builds the beta image locally**.
- Update must be restart-safe and idempotent on clean, valid installations,
  preserving PostgreSQL volumes, signatures, secrets and configuration.
- Never silently downgrade the database, reset Git history, switch to
  unrelated repository origins, force-update branches, or roll back code
  after a possibly applied schema migration.
- Keep meaningful `--check`, `--dry-run` and recovery diagnostics without
  requiring extra copy/paste sections for an ordinary update.
- Any incompatibility preventing safe one-command updates is a product bug:
  report it, do not claim that skipping checks makes updating always safe.
- Installation and updates must remain functional independently of whether
  adapter health monitoring is enabled.

## Mail-server changes and health monitoring

Minimize changes to Rspamd and other mail servers. The core owns common
configuration/monitoring. A mail adapter implements only its minimal necessary
injection/hook functionality. **No Docker socket inside the web application.**

Admin > System must own:
- monitoring enabled/disabled,
- interval/frequency (validated bounds),
- adapter selection, connection details and last result,
- clear distinctions between reachable, module configured/registered,
  actual signing proven and unknown.

No heartbeat in an idle mail system is proof of failure. Health checks are
**observability**, not fail-closed enforcement if all adapter modules disappear.
Checks must not expose controller passwords, Docker credentials, or unrestricted
server-side HTTP requests; no outbound public controller exposure is required.

## Branch policy

Only `dev`, `beta`, `main`. Work on `dev`. Promotion and release images
are governed by existing CI and approval policy. Do not create additional
feature branches without explicit instruction.

## Acceptance

- CI unit tests for update mode selection, release tag/commit/image consistency,
  branch-source transitions, interruptions, and recovery.
- Browser tests for first-run onboarding, permissions and CSRF.
- Monitoring tests for enabled/disabled, interval changes, adapter unreachable,
  module missing, and unknown status.
- Operator verification of actual SMTP injection (not just health checks).

## Release-2 native HTTPS first-install choice

A new interactive `./install.sh` selects native or existing reverse-proxy mode. `./install.sh --native-https` explicitly requests native first-install and offers free host HTTP/HTTPS ports with exact confirmation. A non-interactive default retains proxy mode to avoid unexpected exposure. Existing managed settings, host port mappings and TLS termination are not automatically switched or renewed by reinstalling/upgrading. The native HTTPS mode reuses the same app container (internal HTTP 8085/TLS 8443), the existing PostgreSQL container and one additional persisted TLS named volume; it is not an additional mandatory terminal block or service. The published alpha does not include this unreleased native functionality; see [NATIVE_HTTPS.md](NATIVE_HTTPS.md).
