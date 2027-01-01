# Release 2 — native HTTPS installation (development; not production-approved)

> **Managed source checkouts with osw.sh** use [the unified lifecycle](UNIFIED_LIFECYCLE.md).
> Use `./osw.sh install --beta` on approved Beta, `./osw.sh update` for the
> recorded channel and `./osw.sh repair` for the installed revision.
> Stable deployment and channel changes remain blocked. Separate install.sh
> and update.sh examples below apply only to older releases or bundles that ship them.


> See [verified pre-documentation CI and remaining manual acceptance](RELEASE_2_DOCUMENTATION_STATUS.md) and [R2-26](RELEASE_2_ACCEPTANCE_MATRIX.md).

**Status:** Implemented. All source CI and the disposable native HTTPS Docker TLS/redirect/restart test passed at the *pre-documentation* SHA `0f8bc29c928e83355436c8be3e5b8d5e769fc96f`. The final documentation commit still needs its own CI; the real host installation, migration and Release-2 acceptance are pending. This feature is **not part of the published 2026.11-alpha image**. Do not copy these settings into a deployed alpha installation.

## Mandatory native HTTPS for new installations

* **Fresh installation**: `./osw.sh install --beta` or the legacy `./install.sh` always selects native HTTPS. One OpenSigWeave application container serves TLS on internal **8443** and a minimal redirect-only HTTP listener on internal **8085**; PostgreSQL remains the separate database container. No reverse proxy, auxiliary container, systemd service, or host OpenSSL/cryptography installation is required. The application image already depends on Python `cryptography`.
* **Trusted external proxy**: Enter the **immediate proxy IPs/CIDRs** in the installation wizard when prompted; an empty response means none. The proxy must connect to the portal using HTTPS. The installer validates the networks and never accepts a trust-everyone `/0`. There is no fresh-install `--proxy-mode` or insecure HTTP-only application mode.
* **Existing legacy installations**: Already configured reverse-proxy-only instances retain their prior settings when inspected or updated. Automatically converting a deployed proxy listener into native HTTPS would risk breaking its routing and certificate trust; an explicit, backed-up migration is required instead. Headless first installation refuses to guess network exposures or proxy trust.

## Native mode first install

1. From a dedicated, unconfigured Release-2 development or disposable test checkout, run `./osw.sh install --beta` (or `./install.sh` in a verified Beta source checkout) in an **interactive** terminal. Supply a resolvable public portal hostname and explicit allowed hosts (no schemes, ports or wildcards).
2. The bind IP question defaults to `0.0.0.0` for native mode (all IPv4 interfaces; select a private address to restrict exposure). This is a sensitive networking decision. Confirm host firewall policy independently; the installer **never changes firewalls or third-party listeners**.
3. Before writing `.env`, the installer inspects running Docker host-port publications and reads host TCP listener state (including relevant IPv4/IPv6 wildcard listeners) without binding a socket. It suggests HTTP **80 → 8080 → 9080…** and HTTPS **443 → 8443 → 9443…**; existing listeners are not touched. You may enter another port 1–65535. Both selections are individually validated and require typing exact `YES` at a final confirmation. Recommendations are only preflight snapshots; Docker Compose checks the definitive port claims.
4. A protected `.env` records `APP_WEB_MODE=native`, `APP_HTTP_PORT`, `APP_HTTPS_PORT`, legacy-compatible `APP_PORT` (equal to HTTP), the validated host bind IP, and `COMPOSE_FILE=compose.yaml:compose.native-https.yaml`. For IPv6, `APP_DOCKER_BIND_ADDRESS` uses bracketed Compose syntax. The native overlay adds **only** HTTPS port publishing and one persistent named certificate volume.
5. The application generates a P-256 self-signed X.509 server certificate on first start, including DNS SANs for the configured allowlist, `localhost`, loopback addresses and the non-wildcard bind IP, if provided. Certificate and private key reside in `opensigweave-tls` at `/app/tls/server.crt` and `/app/tls/server.key`. The container runs as UID 10001, with read-only root filesystem, a private `0700` directory and `0600` key. Neither file is replaced on a normal restart or image update. Missing half-pairs, unexpected permissions, mismatched key/certificate, missing SANs and expired certificates **fail closed** and need administrator recovery.
6. The installer reports `https://<allowed-host>[:nonstandard-port]` and the certificate **SHA-256 fingerprint** and expiration date. A browser displays a trust warning for the self-signed certificate. Verify the fingerprint through an independently controlled channel before trusting it. Public production-facing deployments should use a valid certificate and separately reviewed operational renewal.
7. Native HTTP accepts only GET/HEAD and issues a host-allowlisted 308 redirect to the configured HTTPS host and port. The safe redirect retains only fixed paths `/login` or `/setup`; other paths redirect to `/`, and query strings are discarded. It never forwards HTTP bodies or login POST requests to the application. Do **not** enter credentials on an HTTP URL: a client can transmit HTTP request bytes before receiving any redirect. On the HTTPS listener, browser setup, login, secure session cookies, CSRF, trusted-host and header policies remain active.

## Existing configurations and upgrades

Do **not** change an existing `.env` from `proxy` to `native` merely by inserting two variables. Such a migration needs a reviewed backup, a verified compatible image, new port and DNS/firewall checks, a Compose config dry run, a certificate ownership check and a reversible maintenance window. The installer and updater must never silently rewrite an existing reverse proxy, certificate, `APP_PORT`, or bind address.

For native first installs, `docker compose` automatically reads the generated `COMPOSE_FILE` entry. The managed `./install.sh` and `./update.sh` wrappers select the same overlay when native mode is set in the protected configuration. There is still exactly one application container and one PostgreSQL container.

Before applying an update, preserve the `.env`, the native certificate **and private key** (especially if clients pin it), PostgreSQL and signature data through the relevant documented encrypted-backup/restore procedure. The TLS volume is separate from application backup data; do not assume normal application snapshots include it. After updating, check the unchanged fingerprint, `/readyz` over verified TLS, HTTPS login, HTTP redirect and port ownership. An altered/expired certificate requires a planned replacement; there is no silent automatic renewal in this implementation.

A custom publicly trusted portal certificate may be installed by an administrator as the matching `server.crt` and `server.key` in the protected TLS volume **before application startup**. The runtime validates SANs and key matching and will not overwrite a complete valid pair. Rotate both files together with appropriate permissions and plan a container restart. The server certificate is **only for portal HTTPS**: it is not the separately designed mail-adapter mTLS identity and should not be reused as a client certificate or adapter trust root.

## Read-only operational diagnostics

From the same authorized checkout:

```bash
./generate_config.sh --check
docker compose config --quiet
docker compose ps
docker compose exec -T opensigweave python scripts/web_runtime.py --certificate-status
```

This last command outputs only the public certificate fingerprint and expiry; it does not print the private key. Inspect the redacted outputs of `docker compose port opensigweave 8443` and `docker compose port opensigweave 8085` to confirm host mappings. A successful configuration check does **not** prove successful real HTTPS browser access or external mail-adapter TLS trust.

## Unresolved checks before Release 2 acceptance

* Baseline exact-SHA dev CI and disposable Docker TLS/redirect/restart passed; the **next documentation SHA** needs separate full CI. Interactive browser onboarding, first-install real port 80/443 and Mailcow Engine TLS trust remain separate isolated acceptance cases.
* Interactive first install, repeated install, real port 80/443 and 8080/8443 NAT mappings, IPv6 listeners and reversions must be rehearsed on a **disposable host**.
* A self-signed certificate does not become trusted by Mailcow, an administrator's browser or OIDC automatically. Enrollment/trust must be deliberate. Never disable TLS verification in clients.
* Custom certificate replacement and expiration recovery require an explicit operator procedure and a safe backup; there is no unattended self-signed renewal yet.
* This feature does not authorize changing `main`, OSW-TEST-01, or the real mailserver or closing Release-2 blockers #14, #34 and #36.
