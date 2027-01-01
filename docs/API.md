# OpenSigWeave management and engine API

This document describes the API currently implemented on the `dev` branch. Browser management endpoints use a signed, secure session established by either OIDC or the local administrator login. Administrator endpoints require membership in the `signature-admins` group or an explicitly configured machine management key. Personal signature endpoints require a browser session with `signature-users` or `signature-admins`.

State-changing browser requests require the session CSRF token in the `X-CSRF-Token` header. The web UI attaches it to its requests. Unattended administrator API calls can instead use the optional management credential described below.

## Unattended administrator automation

Set `MANAGEMENT_API_KEY` to a newly generated secret of at least 32 characters. This setting is optional; empty or unset disables management-key authentication. It must differ from both `ENGINE_API_KEY` and `SECRET_KEY`; obvious placeholder values are rejected at startup. Restart the application after changes.

Send `X-Management-Key: <secret>` on the existing administrator endpoints: `/api/admin/*` and `/domains/*`. This is a **full administrator credential**, granting read and write access including imports, provider configuration, rule changes and deletions. Use it only for trusted automations on HTTPS connections with restricted access. Store it in a secret manager, never in Git, URLs, browser JavaScript, command history or request logs. Rotate by replacing the environment variable and restarting. There are no granular scopes or key-management UI in v1.0.

For example, with the token loaded into the calling process's `MANAGEMENT_API_KEY` environment variable:

```bash
curl --fail-with-body --silent --show-error \
  -H "X-Management-Key: ${MANAGEMENT_API_KEY}" \
  https://signature.example.org/api/admin/signatures
```

Valid management-key requests to these administrator paths do not need session cookies or CSRF tokens. Browser sessions **still** require `X-CSRF-Token` for changes unless a valid management key is explicitly supplied. An invalid token never authorizes an operation. Management keys do not authenticate `/api/my-signature`, browser pages, login, or `/api/v1/engine/*`. The mail-adapter `ENGINE_API_KEY` cannot access management routes. Key-authenticated responses are non-cacheable.

For machine administration, prefer these existing REST resources over a duplicate CLI: domain management, signature catalog and versions, signature groups and memberships, rules, scheduling, branding, overrides, provider configuration, image assets, and selective import/export. The separate operator CLI supports encrypted full backups/restores; details are in [CLI/API v1.0 decisions](CLI_API_V1.md).

## Read-only system diagnostics

`GET /api/admin/system-status` is accessible only to administrator sessions or a
valid machine management key. It returns application version, UTC timestamp,
database and signature storage status, aggregate configuration record counts,
and non-secret flags for operator-managed configuration. Responses are
non-cacheable. It never returns credentials, provider configuration, user
identities or filesystem paths, writes no probe files and contacts neither
identity providers nor mail servers. Degraded status does not expose exception
details. The browser **System** tab shows the snapshot and a refresh control.
Full encrypted backup/restore, deployment secrets and MTA diagnostics remain
operator-only.

## Portal routes and authenticated WebSocket

The interactive portal uses deep-linkable paths instead of query-string state:

- `GET /` redirects a signed-in user to `/user`; old `/?view=admin&section=...` and `/?view=personal` bookmarks redirect to the appropriate canonical path.
- `GET /user` shows the personal signature workspace.
- `GET /admin` opens the administrator portal at **System**.
- `GET /admin/{tab}` opens a particular section: `system`, `identity-providers`, `domains`, `signatures`, `signature-groups`, `rules`, `branding`, `backups` or `import-export`. Unknown names return 404; non-admin users receive 403. Old `imports`/`exports` aliases redirect to `import-export`; old `scheduling` redirects to `rules`.
- Browser Back/Forward works without a page reload; direct access and reload preserve the selected section.

Authenticated browser sessions use `WS /ws/portal`, with the same signed session cookie and a required same-origin `Origin` header. Normal users do not receive diagnostic payloads; administrator-only diagnostics and change events are role-gated. Machine management API keys are **not** accepted over WebSocket. The browser sends `subscribe-status`/`unsubscribe-status`, `refresh-status`, and `subscribe-backups`/`unsubscribe-backups` JSON messages. Server events include `ready`, `system-status`, `system-status-error`, `heartbeat`, and `resource-changed`. While subscribed to status, a heartbeat every 20 seconds confirms that an unchanged status snapshot was checked; heartbeats do not carry or change policy evidence.

**Refresh Status** makes a one-time authenticated request to `/api/admin/system-status` and works while the WebSocket is disconnected. For the Mailcow policy row, the portal compares the desired policy revision and the reported revision from the same status snapshot. Synchronized requires a fresh host report, matching revisions and a successful sync timestamp. The row also distinguishes pending, out-of-sync, failed, stale and unavailable evidence. SMTP acceptance and final DKIM require separate mailflow tests.

System diagnostics are sent as an initial snapshot, after relevant writes and monitor updates, or after a manual refresh. While subscribed, the backend samples dependencies every 20 seconds to detect external changes; it sends a status frame only when meaningful status changes (excluding `checked_at`), and sends a lightweight heartbeat when the status is unchanged. Backups follow the same change-only stream for run-state transitions. The portal marks displayed status data stale after 60 seconds without a status snapshot or confirming heartbeat; transport state is shown separately from policy synchronization evidence. **There is no browser-side status or backup polling and no periodic page reload.** Existing REST APIs remain available for CRUD and machine clients. **Refresh Status** remains a one-time authenticated HTTP read, independent of WebSocket availability.

The current notification bus is in-process; with `UVICORN_WORKERS=1` (the default) all connected browser tabs receive immediate write notifications. On multi-worker deployments, backend snapshot sampling still detects status and backup changes, but list invalidations across different workers need a shared event broker before being considered cluster-wide realtime.

Reverse proxies must pass the authenticated browser WebSocket through without changing its security context. Use HTTPS for the portal and WSS for `/ws/portal`; preserve the browser `Origin` and session `Cookie`; pass HTTP/1.1 `Upgrade` and `Connection` headers; and keep the upstream read timeout above the 20-second heartbeat interval. Direct requests require the browser Origin authority to match Host. A trusted proxy can preserve the public authority in `X-Forwarded-Host`: OpenSigWeave uses that header only when the immediate proxy peer is listed in `TRUSTED_PROXY_CIDRS`, then applies the normal `APP_ALLOWED_HOSTS` check to the resulting public Host. Forwarded `http`/`https` schemes are handled by Uvicorn only from the same trusted peers; HTTPS origins require a WSS connection. Keep the proxy CIDR narrow and restrict the application port with the host firewall.

Caddy's ordinary `reverse_proxy` forwards WebSocket upgrades, cookies, Origin and `X-Forwarded-Host`. Caddy 2.11.9 rewrites Host to the HTTPS upstream authority by default; the trusted forwarded-host handling lets that deployment keep its normal configuration without a proxy-specific Host rewrite. The browser integration suite verifies authenticated status delivery through Caddy HTTPS-to-HTTPS with a trusted test CA, through a TLS-terminating HTTP upstream, and directly over HTTPS/WSS. For Nginx, define this `map` in the `http` block and set these headers in the portal's existing `location` block:

The browser integration suite also checks that status data and transport indicators remain independent from policy synchronization evidence.

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

location / {
    proxy_pass http://opensigweave;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Host $http_host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_read_timeout 75s;
}
```

Nginx forwards `Origin` and `Cookie` by default; do not strip or rewrite those headers in other proxy rules. Include the immediate Nginx peer in `TRUSTED_PROXY_CIDRS`. Keep the existing secure-cookie and portal authorization settings.

## Authentication and authorization

- `GET /login`: renders the local administrator form, LDAP email/password login and buttons for configured managed OIDC providers.
- `POST /login`: authenticates the local administrator or the LDAP provider assigned to the submitted email domain; for a managed OIDC domain it starts that provider's Authorization Code flow. Requires the one-time login CSRF token.
- `GET /login/oidc/{slug}`: starts managed OIDC login for the provider with this web slug.
- `GET /auth/{slug}`: managed OIDC callback, resolved by web slug only. UserInfo must include a subject, valid email, `email_verified: true` (JSON boolean) and a `groups` array; the email domain must still be assigned to that provider.
- `POST /logout`: clears the session; managed OIDC sessions use the provider's HTTPS end-session endpoint when available, otherwise the user returns to `/login`.

Managed identity providers are configured in the administrator portal and assigned independently per email domain: LDAP uses LDAPS password authentication; Authentik/generic OIDC uses managed callbacks at `/auth/{slug}`. The local administrator is an independent emergency account and is assigned `signature-admins` and `signature-users`. All installations require `LOCAL_ADMIN_EMAIL`, a scrypt `LOCAL_ADMIN_PASSWORD_HASH` and explicit `APP_ALLOWED_HOSTS`. There is no global OIDC client or `/auth` callback.

For Authentik, the default `profile` scope mapping provides group membership. The custom `opensigweave` scope mapping must provide `email_verified` as a JSON boolean and an `attributes` object. Authentik 2025.10 and newer no longer assert email verification by default; see the README for the required mapping and user attribute configuration.

These are **internal portal group labels** (and the existing LDAP-role convention); external OIDC groups must first pass explicit provider-scoped role mapping and cannot grant roles merely by matching these names:
- `signature-users`: normal portal access and personal signature endpoints.
- `signature-admins`: administrator access.


### Release 2 OIDC group mappings and browser sessions

All of these endpoints require an authenticated administrator with a current server-validated session, or the separately configured management-machine credential where that API authentication is supported. Browser writes require `X-CSRF-Token`.

- `GET|POST /api/admin/identity-providers` and `PUT|DELETE /api/admin/identity-providers/{id}` manage providers. On creation `id` is the requested slug; `configuration_section` (`web` or `provisioning`) selects the purpose in which it must be unique (otherwise HTTP 409, `OSW-IDP-013`). Responses contain the internal `id`, used in paths and references, and the public `slug`. See [Identity management](IDENTITY_MANAGEMENT.md#provider-ids-are-unique-per-purpose).
- `GET /api/admin/oidc-redirect-default` returns `redirect_uri_template` with a `{slug}` placeholder, or an empty string without a valid public Engine URL. Requires provider-configuration permission.
- `GET /api/admin/oidc-role-mappings?provider_id=<id>` lists provider-scoped mappings; the provider filter is optional.
- `GET /api/admin/oidc-role-mappings/roles` lists assignable internal roles.
- `POST /api/admin/oidc-role-mappings` creates a mapping with `provider_id`, `group_value`, `role` (`signature_user` or `administrator`) and `is_enabled`. Returns HTTP 201; a duplicate provider/group returns HTTP 409.
- `PUT /api/admin/oidc-role-mappings/{mapping_id}` updates a mapping using the same body; `DELETE` removes it and returns HTTP 204.
- `GET /api/admin/oidc-group-suggestions?provider_id=<id>` optionally retrieves suggestions from configured Authentik API access. Suggestions are never authorization evidence.
- `GET /api/admin/browser-session-settings` (also `/api/admin/local-browser-session-settings`) returns the fixed local one-hour policy, with Remember me disabled. PUT on either endpoint is denied.
- External Web Interface provider policies are edited through the provider API. Omit `remember_duration_seconds` when `offer_remember_me` is false; attempts to change the dormant value are rejected.
- `GET /api/session/status` returns HTTP 204 for an authorized portal user, HTTP 401 for a revoked/expired session. It cannot confer a role.
- `POST /logout` revokes the issuing browser's server-side session entry; other browsers keep their own independently registered sessions.

An OIDC login is **denied unless a currently enabled, exact matching group claim-to-role mapping** exists for the configured provider and domain. Signed cookies alone never grant OIDC access after a mapping is disabled, changed or deleted. The database is the authority for registered, revocable new sessions. Current-session policy and OIDC role mapping checks also guard WebSocket access, subject to the WebSocket server's event-loop recheck interval. Changes made **at Authentik** to group memberships are not re-fetched until a new OIDC login: they are *not* instantaneously revoked by OpenSigWeave. Session expiry is absolute, can be shorter than the configured duration due to the provider token expiry and is not extended by refreshing the portal.

Operational steps, upgrade compatibility and limitations: [OIDC groups and browser sessions](OIDC_GROUPS_AND_BROWSER_SESSIONS.md).

## Domain and personal override endpoints

The following endpoints require an authenticated administrator unless noted otherwise:

- `GET /domains/`
- `POST /domains/`
- `PUT /domains/{domain_id}`
- `DELETE /domains/{domain_id}`
- `GET /api/admin/overrides/{domain_name}`
- `POST /api/admin/overrides`
- `DELETE /api/admin/overrides/{override_id}`

Personal override endpoints require membership in `signature-users` or `signature-admins`:

- `GET /api/my-signature`
- `POST /api/my-signature`
- `DELETE /api/my-signature`

Personal override changes also respect the domain's `allow_overrides` policy. An administrator-disabled override cannot be re-enabled or deleted by the user.

## Signature catalog

All catalog endpoints require the administrator group.

### List signatures

`GET /api/admin/signatures`

Returns logical signatures with scope, domain assignments, active state and version count. It does not return signature HTML.

### Create a signature

`POST /api/admin/signatures`

Example:

```json
{
  "name": "Default corporate signature",
  "domain_id": null,
  "html_content": "<table><tr><td>{{ first_name }} {{ last_name }}</td></tr></table>",
  "is_active": true
}
```

- `domain_id` may be `null` for a global signature.
- `is_active` defaults to `true`.
- The submitted HTML source is stored as the immutable version source; it is allowlist-sanitized before preview and delivery.
- PostgreSQL stores the version identifier, relative path, SHA-256 hash, size and metadata.

Dynamic identity values are rendered with HTML autoescaping.

### Update signature metadata

`PUT /api/admin/signatures/{signature_id}`

Example:

```json
{
  "name": "Corporate signature",
  "domain_id": 1,
  "is_active": false
}
```

This changes the name, global/domain scope and active state. Deactivation preserves the versions and metadata but excludes the signature from selection.

### Versions

- `GET /api/admin/signatures/{signature_id}/versions`: list version metadata, hashes and timestamps.
- `POST /api/admin/signatures/{signature_id}/versions`: create a new HTML version.
- `GET /api/admin/signatures/{signature_id}/versions/{version_id}`: preview immutable HTML without making it active.
- `POST /api/admin/signatures/{signature_id}/versions/{version_id}/restore`: create a new active version from historical content, preserving the old history.
Version files are immutable and integrity-checked when read. Restoring an old version creates a **new** active version rather than replacing any historical revision. Prefer deactivation to deletion; catalog deletion is not implemented.

### Signature image assets

- `POST /api/admin/signature-assets`: administrator-only, CSRF-protected image upload (a valid machine management key may also authenticate). PNG, JPEG and WebP are supported; GIF is supported for compatibility. Maximum file size: 2 MiB. The response contains an immutable `/signature-assets/<sha256>.<ext>` URL.
- `GET /signature-assets/{asset_name}`: publicly readable immutable image, required so external mail recipients can load images without a browser session. Configure the reverse proxy to permit anonymous GET for only this path while keeping upload and other administrator endpoints protected.

The editor stores absolute HTTPS asset URLs in signature HTML; temporary `blob:` and embedded `data:` images are not a reliable delivery format. Assets reside in the persistent signature volume and are shared by older versions. Deleting an HTML image reference does not purge a shared image. See [README image deployment requirements](../README.md#signature-images-and-publicly-accessible-asset-urls).

## Signature rules

All rule endpoints require the administrator group:

- `GET /api/admin/rules`
- `POST /api/admin/rules`
- `PUT /api/admin/rules/{rule_id}`
- `DELETE /api/admin/rules/{rule_id}`

Rules are evaluated in descending priority order, with a stable ID tie-breaker. Conditions within one rule use AND semantics. A rule without conditions matches every sender.

Supported condition kinds:

- `sender_equals` / `sender_not_equals`
- `domain_equals` / `domain_not_equals`
- `group_contains`
- `claim_equals` / `claim_not_equals`
- `attribute_equals` / `attribute_not_equals`

Comparisons are case-insensitive. Negative attribute/claim comparisons match only when a value is present and **none** of its values equal the expected value (including multi-valued attributes). Missing or entirely empty attributes/claims do not match negative comparisons. Existing positive comparisons and rule priority/AND semantics are unchanged.

`claim_equals` currently evaluates selected Authentik user fields (`username`, `email`, `name`, `is_active`, `uid`, `path`, `type`). `attribute_equals` evaluates custom Authentik attributes. Rule actions are `SIGNATURE`, `GROUP` or `NONE`. `SIGNATURE` requires a signature target, `GROUP` requires a group target, and `NONE` deliberately suppresses injection.

## Adapter-neutral engine endpoint

`GET /api/v1/engine/signatures/{email}` is the existing **internally versioned** mail-server-neutral Engine endpoint. This is not a public stability promise or guaranteed third-party adapter SDK in Release 2. Current adapters use this path; the older `GET /api/signature/{email}` path remains as a backwards-compatible Rspamd alias for existing deployments. Typed internal version, trusted sender context, MIME capabilities and result states are described in [the internal adapter contract](INTERNAL_ADAPTER_CONTRACT.md), without adding or changing HTTP response fields.

The shared response shape is JSON:

```json
{
  "html": "<p>Rendered signature</p>",
  "inject_on_replies": false,
  "trim_whitespace": true,
  "strip_device_signatures": false
}
```

The endpoint is deliberately transport-neutral: it does not parse or mutate RFC 5322/MIME messages, inspect a mail-server queue, or decide where DKIM signing occurs. The adapter owns those responsibilities and MUST preserve message structure, enforce sender authorization, avoid duplicate insertion and run before DKIM signing.

## Stalwart MTA hook endpoint (experimental)

`POST /api/v1/adapters/stalwart/mta-hook`

Stalwart calls this endpoint at the SMTP DATA stage. Authenticate requests with `Authorization: Bearer <STALWART_HOOK_TOKEN>`; configure the token as an environment variable and do not store it in tracked configuration. The endpoint ignores unauthenticated sessions and never injects signatures into unauthenticated inbound mail. The envelope sender is taken from Stalwart's trusted SMTP envelope, not from the `From` message header. Stalwart must enforce authenticated sender/alias authorization independently.

The adapter uses the shared signature engine and returns Stalwart's `accept` action with optional `replaceContents`, `addHeader` and `deleteHeader` modifications. It currently supports parser-based text/plain and text/html MIME part updates, including multipart alternatives. Signed/encrypted messages and attachments are left unchanged. This integration is experimental; see `docs/ADAPTERS.md` for limitations and release gates.

## Rspamd engine endpoint

`GET /api/v1/engine/signatures/{email}` (recommended versioned path; mail-server-neutral contract). The older `GET /api/signature/{email}` route remains available as a backwards-compatible alias for existing Rspamd installations.

Requires the `X-Engine-Key` header. The key must match the application's `ENGINE_API_KEY`. The response includes rendered HTML and domain policy flags and is marked `Cache-Control: no-store, private`.

The sender email is normalized and validated. The Rspamd adapter sends the SMTP envelope sender; it also requires an authenticated SMTP user to be present in the Rspamd task. This alone does not prove that the authenticated mailbox is authorized to use that envelope sender. Mailcow/Postfix sender verification and explicit alias/delegated-send-as permissions must remain enabled.

### Per-message signature selector

The engine accepts an optional concrete-signature selector through `X-OpenSigWeave-Signature` and `X-OpenSigWeave-Signature-Code`. The Rspamd/Postfix integrations may extract the same selector from the supported body marker. Mode-based selectors are retired; the deprecated mode header is consumed by adapters for cleanup only and is not forwarded to or evaluated by the engine.

## Resolution precedence

1. An administrator-disabled user override returns no signature.
2. A validated concrete-signature marker selects that signature.
3. Otherwise, the highest-priority active schedule for the sender's domain is applied. Domain-specific schedules win equal-priority ties against all-domain schedules.
4. Without an active schedule, an enabled personal override is used only when the domain allows overrides.
5. Otherwise, the highest-priority matching rule selects a direct signature, a signature group or no signature.
6. If no rule matches, the domain template is used.

## Current limitations and verification status

- The Rspamd adapter rewrites supported `text/plain` and `text/html` leaves in parsed `multipart/alternative`, `multipart/mixed` and `multipart/related` structures, including nested MIME. Binary attachments and inline CID parts are copied unchanged. Signed/encrypted, attached `message/rfc822`, malformed or unsupported MIME structures are skipped as a whole. Lua fixtures re-parsed with Python's MIME parser provide automated coverage; real Mailcow/Rspamd SMTP integration and final DKIM validation remain unverified. See [Mailcow/Rspamd staging guidance](MAILCOW_RSPAMD_INTEGRATION.md).
- Actual Rspamd/Mailcow processing order and DKIM signing order have not been validated in an isolated end-to-end mail environment.
- Outlook marker preservation and reply behavior need testing with real client versions.
- SMTP envelope-sender authorization must be enforced by Mailcow/Postfix; `task:get_user()` is not sufficient authorization by itself.
- Application CI validates image build, Compose startup, migrations, Chromium administration workflows, a real Docker backup/fresh restore and API/regression tests. Separate Postfix-Milter compatibility CI performs an isolated SMTP delivery through Postfix with a mock engine; it does **not** exercise live Mailcow/Rspamd, real OIDC/LDAP or the production DKIM signing chain.
- CSP remains report-only pending broader browser/deployment acceptance. The CI Chromium workflow records policy-violation events and currently observes none across the exercised administration/editor paths.


## Signature groups

Administrator-only endpoints:

- `GET /api/admin/signature-groups` — list groups, domain scopes and members.
- `GET /api/admin/signature-groups/{group_id}/preview?domain_id={id}` — render a deterministic preview using the first eligible signature ID. Requires administrator access and never reads or changes per-user rotation state.
- `POST /api/admin/signature-groups` — create a group. Body: `{"name":"Corporate","slug":"corporate","domain_ids":[],"is_active":true}`. Omit slug to derive it from the name. An empty domain list means all domains.
- `PUT /api/admin/signature-groups/{group_id}` — update group metadata and domain scope.
- `DELETE /api/admin/signature-groups/{group_id}` — delete an unreferenced group. Rules referencing it must be updated first.
- `POST /api/admin/signature-groups/{group_id}/members` — add a signature with `signature_id`, positive `weight` and `is_enabled`.
- `PUT /api/admin/signature-groups/{group_id}/members/{signature_id}` — update membership weight or enabled state.
- `DELETE /api/admin/signature-groups/{group_id}/members/{signature_id}` — remove a membership.

Rules accept `action_mode: "GROUP"` together with `group_id`; `signature_id` must be null. A group tag in signature HTML uses `{{ group:slug }}`. Repeated tags for the same slug reuse one selection during that message. Selection state requires a provider-namespaced immutable identity: Authentik user `pk` or Active Directory `objectGUID`; email is never used as the group rotation key.

Migration `0014_retire_signature_modes` converts installed legacy pool rules to ordinary signature groups while retaining historical storage columns/tables only for database upgrade and rollback compatibility. Existing administrator-assigned domain scopes on compatibility groups are preserved. Current signature, rule and scheduling requests do not accept retired mode/variant selectors; legacy format-v1 imports are validated separately, and modern exports omit retired fields.


## Scheduling

Administrator-only endpoints:

- `GET /api/admin/schedules`
- `POST /api/admin/schedules`
- `PUT /api/admin/schedules/{schedule_id}`
- `DELETE /api/admin/schedules/{schedule_id}`

A schedule targets exactly one active signature or one active signature group. It may be scoped to one domain or to all domains. All-domain schedules require a globally scoped target. The time window is stored as timezone-aware UTC and uses `starts_at <= now < ends_at`. Overlapping schedules are resolved by descending `priority`; at equal priority a domain-specific schedule beats an all-domain schedule, then the most recent start time and stable ID break ties.

The web UI accepts browser-local date/time values and converts them to UTC before submission. The initial implementation supports explicit date ranges; recurring annual/weekly schedules are not part of this contract.

## Branding

Administrator-only endpoints:

- `GET /api/admin/branding`
- `PUT /api/admin/branding`

Branding stores the application name, six-digit hex accent color, optional PNG logo and optional PNG/ICO favicon in PostgreSQL. Logo uploads are limited to 512 KiB and favicon uploads to 256 KiB; the JSON request has a separate bounded 2 MiB request budget to account for base64 overhead. File signatures are checked server-side. Public assets are served through `/branding/logo.png` and `/branding/favicon`. Clearing a custom asset falls back to the bundled OpenSigWeave logo. The existing logo URLs (including `/branding/logo-dark.png` and `/branding/builtin/logo.png`) serve the bundled SVG as `image/svg+xml` when no custom PNG applies; callers must use the response Content-Type rather than the URL suffix. The built-in favicon is generated as PNG in Docker, with an SVG fallback in source-only runs. Custom uploads do not accept SVG.
