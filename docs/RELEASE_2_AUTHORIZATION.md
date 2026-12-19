# Release 2 — identities, roles and machine access (Prompt 05)

Status: implemented on `dev`, pending exact-commit CI and real-IdP acceptance.
Scope: **one organization**, multiple managed email domains, not yet
independent multi-tenant administrator organizations. The internal adapter
contract is not a public third-party API.

## Authentication sources and trust boundaries

- **Local emergency administrator:** independent scrypt-hashed login kept
  active even when OIDC/LDAP is unavailable or a managed provider is disabled.
  Local credentials are not derived from IdP profile attributes or LDAP groups.
  Browser bootstrap remains single use; existing installations keep their
  local administrator. Secret values never appear in administrative API output.
- **OIDC / Authentik sign-in:** the configured provider validates the token,
  and the callback verifies `sub`, exact verified email, domain assignment,
  enabled provider and bounded group claims. The verified token's
  `expires_at`, if provided, caps the configured absolute browser session
  lifetime instead of extending it. An expired token cannot create a session.
- **LDAP / Active Directory:** explicit domain-specific authentication
  provider assignment and independent LDAPS user bind. Unknown, disabled or
  non-bindable accounts are denied; an unavailable provider does not
  fall back to a privileged local account. `memberOf` names are mapped
  **directly**; recursive nested-group authorization is **not** claimed.
- **Separate login/profile providers:** `authentication_provider_id`
  determines login; `identity_provider_id` supplies profile attributes.
  Missing identity attributes or stale profile caches do not authorize a
  browser session or add administrator roles.
- **Browser session:** a signed Starlette cookie, SameSite=Lax and Secure by
  default, with CSRF on state-changing calls. The configurable **absolute**
  session limit defaults to one hour (maximum selection 30 days); server-side
  registry verification and issuance time enforce the effective deadline.
  New sessions have `issued_at`; OIDC sessions also record the bounded
  `auth_expires_at` (never the access or refresh token). Malformed group
  claims, non-finite times, unknown authentication source and expired
  timestamps are rejected. Pre-upgrade cookies without a session record remain
  restricted to their original signed-timestamp one-hour lifetime.
- **Local revocation:** on protected HTTP access and on WebSocket connection/
  periodic event processing, managed LDAP/OIDC sessions revalidate current
  domain activation, login-provider assignment and enabled/type status from
  PostgreSQL. Disabling/reassigning a provider or domain therefore revokes
  existing sessions locally without waiting for their cookie timeout.
  If that database validation fails, protected actions fail with 503; no
  blanket trust is granted to unverifiable sessions. Login/logout endpoints,
  public assets and independent local recovery remain reachable.
- **External revocation limit:** deletion, suspension or group removal
  *solely at the external IdP* cannot be instantaneously detected by this
  version without back-channel logout, introspection or a directory session
  validation feature. It is bounded by the effective configured session and
  OIDC identity-proof lifetimes, potentially longer than one hour, and should
  be tested during the separate AD/Authentik acceptance. Local
  provider/domain revocation is immediate at the next protected operation.

## Server-side permission matrix

| Operation | Anonymous | Signature user | Administrator | Management key | Engine key |
| --- | --- | --- | --- | --- | --- |
| Own signature read/edit/preview (domain policy permitting) | No | Yes | Yes | No | No |
| Domain and catalog listing | No | No | Yes | Yes | No |
| Signature rules, groups, schedules, global CRUD | No | No | Yes | Yes | No |
| Global/import/export/administrator preview | No | No | Yes | Yes | No |
| Backup destinations, rules, history/download | No | No | Yes | Yes | No |
| System status, branding, adapter configuration | No | No | Yes | Yes | No |
| Identity-provider management and test | No | No | Yes | Yes | No |
| Engine signature resolution | No | No | No | No | Yes |

Machine credentials are **independent**: `X-Management-Key` authorizes only
the existing `/api/admin/` and `/domains/` administration routes. It cannot
establish a browser identity, edit a user's personal signature or call the
Engine. The separate `X-Engine-Key` authorizes Engine routes, not management.
The Stalwart hook uses its separately configured bearer credential.

Administrator permissions are global within the current single-organization
instance. Normal users are limited to their own signed-session email;
personal writes also require an enabled managed domain, allowed overrides,
and no administrator-disabled personal signature. An admin may legitimately
manage another managed domain, but `signature-users` alone never grants
cross-domain administration.

Explicit server-side guards remain in every administrator handler; the
Prompt-05 regression audit checks their existence, supplemented by runtime
negative tests for listing, import, preview, backup, configuration, status,
cross-domain access and machine-key separation. Merely hiding a menu never
authorizes or blocks the backend.

## Preserved controls and known scope limits

- CSRF token validation still gates browser POST/PUT/PATCH/DELETE.
  A valid independent management machine key can send an API mutation
  without a browser session or browser CSRF token.
- TLS verification remains enabled for Authentik and by default for LDAPS;
  existing, explicitly configured LDAP certificate-verification exceptions
  are not silently enabled or extended by this change.
- LDAP nested groups are not expanded; direct `memberOf` group names are
  case-sensitive exact role labels. No implicit substring administrator
  role escalation.
- Password hashes use scrypt, not reversible credentials. The local
  administrator and service secrets remain independent.
- Domain identity attribute fallback settings remain separate from
  authentication/authorization. The cache may help render profile fields
  but must never grant roles.
- Production OIDC/AD, revoked-user propagation, a full browser/WebSocket
  acceptance matrix, service account rotation and backup/restore remain
  separate release gates. This work does not close #14, #34 or #36 or
  authorize live tests on WAL-TEST-01.

## Disposable verification

```bash
python -m unittest discover -s tests -p test_release2_authorization.py -v
python -m unittest discover -s tests -p test_auth_config.py -v
python -m unittest discover -s tests -p test_management_api_auth.py -v
python -m unittest discover -s tests -p test_security_regressions.py -v
python -m unittest discover -s tests -v
```

All test fixtures use disposable SQLite, signed test sessions and mocks.
The full project GitHub workflow additionally exercises PostgreSQL, Docker,
the mail adapter and security scans; inspect runs for the **exact final SHA**.

## OIDC Group-to-Role-Mapping (Prompt 01, 2026-12-10)

- **Deny by default:** all new Authentik and generic OIDC logins require an
  enabled matching entry in `oidc_group_role_mappings`. No entries are seeded,
  so installing this migration does **not** silently grant a provider group
  administrator rights. Missing, empty, unsupported or malformed OIDC group
  claims are rejected at the callback.
- Administrators MUST sign in using the independent local emergency account and
  create enabled mappings **before** existing OIDC administrators can use the
  upgraded system. Existing OIDC browser cookies without the new
  `oidc_role`/`oidc_groups` assertion are intentionally denied.
  This is a deliberate access-control change, not a credential migration.
- Administrative endpoints:
  `GET /api/admin/oidc-role-mappings?provider_id=<id>`,
  `POST /api/admin/oidc-role-mappings`,
  `PUT /api/admin/oidc-role-mappings/{id}`,
  `DELETE /api/admin/oidc-role-mappings/{id}`.
  JSON fields are `provider_id`, `group_value`, `role`
  (`signature_user` or `administrator`) and `is_enabled`.
  Provider IDs must reference an existing Authentik/OIDC login provider;
  only explicitly created administrator mappings authorize administration.
  Interactive administrator mapping controls are implemented in the Identity Providers UI; see [OIDC and session setup](OIDC_GROUPS_AND_BROWSER_SESSIONS.md).
- OIDC groups are exact, case-sensitive strings in the verified `userinfo.groups`
  array; no trimming, case folding, substring matching, nesting, LDAP lookup,
  profile attributes or signature cache is used for authorization. An IdP can
  emit stable group IDs as strings by explicitly configuring the group claim;
  Authentik's default name-based claim is not assumed to be a stable UUID.
  Only strings actually present in the verified claim can match mappings.
  Providers are isolated by `provider_id`.
- With multiple matching groups, the defined order is
  `administrator` > `signature_user`. The chosen role is converted to
  the portal's internal labels; raw provider group names cannot themselves
  become portal roles.
- Every protected HTTP operation and authenticated WebSocket event rechecks
  the active mapping in the local database. A disabled, deleted or changed
  mapping (including a downgrade) invalidates the signed OIDC session.
  PostgreSQL verification failure denies access with 503; local recovery
  and independent management-machine credentials remain available.
  This does **not** detect removals at the remote IdP between logins:
  IdP-side group revocation is bounded by the currently effective OpenSigWeave
  absolute session limit and the validated token/identity proof expiry.
  The configurable maximum can reach 30 days, although provider token expiry
  often limits actual sessions to substantially less. This is not immediate
  Authentik-side revocation; see [session lifetime details](OIDC_GROUPS_AND_BROWSER_SESSIONS.md).
- Alembic `0024_oidc_group_roles` introduces only the mapping table; it
  does not alter existing users, providers, domain links or session secrets.
  The normal full PostgreSQL `pg_dump` backup/restore covers the table
  automatically. The component export/import supports the separately
  selected `oidc_role_mappings` component; the default admin export includes
  it. Imports are additive, validate provider references and role values,
  reject conflicting existing mappings and are explicit administrator actions.
  Preview before applying imports containing active administrator mappings.
- This change does not affect LDAP's existing direct-group mapping, mail
  adapters, or any production environment. It does not complete real-IdP
  acceptance and does not authorize Release-2 stable promotion.
