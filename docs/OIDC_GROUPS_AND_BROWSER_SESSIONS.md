# Browser sessions and identity-provider Web Interface roles

> Development implementation for Issue #56, PR #75. Neither automated tests
> nor a successful PR merge replaces real Authentik browser acceptance.

## Scope and separation

OSW authenticates Web Interface users through a verified local administrator,
LDAP / Active Directory, or OIDC (including Authentik). Group-to-role mappings
and browser-session policies are scoped to the **actual authenticated provider
ID**. The domain selects its allowed authentication provider, but never chooses
a policy merely because a caller presents an email address. User Provisioning
provider settings and provisioning group mappings do not control sessions or
grant Web Interface roles.

Local login, including the independent emergency administrator, uses a fixed
one-hour policy without Remember me. It has no Web Interface session settings.
Legacy policy write endpoints are read-only (writes are denied).
For OIDC and LDAP, use **Identity Providers → Web Interface → Edit Identity Provider
→ Browser Session Settings**. No external global policy exists after migration.
An administrator must be authorized to view or change these settings.

## Two independent absolute durations

Each external provider policy contains **Standard session duration**, **Enable Remember me**,
and **Remember me session duration**. The latter must be strictly greater than
the standard duration whenever enabled. Supported values are 15 minutes,
30 minutes, 1 hour, 8 hours, 1 day, 7 days and 30 days. The Web Interface filters out all extended choices that are not strictly longer than standard. At 30 days standard, Remember me is unavailable. When disabled, the extended duration is hidden, disabled and omitted from writes; the server rejects changes to its dormant value. Enabling or changing the standard duration while enabled selects the next valid duration if necessary.

- Both session types use persistent signed, HttpOnly, SameSite=Lax cookies;
  HTTPS deployment uses Secure cookies. Browser restarts and subsequent
  requests do not extend the fixed issue-time expiry.
- When Remember me is enabled, successful authentication first redirects to
  **Stay signed in?**. The page shows the provider's actual durations and
  **Yes, stay signed in** / **No, continue normally** buttons. Choose Yes only
  on a trusted device. When disabled, standard login bypasses the page.
- Until a choice is confirmed, the browser holds no authorized OSW session.
  A five-minute encrypted server-side pending-authentication record, random
  browser-bound handle, separate CSRF token and one-time conditional database
  consumption guard against replay and simultaneous completion.
- The final session carries a random identifier. Only its SHA-256 digest,
  provider binding, issue time, type and absolute expiry are stored in the
  session registry. Logging out deletes the record; copied cookies are
  rejected thereafter. A database outage fails closed.
- Shortening a policy may immediately shorten already-issued sessions.
  Extending settings never extends existing absolute expiry. Disabling
  Remember me subjects existing remembered sessions to the standard limit
  (and never grants extra time). Policy changes during the selection prompt
  are evaluated again before finalizing.
- Disabling or deleting a provider invalidates its active and pending
  sessions; it never falls back to another provider's policy.

## OIDC tokens are not OSW sessions

At **authentication time**, Authlib validates the OIDC authorization flow and
ID-token signature, issuer, audience, state, nonce and expiration using the
provider discovery/configuration. Callback input and user groups are validated;
expired access or ID tokens cannot initiate a new OSW session. An expired
access token may not be reused to access an IdP API.

After successful authentication, the ordinary expiry of external access/ID
tokens **does not** terminate the fixed OSW browser session. For example,
a five-minute OIDC token may establish an eight-hour standard OSW session or
24-hour remembered OSW session. These are three different stateful entities:

| State | Owner | Controls |
| --- | --- | --- |
| OSW browser session | OSW database / signed browser cookie | Portal/API/WebSocket access, absolute OSW lifetime and local revocation |
| OIDC access/ID token | External identity provider | One-time validated authentication proof and IdP API access |
| IdP SSO session | External identity provider | Whether a *new* redirect flow prompts for credentials |

OSW never places access tokens, refresh tokens, passwords or signing keys in
browser cookies. Signed cookies are not encrypted; the short-lived pending
record containing verified claims is encrypted at rest (AES-GCM).

## Roles and revocation

Five Web Interface roles are supported: Administrator,
Signature administrator, Auditor, User, and Backup administrator.
Explicit per-provider group mappings grant roles; no matching mapped
roles means access denied. Multiple mapped roles are additive.
Provisioning membership does not grant Web Interface access.

Every protected HTTP request and the WebSocket guard checks the current
OSW session, provider activation, domain assignment and provider-scoped role
mappings. Mapping removal and provider disablement affect the next guarded
operation (open sockets are periodically revalidated). Explicit OSW logout
revokes its registry record server-side. The local emergency administrator
never depends on an external IdP being online.

**External account disablement, deletion, and remote group changes are not
monitored continuously.** Without a trusted IdP back-channel logout or
implemented revalidation feed, OSW learns these only during a subsequent
OIDC/LDAP login or suitable identity revalidation. A prior Authentik SSO
cookie might silently authenticate a *new* OSW session; that is not an
extension of a revoked OSW session. Do not promise immediate external
revocation without verified IdP signals.

## Alembic migration and rollback

Revision `0030_idp_browser_sessions` is additive and follows
`0029_domain_image_mode`. It retains the old browser-session-settings
singleton as the **local** policy and copies its previous duration and
Remember-me availability into individually seeded policies for each existing
IdP. A permitted longer duration is selected from the supported duration
list; new IdPs start at one hour, with Remember me off and an eight-hour
preconfigured extension. These are migration-compatible defaults rather
than promised production durations.

Existing issued session records are not extended. Old signed cookies retain
their previous absolute ceiling; new sessions use provider-specific bounds.
The migration preserves all historical Alembic scripts and unrelated
provisioning tables. Before an upgrade, verify and back up the local recovery
account and PostgreSQL. Re-running Alembic head must be idempotent.
A downgrade is blocked if distinct provider policies cannot be represented
by the historic global policy, if pending authentications exist or if
extended issued sessions would be lost. Prefer a verified fresh-target restore
for incompatible rollback. See [UPGRADE.md](UPGRADE.md).

## Tests and operational diagnosis

Run `PYTHONPATH="$PWD:$PWD/src" python -m unittest discover -s tests -v`,
plus CI's existing JavaScript, PostgreSQL migration, Docker, browser and
security suites. Regression coverage includes standard/extended cookie
persistence, short OIDC token vs long OSW lifetime, policy shortening,
invalid provider IDs, server-side revocation, pending CSRF/replay, and
provider isolation. The code controls do not substitute for real Authentik
sign-in, mobile/desktop browser restart, LDAP, role revocation or WebSocket
checks on a configured environment.

When an OSW session ends early, check its issued time, selected session type,
current Web Interface provider policy, local registry row, local domain/mapping
changes and IdP disablement. A routine external token expiry alone should
not cause OSW logout. Do not log full cookies or decrypted identities.

## Authentik setup

Configure a confidential OAuth2/OIDC provider with exact redirect URI
`https://<osw-host>/auth/<provider-id>`, trusted HTTPS discovery and scopes
`openid email profile groups`. Configure a flat verified `groups` claim
in Authentik and map exact, case-sensitive group values to OSW Web Interface
roles. An Authentik API token is optional for *group suggestions* or profile
provisioning, not a basis for browser authorization. First test local emergency
access; then use an authorized, an unauthorized, and an admin OIDC account.
Test provider disablement, sign-out and a five-minute token against longer OSW
durations before approving any beta or main promotion.


### OIDC back-channel logout

Where the provider supports signed OpenID Connect back-channel logout, configure
`https://<osw-host>/auth/<provider-id>/backchannel-logout` as its back-channel
logout URI. OSW validates the provider signature, issuer, audience, event,
issuance time and replay identifier before revoking matching sessions and
pending sign-ins. Correlation uses hashed subject/session identifiers scoped to
the configured provider. Normal token expiration does not revoke OSW sessions.
Existing sessions created before correlation was introduced require a fresh
login to participate. Remote account disablement or group changes are not
universally delivered by OIDC; configure the provider to send logout events
where supported. Provider-specific delivery must be verified in live acceptance.

Pending authentication ciphertext is bound to its individual random ticket by authenticated encryption. Replacing a pending login invalidates the previous ticket; deployments upgrading during a pending login require a fresh sign-in. Parallel consumption is covered by a two-connection regression test. The effective expiry migration removes reduced sessions on downgrade instead of restoring their earlier ceiling.

### Additional acceptance coverage

The existing Chromium integration exercises both themes, the computed branding accent and keyboard activation of the post-authentication chooser. HTTP integration tests exercise standard-cookie restart, pending WebSocket rejection and revocation of an established WebSocket on its next inbound operation. The outbound stream also checks expiry and revocation on every event or its existing 20-second heartbeat. Pending confirmation and back-channel logout failures use the shared diagnostic registry; no raw credential, token or account identifier is included in diagnostic logs. Provider-side disablement/group changes without trusted logout delivery remain a live integration limitation, not an automatic extension or a claim of immediate revocation.

Pending confirmation and final session creation share one transaction. Back-channel logout deletes pending records before issued records so a confirmation that wins the pending-row lock cannot escape the subsequent revocation. Failed confirmation requires fresh authentication. The regression covers both pending and issued records; actual IdP delivery remains a live acceptance requirement.

Revision `0033_fixed_local_session` caps existing local sessions at one hour without increasing earlier ceilings, removes outstanding local pending choices and disables legacy local Remember me. Downgrade retains reduced ceilings.
