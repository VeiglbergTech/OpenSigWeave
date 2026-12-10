# OIDC group mappings and browser sessions (Release 2 development)

The Identity Providers administration tab contains **Group mappings** and **Session management**. All changes require an administrator and use existing same-origin CSRF protection. No mail adapter is involved.

## OIDC groups

* Choose an existing OIDC login provider, create an exact (case-sensitive) group claim value, and map it to one of the roles returned by the backend. The currently supported roles are `signature_user` and `administrator`. A group is denied until an enabled mapping exists.
* Edit, enable, disable or delete mappings in the Web UI. Every protected HTTP operation and the live WebSocket authorization guard rechecks current provider-scoped roles. A removed or downgraded mapping revokes access without relying on cached directory attributes.
* Authentik installations that already have both an API URL and an API token may use the optional group picker. Suggestions come from a bounded HTTPS Authentik group-list call; **only a validated OIDC ID-token/userinfo claim** authorizes a login. The picker may not match customized claim mappings.
* No API token is needed for normal OIDC group mapping. Other providers, or Authentik without configured API access, use the manual exact-value field.
* Changing an identity provider's group mapping does not change the provider's source directory memberships; new membership changes are picked up when an identity is authenticated again. Disabling/deleting a mapping takes effect for current sessions on their next guarded request.

## Browser sessions

The administrator configures **only** the absolute session lifetime and whether **Stay signed in** is offered. Available lifetimes: 15/30 minutes, 1/8/24 hours, 7/30 days. New and upgraded installations default to **1 hour** and the checkbox is initially disabled.

* The same settings apply to local setup/admin, LDAP and OIDC logins. Session-only cookies omit `Max-Age`; opting in on the login page produces a persistent cookie with `Max-Age` no greater than the remaining absolute lifetime. Actual browser session-cookie deletion depends on browser session-restore behavior.
* Cookies remain signed, `HttpOnly`, `SameSite=Lax`, and `Secure` with the default `SESSION_COOKIE_SECURE=true`. Deploy authenticated users only behind trustworthy HTTPS. Cookie contents are signed, **not encrypted**; never put passwords, API keys, OIDC access tokens or refresh tokens in the cookie.
* Every new login is registered in the database with a random session identifier; only its SHA-256 digest is stored. Logout deletes its session row. A copied signed cookie cannot authorize after deletion. If storage is unavailable, authenticated operations fail closed; an unsuccessful revocation is reported rather than silently confirming logout.
* Authorization expires at the earliest of: the immutable issuance-time ceiling, the **currently configured** administrator duration, the provider token/ID-token expiry for OIDC, or a server-side session revocation. No idle timeout and no implicit refresh. Increasing the configured duration cannot extend an already issued cookie. Reducing the duration cuts short existing new-style sessions immediately.
* OIDC authorization carries the Stay signed in choice through signed transient state and validates the fresh callback. An existing Authentik SSO cookie might allow a **new** login flow without another password prompt, subject to the provider's own authentication policies; that is not an extension of the old OpenSigWeave session. OIDC Access/Refresh tokens are not stored in cookies or refreshed by OpenSigWeave.
* Compatibility: old signed browser sessions are never extended beyond their previous one-hour absolute lifespan. Legacy cookies without issuance metadata keep their original one-hour signed-timestamp limit. Existing sessions are not upgraded into persistent logins.
* Expired server-side session rows are pruned on subsequent successful logins. Operators may also prune `browser_sessions` entries with `expires_at` earlier than the current Unix timestamp.

## Migration and validation

Alembic revision `0025_browser_sessions` adds `browser_session_settings` and `browser_sessions` after `0024_oidc_group_roles`. No grant mappings are automatically seeded.

Regression coverage: `tests/test_oidc_role_mapping.py`, `tests/test_browser_session_settings.py`, `tests/test_auth_browser_ui.py`, the existing authorization, browser, CSRF and runtime suites. Real Authentik login, browser shutdown behavior and cookie persistence across browser restarts still require an integration environment to confirm. Do not treat passing mocked OIDC tests as an end-to-end IdP acceptance result.

No release is authorized by this development-only change.
