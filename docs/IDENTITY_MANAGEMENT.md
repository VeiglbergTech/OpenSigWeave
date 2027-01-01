# Identity and user-override management

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


## Provider capabilities and backward compatibility

The **Identity Providers** page separates **Web Interface** authentication from
**User Provisioning** directory/profile lookups. Both tables operate on the
existing provider records and filesystem-backed `.idp/<id>/.env` storage;
there is **no new provider type**. A separate additive Alembic migration now stores per-provider Web Interface browser-session policies; provisioning remains unchanged.

| Existing provider type | Web Interface | User Provisioning |
|---|---|---|
| `oidc` | OIDC login (and claims cached on verified sign-in) | No directory enumeration or scheduled synchronization |
| `ldap` | LDAP password authentication | LDAP/Active Directory lookup and directory enumeration |
| `authentik` | Optional OIDC login, if OIDC settings and client secret are configured | Authentik API profile lookup and directory enumeration |

LDAP and Authentik can appear in **both** tables because they support both
capabilities. This does **not** create a second provider. Edit/Delete operate on
the same existing identifier; deleting a provider removes it from both tables
and remains blocked while any domain references it. The provider ID is not
printed under its display name.

### Provider IDs are unique per purpose

The **Provider ID** entered in the editor is a public slug. It must be unique
within **Web Interface** and within **User Provisioning**, but a login provider
and a provisioning provider may use the same one, for example `company` for
both. A duplicate within one purpose is rejected with `OSW-IDP-013` (HTTP 409)
and by a unique database index.

Separately, every record has an immutable internal ID. It names the private
`.idp/<id>/` directory and is stored in domain assignments, group mappings,
sessions and caches. It equals the slug unless another provider already uses
that ID, in which case the server appends a random suffix. The admin API returns
both as `id` and `slug`; use `id` in API paths and references. Login and callback
URLs (`/login/oidc/<slug>`, `/auth/<slug>`) use the web slug only.

Migration `0035_provider_purpose_slugs` is additive. Existing IDs, credentials,
assignments and callback URLs do not change. Existing LDAP and Authentik records
claim their ID for both purposes, because SQL does not record how they are used.
When a new provider needs such an ID, the server releases the claim only if that
purpose is unused: no domain assignment or group entry, and for Authentik no
OIDC settings (web) or API token (provisioning). Otherwise the request is
rejected. A provider claims its ID for the other purpose as soon as it is used
for it: by a domain assignment or group entry, or for Authentik by adding OIDC
settings or an API token. This is rejected with the same error while another
provider holds the ID for that purpose. Administrative imports follow the same
rule but never release an existing claim, so an import can report a conflict
where creating the provider in the editor succeeds. A downgrade is refused while two providers share a slug, because older
releases cannot route it.

### OIDC redirect URI

For a new OIDC provider the editor fills in the redirect URI from the public
Engine URL (**Admin → System**), the callback route and the Provider ID. It
follows the Provider ID until it is edited. **Copy redirect URI** copies the
value for registration at the identity provider; **Reset to default** restores
the generated one. Without a saved HTTPS Engine URL no default is offered and
the URI must be entered manually. API clients may omit `OIDC_REDIRECT_URI` to
store the default.

The host may be changed, for example for a separate reverse-proxy name, but the
URI must remain HTTPS without credentials, query or fragment and end in
`/auth/<slug>`. The saved value is used for both authorization and token
exchange. A later change of the Engine URL does **not** alter saved URIs, since
they must match the registration at the identity provider; use **Reset to
default** and update that registration deliberately.

The two editors expose only settings needed for the selected capability.
For an Authentik provider, the provisioning editor contains Authentik API
settings; the web editor contains its optional OIDC settings. For LDAP,
the same connection and bind settings are legitimately required for both
password login and directory lookup. Non-secret settings from the other
capability are carried through unchanged on save. Empty password fields
preserve existing credentials via `IdentityProviderRegistry.save()`.
Secrets are never returned by the admin provider-list endpoint; readiness
flags only indicate whether the corresponding credential is configured.

The existing provider endpoints, OIDC callbacks, domain provider assignments,
login rules, LDAP authentication, provisioning and cached OIDC claims remain
unchanged. A legacy Authentik provider that has API credentials but no OIDC
client secret is **not** displayed as ready for web login.

## Release 2 provider editor and certificate verification

New **Web Interface** providers offer **Generic OIDC** or **LDAP / Active
Directory**. Authentik login can use Generic OIDC without a separate provider
type in the Web Interface editor. New **User Provisioning** providers offer
**Authentik** (via Authentik API) or **LDAP / Active Directory**; generic
OIDC does not provide directory enumeration. New and existing Authentik API
providers share the established secure credentials handling and API integration.
Existing combined Authentik providers are **automatically displayed as Generic
OIDC in the Web Interface table and login editor**, because their web login
already uses the standard OIDC protocol. The same record still appears as
Authentik in User Provisioning, where its API credentials provide employee
attribute lookup and directory enumeration. This is a capability-specific
presentation, **not** a destructive provider-type or database migration.
The original provider ID, OIDC callback URL, private credentials, domain
assignments and both capabilities remain unchanged. A provider with
only Authentik API credentials is still a provisioning provider, not an
automatically configured OIDC login.

The OIDC editor places Client ID / Client Secret above Discovery URL / Scope.
LDAP uses LDAPS URL / Base DN, then Bind DN / Bind Password, followed by
**Verify Certificate**. Release-2 security hardening requires certificate
verification for **all** LDAP directory searches, user sign-ins, and
enumeration; the UI setting is fixed on and API requests setting it to false
are rejected. This is a deliberate security hardening of the earlier
administrator-configurable switch: merely encrypting LDAPS while accepting
an untrusted certificate lets an attacker intercept directory credentials
or user passwords. OIDC discovery and Authentik HTTP connections continue
verifying TLS.

**Upgrade warning:** Previously saved LDAP providers whose private
`LDAP_VERIFY_CERTIFICATE` value is `false` remain on disk but **fail closed**
for directory lookups and password logins. They are not silently migrated or
reconnected insecurely. Install a trusted certificate or CA bundle on the
application host, edit the provider and explicitly save with verification
enabled; existing bind secrets are preserved. Test trust/hostname validation
before the provider becomes operational. An intentionally insecure LDAP
deployment is not a supported Release-2 configuration.

Older `LDAP_CA_CERT_FILE` values remain in private provider configuration
and are honored if verification is enabled, but are omitted from API responses
and the UI. The UI neither uploads nor replaces custom CA files. Existing
passwords, OIDC client secrets and Authentik API tokens remain private and
are retained on blank form submissions. This hardening needs no database migration.

## Managing user overrides

In Domain Management > Users & Overrides, administrators can filter and page
through an **overrides-only** list alongside the existing user directory.

* One **Remove** action is available on each override.
* Selection checkboxes persist across override pagination and search.
* **Select all** explicitly selects **all overrides for the current domain**,
  including hidden pages and filtered-out rows. The selected count always
  reflects the complete selection, not the current page.
* **Remove selected** is disabled when the selection is empty; it is the
  supported way to remove every override. A confirmation names the exact
  number selected and the domain.
* `POST /api/admin/overrides/bulk-delete` accepts
  `{"domain_name":"example.org","ids":[1,2]}`. The server validates
  administrator privileges, the domain, distinct positive IDs and the
  per-record domain scope. It deletes **only** confirmed IDs in one database
  transaction (max. 5,000 per request; the UI processes larger confirmed
  selections in sequential batches), then returns
  `deleted_ids`, `not_found_ids` and `out_of_scope_ids`.
  Missing or out-of-domain entries are never removed. On a database commit
  failure the whole batch rolls back.
* The UI reports partial results and refreshes the override and directory
  lists after every attempt. No account, domain, signature, directory cache,
  LDAP/OIDC identity, or provider record is changed.

The signature engine resolves overrides from the database for each request.
There is no effective-override cache to invalidate; after deletion the next
signature resolution uses normal domain-level and signature-rule selection.
The pre-existing single-record DELETE endpoint remains supported for older
clients.

## Verification

Run the following locally or through the **Tests** GitHub Actions workflow:

```bash
python -m unittest tests.test_identity_management tests.test_provider_purpose_slugs -v
node tests/identity_management_smoke.cjs
node tests/identity_provider_editor_smoke.cjs
```

The Python tests cover real SQLite transactions, authorization, a mixed
valid/missing/out-of-domain batch, rollback, effective-signature fallback,
credential redaction/preservation and UI structure. The Node smoke test checks
provider classification and controller-level selection/confirmation/partial
failure behavior across multiple pages and filters.

**Limits:** The override-list endpoint still returns the current domain's
complete override list (including editable HTML). The client paginates it
locally. A very large domain may therefore incur additional response size
and memory use; the bulk-delete endpoint itself is bounded to 5,000 IDs.
The connection-test endpoint remains a provider-wide health check, so a
combined Authentik provider may fail that test if one configured capability
is unhealthy even when the other works.

## Release-2 identity evidence boundary

Source tests validate domain-scoped provider configuration, local emergency administration, role separation and strict LDAPS/OIDC certificate verification. A legacy setting disabling LDAP server certificate checks must fail closed; never set verification off as an HTTPS workaround. Native portal HTTPS uses a separate **server** certificate and is not the LDAP/OIDC CA chain or a guaranteed adapter mTLS certificate. For R2-21, actual isolated login/logout, revocation, provider outage, allowed-host callback and role tests remain mandatory; never claim an external directory was contacted solely from mock tests.

## Web Interface browser sessions (Issue #56)

Provider-specific Standard session duration / Enable Remember me /
Remember me session duration controls belong to **Web Interface → Edit Provider**.
They are backed by `idp_browser_session_policies`, not the filesystem
provisioning configuration. The local emergency administrator uses the
fixed one-hour policy without Remember me or editable session settings. Resulting cookies persist across browser restarts,
until their immutable expiry or earlier revocation/policy reduction.

After a verified OIDC/LDAP login, a five-minute, single-use encrypted
pending authentication presents a duration-selection page only if that IdP
offers Remember me. OIDC token expiry at sign-in remains validated; routine
subsequent token expiry is independent of the OSW session. See
[Browser sessions and identity-provider roles](OIDC_GROUPS_AND_BROWSER_SESSIONS.md)
for migration, revocation boundaries, troubleshooting and live acceptance.
