# Web RBAC and independent mail-signature provisioning (Release 2, dev)

This feature is **not a release acceptance**. Validate the final authorization,
migration and mailflow behavior against real Mailcow/SOGo and both configured
identity provider types before promoting a release.

## Web roles

Exactly five assignable web roles exist: `administrator`,
`signature_administrator`, `auditor`, `signature_user` (displayed as User)
and `backup_administrator`. Web permissions combine as the **union of explicit
capability grants**; there is no negative-role override. Unmapped or invalid
claims deny access. The emergency local administrator is isolated from IdPs.
Engine and management keys retain their separate machine trust boundaries.

| Role | Scope |
| ---- | ----- |
| Administrator | All administration, but **not** personal-signature access |
| Signature administrator | Signatures, signature groups and rules: read/write |
| Auditor | System info, signatures, groups and rules: read only |
| User | Personal signature read/edit, subject to domain policy |
| Backup administrator | System info read; backups and safe exports/imports |

## Executable permission matrix (Prompt 03)

The authoritative grants are defined in core/access_control.py. The
tests/test_rbac_prompt03_matrix.py HTTP matrix and tests/test_rbac_additive.py
capability matrix exercise role combinations. **Yes** means granted;
**No** means denied. Administrator intentionally does *not* imply User.
Personal signature operations are always limited to the caller's own address
and any additional domain restrictions.

| Capability / action | Administrator | Signature administrator | Auditor | User | Backup administrator |
| --- | :---: | :---: | :---: | :---: | :---: |
| View signature catalog, groups, rules | Yes | Yes | Yes | No | No |
| Create/edit/delete/enable catalog signatures | Yes | Yes | No | No | No |
| Create/edit/delete/enable signature groups | Yes | Yes | No | No | No |
| Create/edit/delete/enable rules and schedules | Yes | Yes | No | No | No |
| View system status | Yes | No | Yes | No | Yes |
| View/change domains and global configuration | Yes | No | No | No | No |
| Manage IdPs, browser session policy, role/provisioning mappings | Yes | No | No | No | No |
| View user directory and global overrides | Yes | No | No | No | No |
| Create/edit/delete other users' overrides | Yes | No | No | No | No |
| Read/preview own personal signature | No | No | No | Yes | No |
| Edit/remove own personal signature | No | No | No | Yes | No |
| Manage backup locations, rules, runs, downloads | Yes | No | No | No | Yes |
| Export/import signatures, groups and rules | Yes | No | No | No | Yes |
| Export/import IdPs, roles, provisioning and domains | Yes | No | No | No | No |
| Full system backup restore via Web API | No | No | No | No | No |
| Engine signing / machine-only management key | No | No | No | No | No |

The table shows role grants, not an unrestricted route guarantee: CSRF,
session validity, provider/domain checks, request shape and feature policy
still apply. Write privileges include activation and deactivation where
supported. Backup-location management is a powerful delegated operation,
but does not confer administrator identity or provider-policy write access.
Administrator exports and imports of authorization components remain
privileged; backup administrators are restricted to signatures, groups and
rules even when an archive is forged.

Authorization is enforced by HTTP route guards and the WebSocket subscription
dispatcher, not by hidden UI buttons. Unit tests exhaust all 2^5 combinations
using the union of each role's grants; the Prompt-03 integration fixture
exercises the same role sets against real FastAPI routes. An unmapped identity
is always denied. This fixture is *not* proof of a real Authentik, LDAPS,
Mailcow or SOGo installation.

To obtain both administrator and personal-signature privileges, assign both
`administrator` and `signature_user`. Neither role grants permission to sign
outgoing mail by itself.

Mappings are provider-specific, case-sensitive, exact group values. Multiple
roles per group and multiple group memberships per account are supported. LDAP
group values are those returned by the configured verified LDAPS provider;
OIDC values are from a validated OIDC login. Unknown groups, no roles, invalid
claims, provider mismatches, and disabled mappings deny access. When the
server-side role mappings change, existing managed web sessions cease to be
authorized on the next protected operation. Already-issued sessions of external
OIDC providers are **not automatically informed of external group removal**;
implement provider-side session revocation/back-channel logout or a bounded
trusted refresh strategy as part of production security acceptance.

## Provisioning for outgoing signatures

Separate `idp_provisioning_groups` records authorize outgoing signing for a
specific identity provider, independently of all five web roles. A sender can be
provisioned without an interactive web login. The mail engine checks the exact
allowlist against **fresh verified LDAP/Authentik directory membership**, never
from web session groups or persisted identity-attribute caches. Missing
authorization returns no signature when the domain permits unsigned mail;
required-signature domains fail with `PROVISIONING_DENIED` (HTTP 503, so the
existing adapter failure policy can handle mandatory signatures). IdP lookup
failure raises `IDENTITY_PROVIDER_UNAVAILABLE` and fails closed.

Generic OIDC without a trusted directory membership API cannot currently
provision mail-only senders and therefore does not grant mail signature access.
Configure an LDAP or Authentik provisioning provider for the domain.

Authentik's /api/v3/core/users/ returns group UUIDs in the groups field
and corresponding group objects with names in groups_obj. Provisioning uses
the exact names from groups_obj, checks that both lists agree, and rejects
absent, inconsistent, duplicate or malformed memberships as unavailable
directory data. Never configure an opaque group UUID as though it were a
group name. Regression fixtures verify this API shape; a real API token and
current Authentik installation must still be acceptance-tested.

The provisioning allowlist is empty following migration. **No sender is
implicitly permitted.** Configure groups deliberately before enabling the
production mail adapter. Existing signatures, overrides and user records remain
in storage if a group is removed; only outgoing eligibility changes.

## Components and backups

Full database backups include both provider mapping tables automatically.
Component exports and additive imports support `oidc_role_mappings` and
`idp_provisioning_groups` for administrator role holders. These components
include authorization data: sharing the archive is sensitive. Backup
administrators can import/export only `signatures`, `groups`, and `rules`
through the Web API. Domain configuration, identity providers, role mappings
and provisioning groups require full administrator permission. Full encrypted
backups can contain secrets/authorizations and must be treated accordingly;
this role does not grant a privileged full-restore endpoint.

## Upgrade notes

The Alembic migration `0026_additive_roles` changes the group-to-role unique
key to provider/group/role, expands the role constraint, and creates the
provisioning allowlist. It does not seed mappings or remove old ones. Existing
`administrator` and `signature_user` mapping rows remain unchanged.
Old role-bearing session cookies are invalidated; users must sign in again.
Downgrade refuses to discard multi-role mappings or newly assigned roles.

The initial installation after upgrade is **fail closed for outgoing mail
signature provisioning**. Do not upgrade a productive mail-signature sender
without preflight checks, backup/restore proof, allowlist configuration,
mandatory-signature failover verification and acceptance testing.

## Isolation of Web Interface browser-session policies

Browser session duration is resolved only from the verified Web Interface login
source and the immutable identity-provider ID. It is not a Provisioning
setting, group assignment, profile lookup or email-domain-derived fallback.
Local administrator and emergency access have a fixed one-hour policy without Remember me or editable settings. Policies
for two different IdPs cannot extend or shorten each other's sessions.
Disabling or deleting a provider invalidates its browser sessions without
changing unrelated IdPs. Refer to
[Browser sessions](OIDC_GROUPS_AND_BROWSER_SESSIONS.md) for precise
post-authentication choice, revocation and migration semantics.
