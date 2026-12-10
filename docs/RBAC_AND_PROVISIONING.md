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
