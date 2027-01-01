# Bootstrap error codes and Mailcow permissions

The adapter does not change the mode or ownership of existing Mailcow layout directories.

Root-owned directories with no group/other write access remain accepted. Existing Mailcow root and its ancestors, data, data/conf and data/conf/rspamd may also be group-writable when owned by root:root, not world-writable, free of extended/default POSIX ACLs and the local identity database reports no non-root member of GID 0. Unknown NSS sources and unreadable ACL metadata are rejected. This relies on the host administrator keeping GID 0 privileged, including service and container process credentials; NSS enumeration is not a guarantee about arbitrary runtime credentials. Hosts with externally supplied identities or filesystem permissions outside Linux POSIX ACL semantics require administrator review. OSW-managed storage and files retain the strict rules. No chmod is performed to accommodate existing permissions.

| Code | Stage |
| --- | --- |
| OSW-BST-001 | Root privilege check |
| OSW-BST-002 | Directory ownership, permissions, path or ACL check |
| OSW-BST-003 | HTTPS bootstrap download |
| OSW-BST-004 | Bootstrap length or SHA-256 verification |
| OSW-BST-005 | Private temporary script creation |
| OSW-BST-006 | Verified adapter subprocess failed |

Inspect preceding adapter messages for OSW-BST-006. Never share the full bootstrap command because it contains an Engine credential. No security gate is disabled.
