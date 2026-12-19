# Release 2 — administrator acceptance (Task 6)

**Scope:** Manual acceptance for the disposable test environment only. This
document is a checklist, not evidence that any step was executed. Do not remove
a deployment or publish Release 2 merely because CI passes. Record the exact
`dev` SHA, installed image digest, mailserver adapter revision and timestamps.

## CI / beta promotion verification

- [ ] Record the exact candidate `dev` SHA and confirm its **push** workflow
      runs `Tests` and `Security scan` both finished successfully, including
      CodeQL's open-alert gate. When the changed paths require it, also verify
      `Postfix Milter Compatibility`.
- [ ] Confirm the `Auto-promote verified dev to beta` workflow accepted **that
      exact SHA** and performed only a non-forced fast-forward of `beta`.
- [ ] Confirm `beta` and the verified `dev` candidate have identical 40-character
      commit SHAs. If `dev` advanced meanwhile, treat this check as superseded
      and validate the new candidate separately.
- [ ] Confirm the separate **beta push** `Tests` and `Security scan` runs
      finished successfully on that same SHA. Do not mistake successful
      `dev` checks for the separate `beta` checks.
- [ ] If any required check fails, stays pending, or cannot be verified,
      **do not** manually force `beta`. Repair the failure on `dev` and rerun
      all required gates. Promoting to `beta` never approves a release,
      production deployment or clean-install acceptance.

## Prerequisites and safeguards

- [ ] Freeze the candidate `dev` commit and document it; do not promote
      `beta` or `main` during these checks.
- [ ] Use a disposable Mailcow test domain with legitimate authenticated
      outbound SMTP sender accounts. Never deliberately stop production mail.
- [ ] Document Mailcow/Rspamd versions, working Postfix Milter wiring, adapter
      configuration, Failure Policy and the current local snapshot hash.
- [ ] Preserve independent copies of encryption recovery keys, application
      configuration, signed backup manifest and Mailcow host configuration.
- [ ] Confirm backup files can be read from a machine separate from the
      installation. Do not report "verified" based only on archive existence.
- [ ] Confirm the installer supports rehearsal of the exact candidate before
      a public release exists. The UI-generated **Mailcow adapter installer**
      requires a published, pinned release tag and will not produce its
      standard command block for a dev-only image. If no approved rehearsal
      method exists, record this as **blocked** rather than publishing early.

## 1. Currently running installation

- [ ] Record existing settings and sample counts: domains, signature groups,
      signatures, rules, schedules, identity providers, overrides and backups.
- [ ] Exercise admin login, user login, logout, OIDC/LDAP provisioning, masked
      credentials, certificate verification and permission boundaries.
- [ ] Test Signature create/edit/rename/delete, automatic reference cleanup,
      groups, rotation, rule matching, slug copying, filters and live preview.
- [ ] Test CKEditor admin/user parity, image upload and persistence, CID images,
      font selection, saving/reopening, and the personal profile layout.
- [ ] Verify domain fallback precedence, unknown sender treatment, user
      selector, override selector and independent Signature required toggles.
- [ ] Test backup history at 7 and 8 entries, filtering, next/previous page,
      altered history, destination wrapping and all backup/restore controls.
- [ ] Execute the full viewport/zoom/theme/browser matrix from
      [Release 2 UI QA](RELEASE_2_UI_QA.md), including keyboard, dialog
      overlays, table alignment and no horizontal document scroll.
- [ ] Preserve concrete screenshots and browser errors (do not claim a visual
      pass without actually viewing the UI).

## 2. Failure Policy and domain synchronization (isolated Mailcow)

- [ ] With OpenSigWeave healthy, send valid mail under Enabled and Disabled,
      with domain Signature required both On and Off. Confirm exactly one
      intended signature, attachments intact and external DKIM verification.
- [ ] Set **Enabled** and synchronize a trusted v2 domain-policy snapshot;
      compare the desired `policy_version` with the installed file on
      **every** Mailcow host. Inspect both the generated commands and the
      effective host's `rspamd.conf.local`; changing UI values alone does
      **not** apply the host configuration.
- [ ] Simulate **OpenSigWeave API** timeouts/unavailability (not Rspamd outage).
      Enabled + On must produce SMTP 4xx with no queue acceptance.
- [ ] Enabled + verified Off must allow unsigned delivery, without changing
      original message body/headers/MIME.
- [ ] Test Enabled with an unknown sender domain, missing local snapshot,
      corrupt digest and expired legacy v1 snapshot. Expect SMTP 4xx.
- [ ] Set **Disabled** on the Mailcow host and validate Disabled + On and
      Disabled + Off both permit unsigned delivery, even with an invalid
      snapshot. Retest a healthy request and confirm normal signing.
- [ ] Confirm unauthenticated inbound mail is not rejected by the
      OpenSigWeave guard. A full Rspamd/Milter failure is out of this scope.
- [ ] Make Off → On and On → Off changes while healthy, sync/acknowledge the
      new version on every host and verify exact domain/subdomain matching.
      An offline host can continue using an earlier Off exemption; treat
      Off → On as pending until every acknowledgment has been checked.
- [ ] Repeat with SOGo, Thunderbird and Outlook, with HTML/plain-text,
      replies, forwards, nested multipart, CID images and attachments.
      Verify no partial MIME writes and measure external DKIM validity.
- [ ] Investigate any SMTP accept of required mail in Enabled mode, any
      unexpected reject in Disabled mode, or accepted optional mail blocked
      with a valid snapshot. These are release blockers.

Read-only local snapshot inspection on the Mailcow host (run from
the Mailcow Compose checkout):
```bash
read -r -p "Desired policy_version (64 hexadecimal characters): " DESIRED_POLICY_VERSION
sudo python3 /usr/local/lib/opensigweave-mailcow/sync_domain_policy.py \
  --status \
  --output "$PWD/data/conf/rspamd/local.d/opensigweave-policy/policy.json" \
  --expect-version "$DESIRED_POLICY_VERSION"
```
Exit 3 means the desired version is still pending. Do not copy any actual
Engine API key into screenshots, terminal history or test reports.

## 3. Full backup and integrity checks

- [ ] Make a full encrypted backup of the existing test installation.
- [ ] Validate the archive structure, decryption via an independently
      retained recovery key, manifest/checksums, database dump and signature
      files. Record archive ID and verifiable checksums.
- [ ] Ensure backup and recovery key survive removal of the running test stack.
- [ ] Create a separate rollback point before any destructive operation.

## 4. Clean install (only after separate administrator approval)

- [ ] Remove or isolate the **test** installation only, after validating
      independent backup and rollback. Never remove production services.
- [ ] Rehearse the documented release installation process using the
      approved immutable candidate build. Do not silently substitute an
      unpinned moving branch or claim a published installer was exercised
      before a matching release exists.
- [ ] Perform first-run admin setup, migrations, login and configuration.
- [ ] Test the clean installation **without restored data**, including
      Mailcow policy sync, failure modes, editor and SMTP insertion.
- [ ] Confirm new installs expose only Enabled/Disabled; domain Signature
      required defaults remain domain-specific.

## 5. Restore, upgrade and final go/no-go

- [ ] Restore the verified backup into the clean isolated environment only
      after a separate approval; check database record counts, IDs, assets,
      CID references, groups, rule links, credential handling and settings.
- [ ] Compare restored data to the saved pre-removal inventory and confirm
      archive hashes. Check post-restore login and SMTP signing.
- [ ] Rehearse the supported upgrade path and migration from the prior state.
      Confirm existing Mailcow-managed Enabled remains Enabled by default,
      and an explicitly saved Disabled selection survives host re-prepare.
- [ ] Repeat SMTP sign/unsigned/4xx, DKIM, API, visual UI and backup-history
      tests after upgrade. Document exact passed, failed, unexecuted and
      externally blocked cases.
- [ ] Release approval only after no blocking findings remain and the
      administrator explicitly signs off. Task 6 must not create release
      tags, merge to `beta`/`main`, change production settings or publish.
