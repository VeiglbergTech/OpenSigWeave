# Recovering an unchanged Beta update preflight

If an interactive Beta update stops at confirmation and leaves the lifecycle
transaction at `stage=preflight`, use the lifecycle command below from the
affected deployment checkout. Do not remove either update journal by hand.

```bash
cd /path/to/the/affected/OpenSigWeave/deployment
./osw.sh update --resume
```

For a preflight-only transaction, `--resume` does not continue the update. It
clears the lifecycle journal only after the command verifies all of the
following under the deployment lock:

- lifecycle metadata remains valid and unchanged;
- the Beta checkout is clean and still at the recorded installed commit;
- the recorded target is still the exact current `origin/beta` head;
- the live image, schema, Compose fingerprint and project still match the
  recorded healthy deployment;
- no legacy updater journal exists (the updater writes one before starting any
  backup work); and
- the lifecycle journal is the same protected `update` / `beta` / `preflight`
  record before and after those checks.

On success, the command prints `Verified unchanged Beta preflight transaction
cleared; no update was resumed`. Then the administrator may retry the ordinary
interactive command:

```bash
./osw.sh update --beta
```

The normal backup selection and verification remain active. `--yes` only
confirms the update; `--continue-without-backup` remains a separate explicit
override and must not be added unless the administrator has independently
approved proceeding without a verified backup.

If `--resume` reports that the preflight is not provably unchanged, stop and
preserve both journals and the deployment state for review. Do not retry the
update, revert source, delete journal files, or attempt rollback. A present,
untrusted or unreadable legacy update journal, changed source, changed runtime
identity, or changed metadata leaves recovery blocked. Later migration stages
continue to require the existing verified migration and backup recovery path.
If the approved Beta head moved, do not edit the journal to match it; preserve
the state and request review against the new exact head.

This procedure verifies state through the lifecycle observer; it does not
claim live Mailcow acceptance. Record the exact output and deployment SHA in
the release acceptance evidence after running it on the affected host.
