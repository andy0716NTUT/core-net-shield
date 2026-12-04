# Policy state migration procedure (review required)

2026-12-04. This is a review and rollback procedure, **not an automatic
migrator**. The V2 policy engine deliberately refuses a SQLite file with an
unknown, legacy, mixed, or partial schema before it creates any V2 table.
It also refuses a complete V2 database when its saved policy fingerprint does
not match the requested policy. Those refusals preserve evidence; they are not
failures to work around by deleting tables or editing `meta`.

## Scope and current boundary

No supported command imports `violations.db`, `block.log`, old offsets, old
flat files, or untagged `INPUT` rules. In particular, legacy counts and byte
offsets are not equivalent to V2 event IDs, desired state, or verified rule
presence. A V2 database must not be pointed at a legacy path merely to make it
start.

This procedure is for an operator with a reviewed change window. It does not
authorize a live rollout, an iptables change, a cron job, a module load, a
firewall flush, removal of untagged rules, or a decision to block a source.
Those remain separately gated by real isolated adapter and management-connection
validation.

## Required evidence before a decision

1. Record the exact host role, UTC timestamp, V2 Git SHA, policy-config
   SHA-256, and the absolute state and alert paths in a private change record.
   Do not publish management addresses, alert contents, or other private state.
2. Stop the policy service/cron only under its separately approved operational
   procedure. Confirm there is no active policy process and that no automatic
   enforcement is running; do not use a stale PID file as proof.
3. Make a byte-for-byte, access-restricted backup of every candidate state
   file and its SQLite `-journal`, `-wal`, and `-shm` companions when present.
   Hash each backup and verify the hash after copying. Preserve the originals
   read-only for the agreed retention period.
4. Perform a read-only inventory of each SQLite candidate: file hash, SQLite
   integrity result, user-table names, each `sqlite_master.sql` definition,
   row counts, and the V2 `meta.policy` / `meta.mode` values if they exist.
   Treat a busy/locked/corrupt database, missing companion file, unreadable
   path, symlink, or incomplete inventory as **STOP**, not as an empty DB.
5. Separately inventory firewall rules read-only. Tag each rule as V2-owned,
   external/untagged, or unknown. Never infer a legacy ban from an IP match
   alone, and never delete or import an untagged `INPUT` rule.

## Decision matrix

| Observed state | Permitted V2 action | Meaning |
|---|---|---|
| Empty, newly created state path | Bootstrap a new V2 DB in the configured mode | No previous policy evidence is being reused. |
| Exact V2 schema and matching fingerprint | Continue only after normal operational checks | This is continuity, not migration. |
| Exact V2 schema and different fingerprint/mode | Stop; reviewed policy-state migration is required | Do not change `meta` or reuse the DB across modes. |
| Any legacy, unknown, mixed, or partial schema | Stop; archive and review outside the engine | The engine must leave the file unchanged. |
| Ambiguous or unverified live firewall state | Stop live work | The DB is not proof of current firewall state. |

## Reviewed migration choices

The review record must explicitly choose one of the following; there is no
implicit default.

### A. Start a clean V2 state (only currently supported conversion outcome)

After the backups and review are accepted, preserve the old state in its
archived location and select a new, empty, owner-controlled V2 state path.
Run detect-only first. The new ledger starts without carrying forward legacy
event IDs, counts, offsets, or presumed active blocks. This avoids fabricating
deduplication history and avoids treating a historical log as an authorization
to enforce.

Before any later enforcement, independently reconcile only rules with the
`netguard-v2` ownership markers using the validated live-adapter procedure.
External and legacy rules remain untouched. A clean state start is reversible:
stop the V2 process and return to the archived evidence; it does not restore or
alter legacy firewall rules.

### B. Design a dedicated converter (not implemented)

Do not write ad-hoc SQL in production. A future converter requires an approved
input schema specification, field-by-field mapping, semantic treatment for
event IDs/cursors/expiry, explicit exclusion rules, sample fixtures, dry-run
output, byte-preserving source backup, atomic destination creation, and
offline fault-injection tests for crash, duplicate input, corrupt source and
rollback. It must write a *new* V2 database, never mutate the legacy source in
place, and it must remain unable to adopt external firewall rules.

Until those requirements are implemented and reviewed, option B is unavailable.

## Acceptance record and rollback

The operator's completion record must link the private backup hashes and a
sanitized summary of the chosen option, V2 Git SHA, policy hash, schema
inventory result, and any separately validated firewall observation. It must
state that detection, desired rule intent, verified rule application, and
actual packet blocking are distinct claims.

If any post-change validation is ambiguous, stop V2 processing, retain the new
state and its logs for review, and return to the archived evidence. Do not
delete either database, run a firewall flush, or "fix" the mismatch by copying
legacy tables into V2. Restoring legacy operational behavior, if desired,
requires its own approved and tested procedure; this document does not provide
one.

## Offline evidence for this boundary

`tests/test_policy.py` verifies that a legacy `violations` table and a partial
V2 `meta` table both cause refusal before V2 schema mutation. Immutable Windows
run `20261204T094225Z-20786d0e39a5` recorded 52 pass and 1 POSIX skip. This is
SQLite/mock-firewall evidence only; it does not validate a converter, a
production backup, real iptables, or packet blocking.
