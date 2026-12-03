# NetGuard autonomous engineering

This repository follows the user-authorized V2 plan in
`NETGUARD_ENGINEERING_PLAN.md`. Read `PROGRESS.md`, `ENGINEERING_LOG.md`,
`engineering_state.json`, and the evidence referenced there before choosing work.
Continue existing results; N0 is complete. Do not restart or repeat valid work.

Before modifying engineering files or running experiments, acquire the project
OS lock in the Windows workspace:

```powershell
python -u tools/engineering_lock.py hold --owner scheduled-development
```

Keep that tool session alive. Proceed only after ACQUIRED. On
SKIPPED_ACTIVE_DEVELOPMENT, stop without queueing or changing project files.
Never unlink/replace an active lock. If the holder dies, reacquire before work.
Save all checkpoints and finish Git synchronization before Ctrl+C releases it.
When using exec_command, start the holder with tty=true so Ctrl+C is a signal.
If a non-PTY holder cannot receive it, terminate only the printed PID after
verifying its exact engineering_lock.py command and owner; never delete the file.
Do not start a second autonomous process from WSL or a different checkout.

Use Windows OpenSSH with `netguard-server` / `netguard-client` aliases and
StrictHostKeyChecking=yes. Host identities were pinned through authenticated
Azure Portal Run Command; preserve known_hosts and stop on mismatch. Private
keys stay exclusively with OpenSSH; never read, print, copy, or commit them.
Host addresses and management inventories remain in ignored `.netguard-local/`.

The user authorized minimal remote initialization, necessary packages,
controlled deployment checks, commits and pushes to the dedicated engineering
branch. Do not ask for routine technical choices. Never push main, force-push,
merge automatically, overwrite user work, or modify other repositories.
No Codex Bridge, Discord, Gateway or self-hosted dispatch systems.

Azure is limited to ordinary low-load traffic and bounded functional checks.
No DoS/flood/exhaustion, external targets, added cloud resources, expanded NSGs,
kernel changes/reboots, sudoers changes or disabled security protections.
Both VMs enforce module signatures; no trusted signing path is confirmed.
Do not load the module until that blocker and safe rollback are resolved within
existing authorization. Do not try to bypass Secure Boot/lockdown.

TS1 Trusted Signing is now an explicit work item. Read
docs/engineering/trusted-signing.md and trusted-signing-sop.md. Trust inventory
is read-only. Signing identity creation, MOK enrollment, reboot and Azure Portal
changes are operator-only pending steps, not autonomous actions. Do not repeat
unchanged trust inventories; continue independent engineering while TS1 waits.

Rule scripts now delegate to the SQLite policy engine. Read
docs/engineering/rule-lifecycle.md. Default is detect_only. Its transaction,
deduplication, recovery, owned chain and management guards have offline/mock
tests; real iptables rendering, isolated runtime and controlled rollout remain
unverified. Do not enable cron or live blocking based on mock evidence. Never
flush a host firewall; do not import/delete legacy untagged INPUT rules.
Use offline C/Python and mock fault injection for abnormal cases. WSL is not a
verified isolated no-egress network environment.

Use immutable Run IDs; keep raw/private evidence locally and publish sanitized
summaries, source/config hashes and reproduction tools. Clearly separate helper
tests, build success, runtime detection, rule application and actual blocking.
NF_ACCEPT is never evidence of Kernel dropping a packet. Do not report PPS,
latency improvement or false-positive rates without the corresponding data.

Update progress immediately after useful work, record failures and blockers,
check diff/secrets, run relevant checks, and commit/push substantive outcomes to
`codex/netguard-engineering-v2` (or a newer suitable authorized branch).
If no source or evidence changed, do not rerun experiments or make empty commits.
Enter MAINTENANCE only after the scoped engineering baseline is actually met;
current state is ACTIVE, with runtime acceptance blocked and independent work
still available. Scheduled runs resume, do not batch missed runs, and do not
assume quota recovery or execution while the desktop app is closed.
