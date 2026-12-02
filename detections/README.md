# Detections

One folder per ATT&CK technique, named `<ATT&CK ID>-<slug>` (for example `T1547.006-kernel-modules`). A folder holds the detection content (`rules.xml`, `decoders.xml`, `auditd.rules`), real event samples with the verdict each must produce, a live `test.yml`, and a write-up. The loop is: write the content, deploy it and replay the samples offline, then run the live test on the VMs and keep the alert as evidence.

Make targets:

- `make detections` deploys every detection (manager rules and decoders, endpoint audit rules) and replays all samples through `wazuh-logtest`.
- `make detection-samples KEY=<audit key> [SINCE=recent] [HOST=ubuntu-ep]` saves real audit events with that key as logtest samples.
- `make detection-test ID=<technique> [BASELINE=yes] [REVERT=no]` runs one detection's live test on the endpoint and checks the alert. `BASELINE=yes` skips the deploy and records what the steps produce as `evidence/baseline.json`; `REVERT=no` skips the revert on success. A baseline refuses to run while this detection's content is on either VM (deployed earlier and not reverted), because it would not be stock-only: run `make revert CONFIRM=yes` first (both `baseline` snapshots predate any detection content). It checks only this detection's own content; other detections' content may still be live unless both VMs were reverted.

## Index

| Technique | Folder | Rule IDs | Outcome | Verified |
|---|---|---|---|---|
| T1547.006 Kernel modules | [T1547.006-kernel-modules](T1547.006-kernel-modules/) | 100100–100102 | gap closed | 2026-12-02 |
| T1136.001 Local account | [T1136.001-local-account](T1136.001-local-account/) | none (stock 5902) | already covered | 2026-12-02 |

## Rule ID registry

Custom rule IDs stay in 100000-120000, in blocks of 100 per technique. Never 100001 (the stock example in `local_rules.xml`).

- 100000–100099: reserved for self-tests (never committed)
- 100100–100199: T1547.006 kernel modules (`T1547.006-kernel-modules/`)
- 100200–100299: T1136.001 local account (`T1136.001-local-account/`), reserved, unused: covered by stock rule 5902
