# T1136.001: Local account creation

Outcome: already covered. Verified live on 2026-12-02 with Wazuh 4.14.11, on Ubuntu 24.04 with kernel 6.8.0-147-generic. No custom rules or audit rules were added.

## 1. Technique

[T1136.001 Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/), tactic Persistence.

An attacker with root creates a new local user so they can come back after the original foothold is closed. On Linux this is `useradd` (or an edit of `/etc/passwd` and `/etc/shadow`). A new account on a server is rare and is worth an alert.

## 2. Before

The baseline run (`make detection-test ID=T1136.001 BASELINE=yes`, kept in `evidence/baseline.json`) ran `sudo useradd detlab-t1136` and the cleanup `sudo userdel -r detlab-t1136` with only the stock rules. It produced 49 alerts. The ones that matter:

| Rule | Level | Count | Description |
|---|---|---|---|
| 5902 | 8 | 1 | New user added to the system |
| 5901 | 8 | 1 | New group added to the system |
| 5903 | 3 | 1 | Group (or user) deleted from the system |

The rest are level 3 noise: 80792 command alerts (useradd 7, userdel 8, sudo, bash, dash, getent), 80781 writes to `/etc/passwd`, `shadow`, `group` and `gshadow` (8), 80791 deletes under `/etc/` (8), and sudo and PAM session alerts (6). Rule 5902 is the detection, and it is already at level 8 with an alert that names the user.

## 3. Telemetry

None added. The event comes from journald, which the agent already collects: `useradd` logs `new user: name=..., UID=..., home=..., shell=...` and the stock `useradd` decoder reads it. The audit rules already in the lab (watches on the account files, command logging) add the level 3 alerts above as corroboration.

## 4. Detection logic

None added. Stock rule 5902 (journald, decoder `useradd`) fires at level 8 on every new account. The alert carries MITRE T1136 (Create Account) and tactic Persistence, not the sub-technique T1136.001.

## 5. Tests

Offline, `make detections` replays one real event, `samples/useradd.log`, through `wazuh-logtest`. It must produce rule 5902, level 8, decoder `useradd`. It matched, and no `location` had to be given to logtest.

Live, `make detection-test ID=T1136.001` checks the host firewall, runs `test.yml` on the Ubuntu endpoint (`sudo useradd detlab-t1136`, then `sudo userdel -r detlab-t1136` as cleanup), waits for rule 5902 with `detlab-t1136` in the indexer, saves the alert to `evidence/alert.json` and rolls the endpoint back to its snapshot.

The Atomic Red Team reference is [T1136.001 test #1, "Create a user account on a Linux system"](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1136.001/T1136.001.md) (GUID `40d8eabd-e394-46f6-8785-b9bfa1d011d2`). It is run here as a plain `useradd` of a lab-named account. Nothing is downloaded.

## 6. Result

The live test passed on 2026-12-02 (exit 0). The alert, from `evidence/alert.json`:

```json
{
  "@timestamp": "2026-12-02T10:11:48.534Z",
  "agent": { "name": "ubuntu-ep" },
  "decoder": { "name": "useradd" },
  "rule": {
    "id": "5902",
    "level": 8,
    "description": "New user added to the system.",
    "mitre": { "id": ["T1136"], "tactic": ["Persistence"] }
  },
  "full_log": "Dec 02 10:11:46 ubuntu-ep useradd[1941]: new user: name=detlab-t1136, UID=1001, GID=1001, home=/home/detlab-t1136, shell=/bin/sh, from=none"
}
```

Versions: Wazuh 4.14.11 (manager and agent), Ubuntu 24.04, kernel 6.8.0-147-generic.

## 7. Noise

Not measured separately. Rule 5902 fires once per account created, and accounts are created rarely on a server, apart from package installs that add service users (those also log through `useradd`, so expect a few alerts during installs and upgrades). The lab has not been through a package install with this in mind, so that is not measured.

## 8. Blind spots

- Edits to the account files with no `useradd`. Writing a line into `/etc/passwd` by hand, or using `usermod` or `vipw`, raises no 5902. The stock watch rules (80781) see the file write, but only at level 3.
- Other tools that log elsewhere. `adduser` calls `useradd`, so it is covered, but tools that write the files directly, or containers, are not.
- The journal is the only source for 5902. Root can stop the agent before creating the account, or clear the journal before the agent has read the entry, and 5902 never fires.
- The sub-technique is not tagged. The alert says T1136, so a dashboard filtering on T1136.001 would miss it.
- Windows local accounts are a different detection and not covered here.
