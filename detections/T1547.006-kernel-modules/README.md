# T1547.006: Kernel module load

Outcome: gap closed. Verified live on 2026-12-02 with Wazuh 4.14.11, on Ubuntu 24.04 with kernel 6.8.0-147-generic.

## 1. Technique

[T1547.006 Boot or Logon Autostart Execution: Kernel Modules and Extensions](https://attack.mitre.org/techniques/T1547/006/), tactics Persistence and Privilege Escalation.

A Linux kernel module is code that runs inside the kernel with no limits at all. An attacker who already has root can load one to hide files, processes and network connections from every tool on the machine, which is how loadable-kernel-module rootkits such as Diamorphine and Reptile work. Adding the module to `/etc/modules-load.d/` or a similar boot list makes it load again after each reboot. On a server, loading a module by hand is rare, so a person doing it is worth an alert.

## 2. Before

The baseline run (`make detection-test ID=T1547.006 BASELINE=yes`, kept in `evidence/baseline.json`) ran the same `modprobe dummy` and `modprobe -r dummy` with the stock Wazuh rules. It produced 16 alerts, all at level 3:

| Rule | Count | Description |
|---|---|---|
| 80792 | 10 | Audit: Command (bash 2, dash 4, kmod 2, sudo 2) |
| 5402 | 2 | Successful sudo to ROOT executed |
| 5501 | 2 | PAM: Login session opened |
| 5502 | 2 | PAM: Login session closed |

The only trace of the module load was two `Audit: Command: /usr/bin/kmod.` alerts, which say a program ran, not that code entered the kernel. They carry no ATT&CK mapping and look the same as the other ten command alerts. They exist only because the lab's base audit rules log every program started by a logged-in user (`execve` with `auid>=1000`). A module loaded by a service or by the kernel itself would not appear at all, and neither would a load by a custom binary under another name.

## 3. Telemetry

`auditd.rules` adds four audit rules on the endpoint, deployed to `/etc/audit/rules.d/60-detlab-T1547.006.rules`:

- `init_module` and `finit_module` (the two system calls that load a module) with key `detlab-kmod-load`
- `delete_module` (unload) with key `detlab-kmod-unload`
- each for the 64-bit and 32-bit system call tables

Watching system calls rather than the `modprobe` or `insmod` programs means any loader is seen, including an attacker's own binary that calls `finit_module` directly. There is no filter on the login uid, on purpose. The kernel's own automatic loads (with no login uid) are the expected noise, and they are measured below rather than hidden. Each event carries the module name in a `KERN_MODULE` record.

## 4. Detection logic

`rules.xml` holds three rules in group `detlab,T1547.006,kernel_module`. 100100 and 100102 are children of stock rule 80700 (the auditd parent) and match on the audit key. 100101 is a child of 100100 and narrows it to loads with a login uid.

| Rule | Level | Fires on |
|---|---|---|
| 100100 | 3 | Any module load, whoever made it |
| 100101 | 12 | A load where the login uid (`auid`) is set, so a person who logged in started it, usually through `sudo`. Tagged MITRE T1547.006 |
| 100102 | 8 | An unload where the login uid is set |

Why these levels:

- 100100 is level 3 because loads with no login uid are routine: one reboot of the endpoint produced 4 of them (section 7). Level 3 is the lowest level Wazuh still writes to the indexer, so every load stays searchable without paging anyone.
- 100101 is level 12 because a person putting code into the kernel is rare on a server and is how rootkits get in. It fired 0 times during the reboot, and only once during the live test, for the test's own load. It fires for failed attempts too, since it doesn't require `success=yes`. Someone trying to load an unsigned module is as interesting as someone who succeeds.
- 100102 is level 8 because unloading is ordinary admin work, but rootkits and cleanup scripts also unload modules. It fired 0 times during the reboot, and only once during the live test, for the cleanup's own unload.

Every rule also requires the audit record type to be `SYSCALL`. When `auditctl` adds these audit rules, the kernel logs a `CONFIG_CHANGE` event that carries the same key and the admin's login uid. The guard was tested by removing it and replaying that event in `wazuh-logtest`. The `CONFIG_CHANGE` event for the unload rule then fired 100102, so every deployment of the detection would have raised a level 8 "module unloaded" alert. The one for the load rule stayed on stock rule 80705, because 100100 ties 80705 at level 3. In the logtest traces, Wazuh tried the children of 80700 from the highest level down, with stock rules first on a tie. That ordering is observed behaviour, not something Wazuh documents, so the guard stays on all three rules. During the runs below, every time the audit rules were added, the `CONFIG_CHANGE` events went to 80705, and 100102 fired only for the real unload.

## 5. Tests

Offline, `make detections` deploys the rules and replays five real events, captured on the endpoint, through `wazuh-logtest`. Each must produce the expected rule and level.

| Sample | Event | Expected |
|---|---|---|
| `load-by-user.log` | `sudo modprobe dummy` by the lab user, auid 1000 | 100101, level 12 |
| `load-no-login.log` | `modprobe veth` started from a systemd unit, auid unset | 100100, level 3 |
| `unload-by-user.log` | `sudo modprobe -r dummy`, auid 1000 | 100102, level 8 |
| `config-change-add-rule.log` | `auditctl` adding the load rule | 80705, level 3 |
| `config-change-add-rule-unload.log` | `auditctl` adding the unload rule (fails without the `SYSCALL` guard) | 80705, level 3 |

All five matched.

Live, `make detection-test ID=T1547.006` checks that the host firewall still isolates the lab, deploys the detection, runs `test.yml` on the Ubuntu endpoint (`sudo modprobe dummy`, then `sudo modprobe -r dummy` as cleanup), waits for rules 100101 (the load) and 100102 (the cleanup's unload) in the indexer, saves both alerts to `evidence/alert.json` and rolls the endpoint back to its snapshot.

The Atomic Red Team reference is [T1547.006 test #1, "Linux - Load Kernel Module via insmod"](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1547.006/T1547.006.md) (GUID `687dcb93-9656-4853-9c36-9977315e9d23`). That test compiles a small module and loads it with `insmod`, which needs a compiler and kernel headers on the endpoint. This lab loads `dummy` instead. It is a signed module that ships with the stock kernel and only adds a virtual network interface. It goes through the same `finit_module` system call, so the detection sees it the same way.

## 6. Result

The live test passed on 2026-12-02 (exit 0). The load happened at 10:31:06.991 UTC (audit timestamp) and the 100101 alert was in the indexer with timestamp 10:31:08.556. The cleanup's unload happened at 10:31:07.327 and raised 100102 at 10:31:08.584. Both were found on the second poll of the check. `evidence/alert.json` holds exactly these two alerts. Excerpt, trimmed:

```json
[
  {
    "@timestamp": "2026-12-02T10:31:08.556Z",
    "agent": { "name": "ubuntu-ep" },
    "rule": {
      "id": "100101",
      "level": 12,
      "description": "Kernel module loaded by a logged-in user (auid 1000) with /usr/bin/kmod.",
      "mitre": { "id": ["T1547.006"], "tactic": ["Persistence", "Privilege Escalation"] }
    },
    "data": {
      "audit": {
        "type": "SYSCALL", "syscall": "313", "success": "yes",
        "auid": "1000", "uid": "0", "command": "modprobe",
        "exe": "/usr/bin/kmod", "key": "detlab-kmod-load"
      }
    },
    "full_log": "type=SYSCALL ... syscall=313 success=yes ... auid=1000 uid=0 ... comm=\"modprobe\" exe=\"/usr/bin/kmod\" ... SYSCALL=finit_module AUID=\"lab\" ... type=KERN_MODULE ...: name=\"dummy\" ..."
  },
  {
    "@timestamp": "2026-12-02T10:31:08.584Z",
    "agent": { "name": "ubuntu-ep" },
    "rule": {
      "id": "100102",
      "level": 8,
      "description": "Kernel module unloaded by a logged-in user (auid 1000) with /usr/bin/kmod."
    },
    "data": {
      "audit": {
        "type": "SYSCALL", "syscall": "176", "success": "yes",
        "auid": "1000", "uid": "0", "command": "modprobe",
        "exe": "/usr/bin/kmod", "key": "detlab-kmod-unload"
      }
    },
    "full_log": "type=SYSCALL ... syscall=176 success=yes ... auid=1000 uid=0 ... SYSCALL=delete_module AUID=\"lab\" ... type=KERN_MODULE ...: name=\"dummy\" ..."
  }
]
```

`auid 1000` is the lab user who ran `sudo`, while `uid 0` is root, which did the load and the unload. 100102 has no MITRE tag, so its alert carries none. On Ubuntu, `/usr/sbin/modprobe` is a link to `/usr/bin/kmod`, which is why the alert names `kmod`. The module name (`dummy`) is in the raw log only. The stock decoder doesn't extract it.

Versions: Wazuh 4.14.11 (manager and agent), Ubuntu 24.04, kernel 6.8.0-147-generic.

## 7. Noise

Measured by deploying the detection (`make detections`), so the audit rules load at boot, then rebooting the endpoint once (at 09:58:18 UTC on the manager clock). After a two-minute wait, the indexer was asked for alerts from `ubuntu-ep` since that time, one count per rule ID:

| Rule | Alerts after one reboot |
|---|---|
| 100100 | 4 |
| 100101 | 0 |
| 100102 | 0 |

The four 100100 alerts were `inet_diag`, `udp_diag`, `tcp_diag` and `nf_tables`, all within two seconds (09:58:42 to 09:58:44). All four had no login uid and were run by `modprobe` with a kernel worker thread as parent, which is how the kernel loads a module on demand when something asks for a feature it doesn't have yet. The three socket-diagnostics modules loaded one second after the Wazuh agent's modules daemon started, which suggests its network port inventory asked for them. That cause is likely but was not confirmed.

No person logs in during boot, so nothing should reach level 12, and nothing did. Four level-3 alerts per boot are cheap to store and page no one. They are the reason 100100 sits at level 3 and not higher.

Expected but not measured: an admin running a tool under `sudo` that calls `modprobe` itself (for example `iptables-legacy` loading its xtables modules, `dkms`, or a package's postinst script) carries the admin's login uid, so it would raise a benign 100101 at level 12. Loads the kernel requests on demand have no login uid and stay on 100100.

## 8. Blind spots

- Loads before auditd starts. After the reboot, `lsmod` listed 54 modules, but the audit log recorded only 5 loads. The other 49 were loaded earlier in boot, before auditd had started and loaded these rules (about 5 seconds in). A periodic inventory of `/proc/modules` compared with the previous run, like Wazuh's stock check on listening ports (rule 533), would catch a module however it got there.
- Loads before the agent reads the audit log. The fifth recorded load, `isofs` at 09:58:35, was logged by auditd but never reached Wazuh. The agent began reading `/var/log/audit/audit.log` at 09:58:40, and by default it skips events written before it starts. Setting `only-future-events` to `no` on that log file should close this gap (not tested).
- No login uid. A load from a service, a cron job, or a webshell running under a web server has no login uid. It lands on 100100 at level 3, next to the boot noise, as `load-no-login.log` shows. The audit event gives only the parent's process ID, not its name, so a rule can't easily tell a kernel on-demand load from one started by a service. An allowlist of the modules the kernel loads at boot would work instead, but the stock decoder doesn't extract the module name, so that needs a small custom decoder.
- Unloads with no login uid aren't flagged at all. 100102 requires a login uid and there is no catch-all for unloads, so these stay on stock 80700 at level 0, which never reaches the indexer.
- eBPF. An attacker can run code in the kernel through eBPF programs without loading any module, so none of these rules sees it. Auditing the `bpf` system call, or listing loaded programs with `bpftool`, would.
- Root can switch off auditing. These audit rules aren't locked (auditd isn't set to immutable with `-e 2`), so root can delete them with `auditctl -D`, or stop auditd, before loading a module. Deleting the rules is logged as a `CONFIG_CHANGE` event, which most likely lands on stock rule 80705 at level 3 like the rule additions seen here, among routine changes (not tested). Locking the rules with `-e 2` (any change then needs a reboot), plus a high-level rule for removed audit rules and an alert when the agent stops reporting, would catch it.
- The kernel itself. A module loaded through a kernel exploit rather than the normal system calls produces no event. Disabling module loading after boot (`kernel.modules_disabled=1`) prevents the technique on servers that don't need it.
