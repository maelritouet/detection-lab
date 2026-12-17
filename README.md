# detection-lab

A detection engineering lab that runs on one Fedora laptop. Two KVM virtual machines, a Wazuh 4.14.11 server and an Ubuntu 24.04 endpoint with auditd, sit on an isolated network. Every part is built and checked by Ansible through `make` targets. On top of that sits a small framework for writing a detection, testing it offline against real events, proving it live inside the endpoint, and keeping the alert as evidence.

![Wazuh alert 100101: kernel module loaded by a logged-in user, level 12, mapped to MITRE T1547.006](docs/img/alert-t1547-006.png)

*A custom rule firing during a live test: `modprobe dummy` run by a logged-in user on `ubuntu-ep` raises rule 100101 at level 12, mapped to ATT&CK T1547.006. Stock Wazuh had no alert for this.*

## Results

| Technique | Outcome | What was added | Write-up |
|---|---|---|---|
| T1547.006 Kernel modules and extensions | Gap closed | Audit rules for `init_module`, `finit_module` and `delete_module`; Wazuh rules 100100 (level 3), 100101 (level 12), 100102 (level 8) | [T1547.006-kernel-modules](detections/T1547.006-kernel-modules/README.md) |
| T1136.001 Create local account | Already covered | Nothing. Stock rule 5902 fires on the `useradd` journal entry | [T1136.001-local-account](detections/T1136.001-local-account/README.md) |

Before the custom work, loading a kernel module left only a generic "Audit: Command: /usr/bin/kmod" alert at level 3, indistinguishable from any other command. After it, a load by a person is a level 12 alert with its ATT&CK mapping. One reboot of the endpoint with the new rules produced four level 3 alerts (kernel on-demand loads) and no level 12 alert. Each write-up has the before and after, the tests, the evidence and the known blind spots.

## Architecture

```mermaid
flowchart LR
    subgraph host["Fedora host: KVM / libvirt, firewalld"]
        direction LR
        subgraph net["network detlab 10.10.10.0/24, firewalld zone detlab"]
            direction TB
            ep["ubuntu-ep 10.10.10.20<br/>Ubuntu 24.04<br/>auditd + Wazuh agent"]
            srv["wazuh-server 10.10.10.10<br/>manager, indexer, dashboard"]
            win["win11-ep 10.10.10.30<br/>planned: Sysmon + agent"]
        end
        ans["Ansible + make<br/>(runs on the host)"]
    end
    ep -- "events, port 1514" --> srv
    win -. planned .-> srv
    ans -- "SSH" --> ep
    ans -- "SSH" --> srv
    net -- "internet only" --> inet(("Internet"))
    net -. "blocked: host, LAN, Docker ports" .-x lan["host services<br/>and home LAN"]
```

An event goes through these steps. The Linux kernel reports a system call to auditd. auditd writes it to `/var/log/audit/audit.log` with the key of the rule that matched. The Wazuh agent ships the line to the manager. The manager decodes it, matches its rules and writes an alert, which Filebeat stores in the indexer. The dashboard reads it from there. Journal entries, such as the one `useradd` writes, follow the same path from the agent onwards.

## How a detection is built

```mermaid
flowchart LR
    a["Baseline run<br/>stock rules only"] --> b["Add telemetry<br/>and rules"]
    b --> c["Capture real events<br/>make detection-samples"]
    c --> d["Offline test<br/>wazuh-logtest per sample"]
    d --> e["Live test<br/>make detection-test"]
    e --> f["Evidence<br/>alert.json"]
    f --> g["Revert the endpoint"]
```

Each technique is one folder under [`detections/`](detections/README.md), holding the rules, the audit rules, real captured events with the rule each must hit (near misses included), a `test.yml` and the write-up. `make detection-test` runs the whole live part. Here is the end of a passing run:

```text
$ make detection-test ID=T1547.006
...
msg: 'wazuh-server: 11 host/LAN targets blocked, 5 required targets reachable.'
msg: 'ubuntu-ep: 11 host/LAN targets blocked, 5 required targets reachable.'
msg: 6 sample(s) matched.
msg: 2 audit key(s) loaded.
ok: [wazuh-server] => (item=rule 100101 )
ok: [wazuh-server] => (item=rule 100102 )
PLAY RECAP *********************************************************************
localhost    : ok=32 changed=2 unreachable=0 failed=0 skipped=2  rescued=0 ignored=0
ubuntu-ep    : ok=28 changed=2 unreachable=0 failed=0 skipped=9  rescued=0 ignored=0
wazuh-server : ok=35 changed=0 unreachable=0 failed=0 skipped=13 rescued=0 ignored=0
```

The firewall check runs first, then the rules are deployed and every sample replayed offline. Then the test steps run on the endpoint and the expected alerts are looked up in the indexer. Only alerts newer than the start of the run count. Last, the endpoint is rolled back to its clean snapshot.

## Screenshots

| | |
|---|---|
| ![Agents list: ubuntu-ep active, Wazuh v4.14.11](docs/img/agents.png) | ![MITRE ATT&CK framework view listing the techniques with alerts, T1547.006 and T1136 among them](docs/img/mitre.png) |
| The endpoint enrolled and active at the pinned version. | The ATT&CK view after the live tests: T1547.006 and T1136 are listed among the techniques with alerts. |
| ![Alert 5902 "New user added to the system" for detlab-t1136, level 8, MITRE T1136](docs/img/alert-t1136-001.png) | ![Custom rules page: 100100, 100101 and 100102 from detlab-T1547.006.xml](docs/img/custom-rules.png) |
| T1136.001: the stock rule catches `useradd detlab-t1136` from the journal. | The custom rules as the manager loaded them. 100001 is Wazuh's own example rule. |

`make screenshots` takes these images again from the running lab (see "Screenshots tool" under [How it works](#how-it-works)).

## Lab rules

Three rules applied to every step of the build:

1. Attack tooling never runs on the host. It is fetched and run only inside the lab VMs, and only after `make firewall-check` has passed in the same session. The repository holds detection content and references to tests, never attack binaries or payloads.
2. Nothing is written outside the repository. Ansible, pip, SSH keys, downloads and the headless browser keep their state in gitignored folders of the repo. The one exception is libvirt objects (networks, volumes, VMs, snapshots), which are created only through the libvirt API.
3. No privilege escalation on the host without the owner's approval. Host steps that need `sudo` are written out in [docs/host-setup.md](docs/host-setup.md) and typed by hand, one at a time. Playbooks never use `become` in a play that touches the host; inside the VMs they may.

Comments in the playbooks refer to these as "lab rule 1", "lab rule 2" and "lab rule 3".

---

## How it works

Each section below explains one layer: what it does, why it is built this way, where it lives, and how it is checked.

<details>
<summary><strong>Network and storage</strong> (<code>make network</code>)</summary>

The lab has its own libvirt NAT network, `detlab`, on the bridge `virbr-detlab`, with subnet 10.10.10.0/24, gateway 10.10.10.1 and DNS domain `detlab.internal`. Each VM gets a fixed address from a DHCP reservation keyed on a fixed MAC address. Both are defined once in [`inventory/hosts.yml`](inventory/hosts.yml), which is the single source of truth for addresses and sizing. Disks live in libvirt's `default` storage pool (`/var/lib/libvirt/images`), which the playbook creates if the host has none.

Why: a separate network keeps the lab's traffic off libvirt's shared default network and lets the host firewall treat it as its own zone.

A libvirt network definition is create-only, so later template edits would silently do nothing. The role therefore syncs DHCP reservations live and fails when a setting that can't change in place has drifted from the inventory: the bridge, the subnet, the forward mode or the firewall zone. `make network RECREATE=yes` rebuilds it, stopping and restarting any running VMs.

Where: `roles/lab_network`, `roles/lab_pool`, `playbooks/10-network.yml`. Before anything touches libvirt, `make preflight` (`playbooks/00-preflight.yml`) checks the tools, libvirt access, free RAM and disk, and that 10.10.10.0/24 doesn't collide with an existing route.

</details>

<details>
<summary><strong>Virtual machines</strong> (<code>make vms</code>, <code>make destroy</code>)</summary>

| VM | Address | vCPU / RAM / disk | Role |
|---|---|---|---|
| `wazuh-server` | 10.10.10.10 | 4 / 8 GB / 60 GB | Wazuh all-in-one |
| `ubuntu-ep` | 10.10.10.20 | 2 / 2 GB / 20 GB | Monitored endpoint |
| `win11-ep` | 10.10.10.30 | planned | Windows endpoint with Sysmon |

Both Linux VMs boot from the Ubuntu 24.04 cloud image `release-20261017`. It is downloaded once, checked against Canonical's published SHA256 and uploaded into the pool. Each VM then gets a thin qcow2 overlay on top of that base image. Its cloud-init seed (hostname, the `lab` user and its SSH key, timezone) is built as an ISO with `xorriso` and uploaded as a volume. The VM is defined from an XML template.

Why: everything goes through the libvirt API (lab rule 2), so nothing writes into `/var/lib/libvirt/images` directly. cloud-init is kept minimal so the first boot needs no network. Packages are installed afterwards by Ansible, once a check has confirmed the VM can reach the apt mirror. When the check fails, it says whether the host or the mirror is at fault.

Where: `roles/lab_vm`, `playbooks/20-vms.yml`, `playbooks/99-destroy.yml`. The SSH key and known_hosts live in the repo's gitignored `.secrets/` and `.ssh/`. The VMs don't start with the host: run `make vms` after a reboot. It reports no changes when everything is already in place.

</details>

<details>
<summary><strong>Wazuh server</strong> (<code>make wazuh</code>)</summary>

`wazuh-server` runs the Wazuh manager, indexer and dashboard in one VM, installed by Wazuh's official assisted installer with `--all-in-one`.

Why the pinning looks unusual: the installer's address always serves the newest patch release and has no option to choose a version. The pin is therefore enforced twice. The script must match a recorded SHA256, and the version written inside it must equal `wazuh_version`. When Wazuh publishes a new release, the run stops and says which two values to update after reading the release notes. The server packages are then held with `dpkg` so `apt` can't move them.

Agents need a password to enroll. The password comes from an encrypted Ansible Vault (`inventory/group_vars/all/vault.yml`). The passwords the installer generates are fetched into the gitignored `.secrets/`, readable only by the owner.

Where: `roles/wazuh_server`, `playbooks/30-wazuh-server.yml`, version pins in `inventory/group_vars/all/main.yml`. The playbook verifies the open ports (1514, 1515, 55000, 443, 9200), that the API reports the pinned version, and that the dashboard answers from the host at `https://10.10.10.10`.

</details>

<details>
<summary><strong>Endpoint telemetry: auditd and the Wazuh agent</strong> (<code>make agents</code>)</summary>

auditd on `ubuntu-ep` loads 17 curated rules (`roles/auditd/files/50-detlab.rules`):

- every program started by a logged-in user (`execve` with a login uid of 1000 or more);
- writes to account, sudoers, cron, systemd unit, sshd and `ld.so.preload` files;
- setuid permission changes.

The rules reuse the key names Wazuh's stock rules already know (`audit-wazuh-c`, `-w`, `-a`), so they raise alerts without custom rules: 80792 for a command, 80790 for a write, 80791 for an attribute change. Detections add their own audit rules next to these, as separate files.

The Wazuh agent is installed from Wazuh's apt repository. The repository key is pinned by fingerprint, and that key expires on 2027-05-15. The agent package is pinned to the server's version and held. The agent reads `audit.log` and the systemd journal.

Why: start small. Every audit rule costs events per second, and a detection adds exactly the telemetry it needs.

Where: `roles/auditd`, `roles/wazuh_agent_linux`, `playbooks/40-linux-agents.yml`. `make agents` ends with an end-to-end check. It runs a harmless command carrying a unique marker on the endpoint, as the `lab` user, then searches the indexer for that marker. The marker must come back as alert 80792, or the run fails.

</details>

<details>
<summary><strong>Egress firewall</strong> (<code>make firewall-check</code>)</summary>

The VMs may reach the internet, but not the host or the home network. The firewall was set up by hand with `sudo` (steps 7 and 7b in [docs/host-setup.md](docs/host-setup.md)), and the playbook only verifies it.

- `virbr-detlab` sits in its own firewalld zone, `detlab`, which lets only DHCP and DNS through to the host.
- A policy, `detlab-egress`, accepts forwarded traffic from that zone but rejects all private and special ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 and 169.254.0.0/16.
- firewalld direct rules in the `raw` table drop connections the VMs start toward any of the host's own addresses, except DNS and DHCP. They match only TCP packets that open a connection (SYN without ACK) and UDP. Why that matters is explained under "Problems met".

`make firewall-check` first compares the live and permanent firewall configuration with the inventory. Then, from inside both VMs, it tries every TCP port the host is listening on, through 10.10.10.1 and through the host's LAN address, and pings the home router. All of those must fail. Five things must still work: DNS through the host, the apt mirror, Wazuh's package server and the manager's two agent ports (1514 and 1515). The check was watched failing before the firewall existed and passing after. The number of blocked targets follows whatever the host is listening on at the time (11 in the run above).

Where: `playbooks/60-egress-firewall.yml`, settings in `inventory/group_vars/all/main.yml`.

</details>

<details>
<summary><strong>Snapshots and revert</strong> (<code>make snapshot</code>, <code>make revert</code>)</summary>

Both VMs have an offline snapshot called `baseline`, taken with the firewall in place and before any detection content was deployed. `make snapshot` shuts the VMs down cleanly, takes an atomic internal snapshot and starts them again. `make revert VMS=ubuntu-ep` asks for confirmation (`CONFIRM=yes` skips the question), reverts, boots and waits for SSH.

Why offline: a VM reverted from a live snapshot resumes with its clock frozen at snapshot time, and Wazuh would reject or misplace its events. A reverted offline snapshot boots fresh with the right time.

Where: `playbooks/50-snapshot.yml`, `playbooks/51-revert.yml`. Checked by planting a file after the snapshot, reverting, and confirming the file was gone and `make agents` still passed.

</details>

<details>
<summary><strong>Detection framework</strong> (<code>make detections</code>, <code>make detection-samples</code>, <code>make detection-test</code>)</summary>

A detection is a folder `detections/<ATT&CK ID>-<slug>/`. Only `README.md` and `test.yml` are required:

| File | Purpose |
|---|---|
| `README.md` | The write-up: technique, before, telemetry, logic, tests, result, noise, blind spots |
| `rules.xml`, `decoders.xml` | Wazuh content, deployed as `/var/ossec/etc/rules/detlab-<ID>.xml` |
| `auditd.rules` | Endpoint telemetry, deployed as `/etc/audit/rules.d/60-detlab-<ID>.rules` |
| `samples/*.log`, `samples/samples.yml` | Real events and the rule, level and decoder each must produce |
| `test.yml` | The live test: target VM, commands, cleanup, expected rules, Atomic Red Team reference |
| `evidence/` | `baseline.json` (stock rules only) and `alert.json` (after) |

Custom rule IDs come in blocks of 100 per technique, recorded in [detections/README.md](detections/README.md).

`make detections` deploys every folder's content to the manager and the endpoint, then replays every sample through `wazuh-logtest`. A sample that doesn't hit its rule fails the run and is named. On the manager, new rules are checked with `wazuh-analysisd -t` before the restart. A broken rule file is rolled back, so the manager keeps running on its previous rules. On the endpoint, a fragment `augenrules` can't load is rolled back too. Rules are reloaded whenever a file changed or an expected key is missing from the running set, so an interrupted run heals on the next one. Files of a deleted detection are removed.

`make detection-samples KEY=<audit key> [SINCE=...]` pulls events with that key from the endpoint's audit log. It joins the records of each event into one line, exactly as the agent sends them, which is the format `wazuh-logtest` needs. Samples are real captured events, not hand-written ones.

`make detection-test ID=<technique>` runs these steps in order:

1. checks the ID and the test definition;
2. runs the firewall check;
3. deploys and replays the samples;
4. notes the time on the manager;
5. runs the test commands on the endpoint, then the cleanup, which runs whatever happens;
6. waits for each expected rule in the indexer, counting only alerts newer than step 4;
7. saves the alerts as `evidence/alert.json`;
8. reverts the endpoint.

Each step records a fact when it succeeds, and the steps after it refuse to run without that fact. So a failed firewall check or deploy can never be followed by test commands, and a failed test is never followed by evidence or a revert. On failure the endpoint is kept as it is for investigation, and the run prints the `make revert` command.

`BASELINE=yes` records what stock Wazuh makes of the same commands, as `evidence/baseline.json`. It refuses to run while the detection's own content is still loaded on either VM, so the "before" picture can't include the "after".

Test commands are stock binaries already on the VM (`modprobe dummy`, `useradd`). Each one references the matching [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test by number and GUID. Nothing is downloaded.

Where: `roles/detections`, `playbooks/70-detections.yml`, `71-detection-test.yml`, `72-detection-samples.yml`.

</details>

<details>
<summary><strong>Screenshots tool</strong> (<code>make screenshots</code>)</summary>

`tools/screenshots/capture.py` logs in to the dashboard with headless Chromium (Playwright) and saves the five images in `docs/img/`. Playwright is installed into the repo's virtualenv and the browser into the gitignored `.playwright/`.

A shot is refused, and no file is written, when:

- the alert it needs isn't in the time range. The message names the `make detection-test` to run.
- the page text contains a LAN address (172.16.0.0/12 or 192.168.0.0/16), the host's user name or its hostname.

The password is read from `.secrets/` and never printed, and the login page is never captured. The release banner and toasts are hidden with CSS for the shot only. `make screenshots ONLY=agents,mitre SINCE=7d` takes a subset over a wider range. Unit tests: `.venv/bin/python -m pytest -q`.

</details>

## Running it

You need a Linux host with KVM, about 10 GB of free RAM for the two VMs and 80 GB of disk. The one-time host setup, which needs `sudo`, is in [docs/host-setup.md](docs/host-setup.md):

1. virtualization packages;
2. the libvirt daemons;
3. your user in the `libvirt` group;
4. a verification step;
5. a Docker fix, if Docker is installed;
6. Ansible inside the repo;
7. the egress firewall.

The agent enrollment password lives in an encrypted Ansible Vault, `inventory/group_vars/all/vault.yml`. On a new machine, follow `inventory/vault.example.yml` to create your own vault, and put its password in `.secrets/vault-pass` (gitignored). Ansible and `make` read it from there automatically. Keep a copy of that file somewhere safe: without it the vault can't be decrypted.

After that, no command needs `sudo`:

| Command | What it does | Success looks like |
|---|---|---|
| `make preflight` | Read-only checks of the host | every check passes |
| `make network` | Network and storage pool | `changed=0` on a second run |
| `make vms` | Create or start the VMs | both VMs reach the apt mirror |
| `make wazuh` | Wazuh all-in-one (about 40 min on a slow link) | API reports v4.14.11 |
| `make agents` | auditd, the agent, end-to-end check | `rule 80792 "Audit: Command: /usr/bin/echo."` |
| `make firewall-check` | Isolation test from inside both VMs | `N host/LAN targets blocked, 5 required targets reachable.` |
| `make snapshot` | Offline `baseline` snapshot | snapshot listed by `virsh snapshot-list` |
| `make detections` | Deploy detections, replay samples | `6 sample(s) matched.` |
| `make detection-test ID=T1547.006` | Live test of one detection | the expected rules found, endpoint reverted |
| `make screenshots` | Retake the README images | `saved docs/img/...` five times |
| `make revert VMS=ubuntu-ep` | Roll a VM back to `baseline` | SSH back up |
| `make destroy` | Remove the VMs (keeps network, pool, base image) | asks first unless `CONFIRM=yes` |
| `make help` | List every target | |

The dashboard is at `https://10.10.10.10`, and the admin password is in `.secrets/wazuh-passwords.txt`. After the host boots, give the server a few minutes. Until the manager API is up, the dashboard shows "Could not select any API entry".

Repository layout:

```text
inventory/        hosts.yml (VMs), group_vars/all/main.yml (network, firewall, pins), vault.yml (encrypted)
playbooks/        one playbook per step, numbered in build order
roles/            lab_network, lab_pool, lab_vm, wazuh_server, auditd, wazuh_agent_linux, detections
detections/       one folder per technique, plus the index and rule ID registry
tools/screenshots capture.py and its tests
docs/             host-setup.md, readme-design.md, img/
```

## Problems met

These problems took up a good part of the build, and none were planned for. Each one shows how security tooling behaves on an ordinary laptop that also runs other software.

### The lab could still reach the laptop's databases

The laptop runs development databases in Docker. After the firewall was in place, the isolation test showed the VMs could still connect to them, although every firewalld setting looked right. Docker publishes container ports by rewriting the destination of incoming packets (DNAT), and firewalld accepts connections whose destination was rewritten before it evaluates its policies. The lab's policy never saw that traffic. The fix drops new connections from the lab to the host's own addresses in the `raw` table, which runs before Docker's rewrite. The leak showed up only because the test probes every listening port from inside a VM.

### The first fix blocked too much

The first version of that rule also cut the host off from its own VMs. In the `raw` table, packets are filtered before connection tracking, so a rule there can't tell a reply from a new connection. The working rule drops only TCP packets that open a connection (SYN without ACK), plus UDP, so the VMs' replies to the host get through.

### The VMs lost the internet twice

Docker sets the host's default policy for forwarded traffic to "drop", which silently cut the VMs off. Hand-typed exception rules fixed it until a routine `firewall-cmd --reload` erased them. The lasting fix is Docker's `ip-forward-no-drop` setting, which stops it changing the policy at all and leaves filtering to firewalld.

### A version pin that didn't pin anything

The plan said Wazuh 4.14.10. On install day, the installer at the same address had already moved to 4.14.11, and it has no version option. That is why the installer is now checked by SHA256 and by the version written inside it.

### Ubuntu's own servers were unreachable

From the network the laptop was on, Canonical's archive didn't answer while other mirrors did. The mirror is now a setting (`ubuntu_mirror`).

### `auditctl` prints keys two ways

A watch's key appears as `-k name`, but a system-call rule's key appears as `-F key=name`. The first syscall-based detection therefore loaded fine, was reported missing and was rolled back, until the key check learned both spellings.

### A rule fired on its own installation

Loading audit rules makes the kernel log a configuration-change event that carries the new rule's key. Without a guard on the record type, the unload rule (level 8) fired every time the rules were deployed. Two real configuration-change events are now kept as near-miss samples, so the guard can't be removed by accident.

### Smaller ones

The code editor ran in a Flatpak sandbox that hid the virtualization tools, so the work moved to a normal terminal. Every libvirt call asked for an administrator password until the user joined the `libvirt` group, so the playbooks now refuse to start without it. Every Ansible run is itself logged by auditd as commands from the `lab` user, so live tests match alerts on their content and on time, never on the rule number alone.

## What comes next

- More Linux techniques with the same loop, for example T1053.003 (cron persistence), where the events already exist but have no ATT&CK label yet.
- The Windows 11 endpoint (`win11-ep`) with Sysmon and the Wazuh Windows agent.

## Glossary

| Term | Meaning |
|---|---|
| ATT&CK | MITRE's catalogue of attacker techniques; IDs like T1547.006 name one technique |
| Atomic Red Team | A public library of small tests, one per ATT&CK technique |
| auditd | The Linux audit daemon; records system calls and file access that match its rules |
| auid | Audit login uid: the user who logged in, kept across `sudo` and `su`; unset for services and the kernel |
| Detection | A rule that turns raw events into an alert for one attacker behaviour |
| DNAT | Rewriting a packet's destination address, used by Docker to publish container ports |
| Indexer | The search database (OpenSearch based) where Wazuh stores alerts |
| KVM / libvirt | Linux virtualization and the API that manages its VMs, networks and disks |
| Manager | The Wazuh component that decodes events and matches rules |
| Near miss | An event that looks like the target but must not trigger the rule; kept as a test |
| Sysmon | Microsoft's activity logger for Windows |
| Wazuh | Open-source security monitoring: agents, manager, indexer and dashboard |
| `wazuh-logtest` | Wazuh's tool that shows which rule a given log line would hit |
