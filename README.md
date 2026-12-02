# detection-lab

A small security lab that runs entirely on one Linux laptop. Its purpose is to answer a practical question: when someone attacks a computer, does the monitoring notice, and what does the alert look like?

## The idea in plain words

Companies watch their computers with monitoring software that records what happens on each machine and raises an alert when something looks like an attack. Writing and testing those alerts is a job of its own, called detection engineering. It needs a safe place to practise, with real machines you are allowed to attack, where a mistake can't hurt anything that matters.

This repository builds that place. Every machine in the lab is a virtual machine: a complete computer simulated in software, running on the laptop the way a document runs in a word processor. There are two today.

- A monitoring server. It runs Wazuh, a free, open-source security monitoring system, which collects reports from the other machines, analyses them and shows alerts on a web dashboard.
- A test computer running Ubuntu Linux. It records every program a user starts on it and reports to the monitoring server. This is the machine that will be "attacked" in exercises.

A Windows 11 test computer is planned next.

Apart from a one-time setup of the laptop, nothing in the lab is built by hand. Scripts in this repository create the machines, install the software and check the result, so the whole lab can be erased and rebuilt from scratch, and anyone can read exactly how it was put together.

## What works today

When someone runs a command on the test computer, an alert appears on the monitoring server in under a minute. An automatic test proves this on every run: it starts a harmless command carrying a unique tag on the test computer, then searches the monitoring server's alerts for that tag. If the tag never arrives, the test fails.

The test computers can reach the internet, which exercises will need for downloading tools. They cannot reach the laptop that hosts them or any other device on its home network. A second automatic test checks this from inside each virtual machine, connecting to everything that must stay closed and everything that must stay open.

After an exercise, one command rolls a machine back to a clean saved state, a bit like reloading a saved game. The roll-back was tested by leaving a file on a machine, rolling back and confirming the file was gone.

## Ground rules

The lab follows three written rules.

1. Attack tools never run on the laptop itself, only inside the lab's virtual machines, and only after the network test above has passed in the same session. Attack tools are real software that does real damage, so they stay in the sandbox.
2. Nothing outside this project's folder gets modified. The tools are configured to keep their files inside the project, and the virtual machines' disks are managed only through the virtualization software's own interface.
3. Any command that needs administrator rights on the laptop is shown to the owner, explained, and run only after approval, one command at a time.

Every firewall change on the laptop was typed by hand after reading what it did.

## How it is built

```
Fedora laptop (KVM / libvirt, firewalld)
└── virtual network "detlab", 10.10.10.0/24, own firewall zone
    ├── wazuh-server  10.10.10.10   Wazuh 4.14.11 all-in-one (manager, indexer, dashboard)
    ├── ubuntu-ep     10.10.10.20   Ubuntu 24.04, auditd, Wazuh agent 4.14.11
    └── win11-ep      10.10.10.30   planned: Windows 11, Sysmon, Wazuh agent
```

An event travels like this: the Linux kernel reports a program start to auditd, the Wazuh agent ships the audit log to the manager, the manager's rules turn it into an alert (rule 80792, "Audit: Command"), and Filebeat stores the alert in the indexer, where the dashboard reads it.

Everything is automated with Ansible and driven by `make` targets. A few principles held throughout:

- Every setup playbook was run a second time, and that second run reported zero changes.
- Versions are pinned and the pins are enforced. The Ubuntu image is verified against its published SHA256, the Wazuh installer against a recorded SHA256 plus the version embedded in it, and Wazuh's package signing key against its fingerprint.
- Checks test behaviour, and each one was seen failing before it was trusted. The end-to-end alert test uses a fresh marker each time, the roll-back test plants a file first, and the firewall test failed against three different real problems before it passed.
- Secrets live in an encrypted Ansible Vault or in a git-ignored folder. No secret is stored unencrypted in the repository.

| Phase | What it does | Command | Done |
|---|---|---|---|
| 1 | Read-only checks of the laptop | `make preflight` | 2026-11-26 |
| 2 | Virtual network and disk storage | `make network` | 2026-11-27 |
| 3 | The two Linux virtual machines | `make vms` | 2026-12-01 |
| 4 | Wazuh monitoring server | `make wazuh` | 2026-12-01 |
| 5 | auditd and Wazuh agent, end-to-end alert test | `make agents` | 2026-12-01 |
| 6 | Saved states and roll-back | `make snapshot`, `make revert` | 2026-12-01 |
| 7 | Network isolation of the lab, verified from inside | `make firewall-check` | 2026-12-01 |
| 8 | Detection cycle: custom rules, deployed and tested | `make detections`, `make detection-test` | 2026-12-02 |

The details of each phase are in [docs/PLAN.md](docs/PLAN.md).

## Detections

A detection is a rule that turns raw events into an alert someone would act on. Phase 8 builds the loop for writing them. For one attack technique at a time, the lab records what the stock Wazuh rules show when the technique is run on the test computer, adds a custom rule where that falls short, and runs the technique again to check that the new alert appears. Each technique has its own folder under `detections/` holding the rules, real sample events, the live test and a write-up.

Two techniques are done. Loading a kernel module (code that runs inside the operating system with no limits, a favourite hiding place for rootkits) was a gap: stock Wazuh only noted that a program ran. Three custom rules now report the load itself, and the most serious one fires only when a logged-in person did it. Creating a local account turned out to be covered already by a stock Wazuh rule, so nothing was added, and the write-up shows the proof. Both outcomes count as results.

Every live test runs the network test first and stops if it doesn't pass. Rules are checked on the monitoring server before it restarts, and rolled back if they are invalid. The index of detections and the rule-number registry are in [detections/README.md](detections/README.md).

## Problems met along the way

A good part of the work went into problems nobody planned for. Each shows something about how security tools behave on an ordinary laptop that also runs other software.

### The lab could still reach the laptop's databases

The laptop also runs some development databases in Docker. After the lab's firewall was set up, the network test showed that the test computers could still connect to those databases. The firewall's settings all looked correct.

Docker publishes container ports by rewriting the destination of incoming packets (DNAT), and firewalld accepts any connection whose destination was rewritten before it evaluates its policies. The lab's policy never saw that traffic. The fix drops new connections from the lab to any of the laptop's own addresses in the `raw` table, which runs before Docker's rewrite. The leak showed up only because the test probes every listening port from inside a VM; the configuration itself looked right.

### A fix that blocked too much

The first version of that fix cut the laptop off from its own virtual machines. In the `raw` table, packets are filtered before connection tracking, so a rule there can't tell a reply from a new connection. The working rule drops only TCP packets that open a connection (SYN without ACK) plus UDP, so the virtual machines' replies to the laptop pass.

### The virtual machines lost the internet twice

Docker sets the laptop's default policy for forwarded traffic to "drop", which silently cut the virtual machines off. The first workaround was a pair of hand-typed exception rules, and a routine firewall reload erased them. The lasting fix is a Docker setting (`ip-forward-no-drop`) that stops it changing the policy at all, leaving filtering to firewalld.

### A version pin that didn't pin anything

The plan said Wazuh 4.14.10. On install day, the official installer at the same address had already moved to 4.14.11, and it has no option to choose a version. The automation now checks the installer's SHA256 and the version written inside it, and stops with instructions when Wazuh publishes a new release.

### Ubuntu's own servers were unreachable

From the network the laptop was on, Canonical's main download servers did not answer, while other Ubuntu mirrors did. The package mirror is now a setting, and the check that runs after each VM boots says whether the fault is on the laptop or on the mirror.

### Smaller surprises

The code editor turned out to run inside a sandbox (Flatpak) that hid the virtualization tools, so the work moved to a normal terminal. Every virtualization command also triggered an administrator password prompt until the owner's account joined the `libvirt` group, and the scripts now refuse to start until it has.

## What comes next

- More detections on the Linux test computer, using the same loop: run a known technique, see what Wazuh catches, write a rule for what it misses, check that it fires.
- The Windows 11 test computer with Sysmon, Microsoft's detailed activity logger for Windows.

## Using the lab

You need a Linux machine with KVM, about 10 GB of free RAM for the two virtual machines, and 80 GB of disk. The one-time setup that needs administrator rights is in [docs/host-setup.md](docs/host-setup.md). After that:

```bash
make preflight        # read-only checks of the host
make network          # virtual network + storage pool
make vms              # create and boot the VMs
make wazuh            # Wazuh all-in-one server
make agents           # auditd + agent + end-to-end alert test
make firewall-check   # isolation test, from inside the VMs
make detections       # deploy detection rules and replay their sample events
make detection-test ID=T1547.006   # live test of one detection
make snapshot         # save a clean state
make revert VMS=ubuntu-ep    # roll a VM back after an exercise
make help             # everything else
```

The Wazuh dashboard is then at `https://10.10.10.10`. Its generated passwords land in `.secrets/wazuh-passwords.txt`, which git ignores.

## Words used here

| Word | Meaning |
|---|---|
| Virtual machine (VM) | A complete computer simulated in software, running on another computer |
| SIEM | Security monitoring software that gathers events from many machines and turns suspicious ones into alerts. Wazuh is one |
| Agent | A small program on each watched machine that sends its events to the SIEM |
| auditd | The Linux service that records security-relevant actions, such as programs being started |
| Sysmon | Microsoft's tool that does a similar job on Windows |
| Firewall | Rules on a computer that decide which network connections are allowed |
| Snapshot | A saved state of a virtual machine that it can be rolled back to |
| Ansible | Automation software that configures machines from written instructions |
| Detection engineering | Writing and testing the rules that turn raw events into useful alerts |
