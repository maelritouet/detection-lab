# Host setup (phase 0)

One-time setup of the Fedora host. **Every command marked `sudo` is for you to run yourself**, in your own terminal (lab rule 3). Nothing else in this repo needs root on the host, except the egress firewall later (phase 7).

## 1. Install virtualization tools

```bash
sudo dnf install @virtualization python3-libvirt python3-lxml xorriso
```

| Package | Why |
|---|---|
| `@virtualization` | QEMU/KVM, libvirt daemons, `virsh`, `virt-install`, `qemu-img`, `virt-manager` (handy for the Windows console later) |
| `python3-libvirt` | Python bindings used by the `community.libvirt` Ansible collection |
| `python3-lxml` | XML handling for `community.libvirt.virt_net` |
| `xorriso` | builds the cloud-init seed ISO |

## 2. Enable the libvirt daemons

Fedora uses modular libvirt daemons, which start on demand via sockets. This is usually already enabled after step 1, and running it again is harmless:

```bash
sudo systemctl enable --now virtqemud.socket virtnetworkd.socket virtstoraged.socket \
  virtnodedevd.socket virtnwfilterd.socket virtsecretd.socket
```

## 3. Let your user manage libvirt without sudo or password prompts

Required. Without it, polkit still lets `wheel` members in, but **asks for the admin password on every libvirt connection** (each `virsh` call and each Ansible task). The only passwordless rule (`/usr/share/polkit-1/rules.d/50-libvirt.rules`) is for the `libvirt` group.

```bash
sudo usermod -aG libvirt "$USER"
```

Then **log out and back in**. A new terminal tab isn't enough, and VS Code must be restarted too, because group membership is only read at login.

> **Trade-off:** members of `libvirt` can control `qemu:///system`, which can attach host files and devices to VMs. That's effectively root on the host. It's the standard setup for a single-user lab machine, and it's what lets every playbook after this step run without sudo.

## 4. Verify (no sudo)

```bash
id -nG | tr ' ' '\n' | grep -x libvirt          # prints "libvirt" (if not, you haven't logged out/in yet)
virsh -c qemu:///system version                  # prints library + hypervisor versions
virt-host-validate qemu                          # every line should be PASS (a WARN about IOMMU is fine)
```

## 5. If Docker is installed: let libvirt NAT through

Symptom: VMs resolve DNS but can't reach the internet (`apt` times out), **while the host itself can**. If the host can't reach the mirror either, it's your network, not Docker: change `ubuntu_mirror` in `inventory/group_vars/all/main.yml`.

Cause: when Docker starts, it sets the host's iptables `FORWARD` policy to **DROP** and only allows its own bridges. Traffic from `virbr-detlab` is forwarded traffic, so it's dropped. With nftables, a drop in *any* table is final, so libvirt's and firewalld's accept rules can't override it.

**Permanent fix** (takes effect the next time Docker starts, e.g. after a reboot; doesn't touch running containers):

```bash
sudo mkdir -p /etc/docker      # Fedora's moby-engine doesn't create it
echo '{ "ip-forward-no-drop": true }' | sudo tee /etc/docker/daemon.json
```

`tee` should echo the JSON back. If `/etc/docker/daemon.json` already exists, add the key to it instead of overwriting it.

**Immediate fix** for the current boot, with no Docker restart:

```bash
sudo iptables -P FORWARD ACCEPT
```

This undoes Docker's DROP policy until the next reboot. After the reboot, `daemon.json` stops Docker from setting it again. Forwarded traffic is still filtered by firewalld, including the lab's `detlab` zone and policy from step 7.

> Avoid the often-suggested `iptables -I DOCKER-USER -i virbr-detlab -j ACCEPT`. These rules aren't saved, and on 2026-12-01 a `firewall-cmd --reload` wiped them, which silently cut the VMs off from the internet again.

## 6. Ansible (no sudo, everything stays in the repo)

From the repo root:

```bash
make preflight
```

This creates `.venv/` (with `--system-site-packages`, so it picks up `python3-libvirt`), installs `ansible-core` without writing a pip cache in `$HOME`, installs the Ansible collections into `./collections`, and then runs the read-only preflight checks.

## 7. Egress firewall for the lab (sudo, before ANY attack tooling)

lab rule 1: no attack tooling runs in a VM until this is in place and `make firewall-check` passes.

Goal: lab guests can reach the internet, but **not the host** (only DHCP + DNS on 10.10.10.1), **not your LAN**, and **not Docker containers** (which publish on `0.0.0.0`, i.e. on the lab bridge too). Host → guests (SSH, dashboard, Ansible) is unaffected.

Design: `virbr-detlab` gets its own firewalld zone `detlab`, separate from libvirt's shared `libvirt` zone (`target: ACCEPT`, which also holds `virbr0`). A policy `detlab-egress` (priority -100, evaluated before Docker's `docker-forwarding` at -1) accepts forwarded traffic from `detlab`, except to private ranges.

Run these one at a time (each is one approval under rule 3):

```bash
# Zone for the lab bridge: input to the host limited to DHCP + DNS
sudo firewall-cmd --permanent --new-zone=detlab
sudo firewall-cmd --permanent --zone=detlab --add-service=dhcp --add-service=dns
sudo firewall-cmd --permanent --zone=detlab --add-forward      # VM<->VM if br_netfilter ever gets loaded

# Policy for traffic the host forwards from the lab
sudo firewall-cmd --permanent --new-policy=detlab-egress
sudo firewall-cmd --permanent --policy=detlab-egress --add-ingress-zone=detlab
sudo firewall-cmd --permanent --policy=detlab-egress --add-egress-zone=ANY
sudo firewall-cmd --permanent --policy=detlab-egress --set-target=ACCEPT
sudo firewall-cmd --permanent --policy=detlab-egress --set-priority=-100
sudo firewall-cmd --permanent --policy=detlab-egress \
  --add-rich-rule='rule family="ipv4" destination address="10.0.0.0/8" reject' \
  --add-rich-rule='rule family="ipv4" destination address="172.16.0.0/12" reject' \
  --add-rich-rule='rule family="ipv4" destination address="192.168.0.0/16" reject' \
  --add-rich-rule='rule family="ipv4" destination address="100.64.0.0/10" reject' \
  --add-rich-rule='rule family="ipv4" destination address="169.254.0.0/16" reject'

# Apply
sudo firewall-cmd --reload
```

### 7b. Close the Docker bypass

firewalld accepts any connection whose destination Docker rewrote (DNAT), *before* evaluating zones or policies (`ct status dnat accept`). Docker publishes ports on `0.0.0.0` via DNAT, so without this step the VMs can still reach every published container port through `10.10.10.1` or the host's LAN IP (verified on 2026-12-01: Postgres, Redis, Mongo, Supabase Kong).

Fix: drop lab traffic to any host address in the **raw** table, which runs before Docker's DNAT, keeping only DNS and DHCP. These are firewalld *direct* rules, so they're permanent and don't depend on Docker's start order.

```bash
sudo firewall-cmd --permanent --direct --add-rule ipv4 raw PREROUTING 0 -i virbr-detlab -m addrtype --dst-type LOCAL -p udp -m multiport --dports 53,67 -j ACCEPT
sudo firewall-cmd --permanent --direct --add-rule ipv4 raw PREROUTING 0 -i virbr-detlab -m addrtype --dst-type LOCAL -p tcp --dport 53 -j ACCEPT
sudo firewall-cmd --permanent --direct --add-rule ipv4 raw PREROUTING 1 -i virbr-detlab -m addrtype --dst-type LOCAL -p tcp --syn -j DROP
sudo firewall-cmd --permanent --direct --add-rule ipv4 raw PREROUTING 1 -i virbr-detlab -m addrtype --dst-type LOCAL -p udp -j DROP
sudo firewall-cmd --reload
```

- `ACCEPT` in `raw` only means "skip the DROPs below"; the zone and policy still apply afterwards.
- Only connections **started by a VM** are dropped: TCP SYN without ACK, and UDP. The `raw` table runs *before* connection tracking, so it can't use `--ctstate`. A blanket DROP would also eat the VMs' replies to the host (SSH, Ansible), as happened on 2026-12-01. ICMP is left to the zone.

Then, without sudo:

```bash
make network RECREATE=yes   # moves virbr-detlab into the detlab zone (shuts down / restarts running VMs)
make firewall-check         # proves it from inside the VMs
make agents                 # agent link + end-to-end alert still work
```

Undo (sudo): the three `--direct --remove-rule ...` counterparts of 7b, `firewall-cmd --permanent --delete-policy=detlab-egress`, `firewall-cmd --permanent --delete-zone=detlab`, `firewall-cmd --reload`, then set `lab_firewalld_zone: ""` and `make network RECREATE=yes`.
