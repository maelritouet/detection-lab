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

**Immediate fix** (until the next reboot), so you don't have to restart Docker and its containers:

```bash
sudo iptables -I DOCKER-USER -i virbr-detlab -j ACCEPT
sudo iptables -I DOCKER-USER -o virbr-detlab -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

Neither change opens the host up. They only remove Docker's veto: firewalld still filters forwarded traffic with its own rules, and the phase 7 egress firewall still applies.

## 6. Ansible (no sudo, everything stays in the repo)

From the repo root:

```bash
make preflight
```

This creates `.venv/` (with `--system-site-packages`, so it picks up `python3-libvirt`), installs `ansible-core` without writing a pip cache in `$HOME`, installs the Ansible collections into `./collections`, and then runs the read-only preflight checks.
