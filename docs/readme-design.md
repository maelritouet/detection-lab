# Design: portfolio README with screenshots

Date: 2026-12-03. Status: draft, awaiting approval.

## Intent

One README, two readers:

1. **Hiring manager for security / detection roles, skimming for a minute.** The top of the page must show, without scrolling far, that the lab works and produces real detections: a real alert, a results table, the architecture.
2. **The owner, months from now.** Reading only the README, they must understand how every part works, why it is built that way, where it lives in the repo, and how to run it again. No dependency on any other document.

## Goals

- A rewritten `README.md`, one page: skim section first, in-depth section below in collapsible `<details>` blocks.
- Real screenshots of the Wazuh dashboard in `docs/img/`, taken by a script that can be re-run (`make screenshots`).
- Mermaid diagrams (rendered natively by GitHub) for the architecture and the detection loop.
- The three lab rules stated publicly in the README, so the code comments' "lab rule N" references point at something.

## Non-goals

- A website, GitHub Pages, badges, GIFs or video.
- Changing any lab behaviour. Only the README, images, the capture script and its make target are added.
- Rewriting the detection write-ups (they are already linked as the proof).

## Anti-goals

- Any secret, password, token, host LAN address (172.16.x / 192.168.x), host username or hostname in an image or in the README.
- Padded or generic prose. The README is edited for plain, specific language.
- Screenshots that silently go stale or show an empty dashboard.

## Constraints

- Lab rules: nothing written outside the repo (browser and caches inside the repo, gitignored), no sudo on the host (if Chromium needs system libraries that are missing, stop and ask; never run `playwright install-deps`).

## Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| Playwright with bundled Chromium, browser stored in the repo | ~150 MB download; scriptable login, element and full-page shots | Chosen |
| Selenium + system Firefox | No browser download, but needs geckodriver; weaker element capture | Rejected |
| `firefox --headless --screenshot` | Nothing to install, but cannot log in | Rejected |
| Owner takes screenshots by hand | No tooling, but every retake is manual | Rejected by the owner |

## Design

### Page outline

```
# detection-lab
One-paragraph pitch: a home lab for detection engineering on one laptop
(KVM, Wazuh 4.14.11, auditd, Ansible), with tested, documented detections.
[hero screenshot: the T1547.006 alert (100101, level 12) in the dashboard]

## Results                     table: technique · outcome · rules · write-up link
## Architecture                Mermaid: host + firewall zone + VMs + event flow
## How a detection is built    Mermaid: capture sample → logtest → live test →
                               evidence → revert; short real terminal excerpt of
                               a passing `make detection-test`
## Screenshots                 3-4 captioned images (agents, MITRE view,
                               T1136.001 alert, custom rules)
## Lab rules                   the three rules, in plain words
---- skim ends; everything below in <details> per section ----
## How it works                one fold per layer: network · VMs · Wazuh server ·
                               auditd + agent · egress firewall · snapshots ·
                               detection framework. Each: what it does, why this
                               way, where in the repo, how it's verified
## Running it                  host prerequisites (link docs/host-setup.md),
                               every make target in order, what success looks like
## Problems met                the existing stories (Docker DNAT bypass, raw-table
                               fix, FORWARD DROP, installer pin, mirror), tightened
## Glossary
```

### Screenshots (`docs/img/`, PNG)

| File | Shows |
|---|---|
| `alert-t1547-006.png` (hero) | Expanded 100101 alert: rule, level 12, MITRE T1547.006, agent ubuntu-ep, `modprobe dummy` |
| `agents.png` | Agents list: ubuntu-ep active, v4.14.11 |
| `mitre.png` | MITRE ATT&CK view with T1547.006 (and T1136) present |
| `alert-t1136-001.png` | Rule 5902 "New user added" for `detlab-t1136` |
| `custom-rules.png` | Rules page filtered to the custom detlab file (100100–100102) |

Fixed viewport (e.g. 1440×900), light theme, time range wide enough to include the alerts.

### Capture script

- `tools/screenshots/capture.py` (Python Playwright), run by `make screenshots`.
- `make screenshots` installs Playwright from `requirements-docs.txt` into `.venv` on demand and Chromium into `.playwright/` (gitignored, `PLAYWRIGHT_BROWSERS_PATH`). No pip cache in `$HOME`.
- Logs in to `https://10.10.10.10` with the admin password read from `.secrets/wazuh-passwords.txt` (never printed, never captured: the login page is not screenshotted).
- Refuses to write an image if the alert it needs isn't present in the chosen time range (so no empty dashboards); the message says to run `make detection-test ID=…` first.
- After capture, a privacy check scans the page text of each shot for 172.16./192.168. addresses and the host's username/hostname, and fails if found.

### Content sources

The README is written from the repo itself: inventory, playbooks, roles, Makefile, `docs/host-setup.md`, the two detection write-ups and their evidence. Numbers (firewall targets, noise counts, rule levels) are taken from the evidence and current runs, not from memory. Firewall-check count is stated as "every port the host listens on" rather than a fixed number, since it changes with the host.

## Left to the builder

Dashboard URLs/navigation for each view, selectors, exact captions and Mermaid styling, wording, order of folds.

## Calls made by the designer

- Playwright over the alternatives (owner handed over the how).
- `<details>` folds for the in-depth part, so the page stays one file but skims short.
- Screenshot script refuses to capture empty views instead of capturing whatever is there.
- Terminal output shown as text, not images (searchable, never stale-looking).
