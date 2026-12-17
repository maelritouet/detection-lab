"""Take the README screenshots of the Wazuh dashboard.

Run through `make screenshots`, which installs Playwright and Chromium inside
the repo. The dashboard password is read from .secrets/ and never printed.
A shot is refused (no file written) when the alert it needs is missing or
when the page shows something private: a LAN address, the host's user name
or hostname.
"""
from __future__ import annotations

import argparse
import getpass
import ipaddress
import re
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ADMIN_RE = re.compile(r"indexer_username:\s*'admin'\s*\n\s*indexer_password:\s*'([^']+)'")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PRIVATE_NETS = [ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16")]

BASE = "https://10.10.10.10"
VIEWPORT = {"width": 1440, "height": 900}
API_DOWN = "Could not select any API entry"
NO_RESULTS = "No results match your search criteria"


class ShotError(Exception):
    """A shot that must not be written. The message says why and what to do."""


def read_admin_password(path: Path) -> str:
    """Return the dashboard admin password from wazuh-passwords.txt."""
    match = ADMIN_RE.search(Path(path).read_text())
    if not match:
        raise ValueError(f"no admin indexer password in {path}")
    return match.group(1)


def privacy_violations(text: str, forbidden_words: list[str]) -> list[str]:
    """Return what must not appear in a public screenshot."""
    found = []
    for candidate in IPV4_RE.findall(text):
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if any(addr in net for net in PRIVATE_NETS):
            found.append(candidate)
    for word in forbidden_words:
        if word:
            found += re.findall(rf"\b{re.escape(word)}\b", text, flags=re.IGNORECASE)
    return found


@dataclass
class Shot:
    name: str
    file: str
    open: Callable  # open(page, since) navigates and prepares the view
    require_text: str
    hint: str


# --- dashboard helpers --------------------------------------------------------

def events_url(query: str, since: str) -> str:
    return (BASE + "/app/threat-hunting#/overview/?tab=general&tabView=events"
            f"&_a=(filters:!(),query:(language:kuery,query:'{query}'))"
            f"&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-{since},to:now))")


def login(page, password: str) -> None:
    try:
        page.goto(BASE + "/app/login", wait_until="networkidle")
        page.get_by_placeholder("Username").fill("admin")
        page.get_by_placeholder("Password").fill(password)
    except Exception:
        raise ShotError(f"dashboard not reachable at {BASE}: are the VMs running? "
                        "After a boot, wait a few minutes") from None
    page.get_by_placeholder("Password").press("Enter")
    try:
        page.wait_for_url(lambda u: "/login" not in u, timeout=30000)
    except Exception:
        raise ShotError("login failed: check the admin password in .secrets/wazuh-passwords.txt") from None


def settle(page, url: str) -> None:
    """Open url and wait until the dashboard can reach the Wazuh API."""
    for _ in range(6):
        page.goto(url, wait_until="networkidle")
        page.wait_for_timeout(4000)
        if API_DOWN not in page.inner_text("body") and "/server-apis" not in page.url:
            break
        page.wait_for_timeout(10000)
    else:
        raise ShotError("the dashboard can't reach the Wazuh API; wait a few minutes after boot and retry")
    dismiss_release_banner(page)


def dismiss_release_banner(page) -> None:
    """Hide the release bar and toasts (CSS only, nothing saved on the dashboard)."""
    page.add_style_tag(content=".euiBottomBar, .euiGlobalToastList { display: none !important; }")


def open_alert(page, query: str, since: str, scroll_to: str, block: str = "center") -> None:
    """Show the newest alert matching query, details flyout scrolled to a field.

    block is where the field lands in the flyout: "center" or "start".
    """
    settle(page, events_url(query, since))
    if NO_RESULTS in page.inner_text("body"):
        return  # the require_text check reports it
    page.get_by_role("button", name="Inspect document details").first.click()
    page.wait_for_timeout(2500)
    field = page.locator(".euiFlyout").get_by_text(scroll_to, exact=True).first
    field.evaluate("(el, block) => el.scrollIntoView({block})", block)
    page.wait_for_timeout(500)


def open_agents(page, since: str) -> None:
    settle(page, BASE + "/app/endpoints-summary#/agents-preview")
    page.wait_for_timeout(2000)


def open_mitre(page, since: str) -> None:
    settle(page, BASE + "/app/mitre-attack#/overview/?tab=mitre&tabView=inventory"
                 f"&_g=(time:(from:now-{since},to:now))")
    page.wait_for_timeout(5000)  # the techniques panel loads after the tactics
    page.get_by_role("switch").first.click()  # hide techniques with no alerts
    page.wait_for_timeout(4000)  # all tactics stay selected: a click would deselect one


def open_custom_rules(page, since: str) -> None:
    settle(page, BASE + "/app/rules#/manager/?tab=rules")
    page.get_by_role("button", name="Custom rules").click()
    page.wait_for_timeout(4000)


SHOTS = [
    Shot(
        name="alert-t1547-006",
        file="alert-t1547-006.png",
        open=lambda page, since: open_alert(page, "rule.id:100101", since, "rule.description"),
        require_text="100101",
        hint="make detection-test ID=T1547.006",
    ),
    Shot(
        name="agents",
        file="agents.png",
        open=open_agents,
        require_text="ubuntu-ep",
        hint="make agents",
    ),
    Shot(
        name="mitre",
        file="mitre.png",
        open=open_mitre,
        require_text="T1547.006",
        hint="make detection-test ID=T1547.006",
    ),
    Shot(
        name="alert-t1136-001",
        file="alert-t1136-001.png",
        open=lambda page, since: open_alert(page, "rule.id:5902", since, "full_log", "start"),
        require_text="detlab-t1136",
        hint="make detection-test ID=T1136.001",
    ),
    Shot(
        name="custom-rules",
        file="custom-rules.png",
        open=open_custom_rules,
        require_text="100101",
        hint="make detections",
    ),
]


# --- capture ------------------------------------------------------------------

def take(page, shot: Shot, since: str, out: Path, forbidden: list[str]) -> Path:
    shot.open(page, since)
    text = page.inner_text("body")
    if shot.require_text not in text or NO_RESULTS in text:
        raise ShotError(f"{shot.name}: nothing to show in the last {since}; run `{shot.hint}` first")
    leaks = privacy_violations(text, forbidden)
    if leaks:
        raise ShotError(f"{shot.name}: page shows private data ({len(leaks)} match(es)); not saved")
    dismiss_release_banner(page)
    page.wait_for_timeout(300)
    data = page.screenshot()
    target = out / shot.file
    target.write_bytes(data)
    return target


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", nargs="*", default=[], help="shot names to take (default: all)")
    ap.add_argument("--out", type=Path, default=Path("docs/img"))
    ap.add_argument("--since", default="24h", help="time range, e.g. 24h, 7d")
    ap.add_argument("--password-file", type=Path, default=Path(".secrets/wazuh-passwords.txt"))
    args = ap.parse_args(argv)

    names = {s.name for s in SHOTS}
    unknown = set(args.only) - names
    if unknown:
        print(f"unknown shot(s): {', '.join(sorted(unknown))}; known: {', '.join(sorted(names))}", file=sys.stderr)
        return 2
    shots = [s for s in SHOTS if not args.only or s.name in args.only]
    forbidden = [getpass.getuser(), socket.gethostname().split(".")[0]]
    args.out.mkdir(parents=True, exist_ok=True)

    try:
        password = read_admin_password(args.password_file)
    except (OSError, ValueError) as err:
        print(f"error: can't read the dashboard password file: {err}", file=sys.stderr)
        return 1

    from playwright.sync_api import sync_playwright

    failed = 0
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(ignore_https_errors=True, viewport=VIEWPORT)
        try:
            login(context.new_page(), password)
        except ShotError as err:
            print(f"error: {err}", file=sys.stderr)
            browser.close()
            return 1
        for shot in shots:
            page = context.new_page()  # fresh tab: no panel left open by the previous shot
            try:
                print(f"saved {take(page, shot, args.since, args.out, forbidden)}")
            except ShotError as err:
                print(f"error: {err}", file=sys.stderr)
                failed += 1
            except Exception as err:  # dashboard changed or too slow: fail this shot only
                first_line = str(err).splitlines()[0] if str(err) else type(err).__name__
                print(f"error: {shot.name}: {first_line}", file=sys.stderr)
                failed += 1
            finally:
                page.close()
        browser.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
