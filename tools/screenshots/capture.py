"""Take the README screenshots of the Wazuh dashboard.

Run through `make screenshots`, which installs Playwright and Chromium inside
the repo. The dashboard password is read from .secrets/ and never printed.
A shot is refused (no file written) when the alert it needs is missing or
when the page shows something private: a LAN address, the host's user name
or hostname.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ADMIN_RE = re.compile(r"indexer_username:\s*'admin'\s*\n\s*indexer_password:\s*'([^']+)'")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PRIVATE_NETS = [ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16")]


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
