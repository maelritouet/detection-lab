"""Unit tests for the pure parts of capture.py (no browser needed)."""
from pathlib import Path

import pytest

from capture import privacy_violations, read_admin_password

SAMPLE = """\
# Admin user for the web user interface and Wazuh indexer.
  indexer_username: 'admin'
  indexer_password: 'Adm1n.Pass*word'

# Password for wazuh API user
  api_username: 'wazuh'
  api_password: 'Api.Pass*word1'
"""


def test_password_parsed_from_admin_block(tmp_path: Path):
    f = tmp_path / "pw.txt"
    f.write_text(SAMPLE)
    assert read_admin_password(f) == "Adm1n.Pass*word"


def test_password_missing_raises(tmp_path: Path):
    f = tmp_path / "pw.txt"
    f.write_text("  api_username: 'wazuh'\n  api_password: 'x'\n")
    with pytest.raises(ValueError):
        read_admin_password(f)


def test_privacy_flags_lan_addresses():
    found = privacy_violations("from 172.16.4.2 and 192.168.1.10", [])
    assert sorted(found) == ["172.16.4.2", "192.168.1.10"]


def test_privacy_allows_lab_and_public():
    assert privacy_violations("10.10.10.20 8.8.8.8 172.32.0.1", []) == []


def test_privacy_flags_words():
    assert privacy_violations("hello myhost user", ["MyHost"]) == ["myhost"]
    assert privacy_violations("model myhost0", ["myhost"]) == []
