"""Scan gate: refuses any target that is not on the allowlist."""
from pathlib import Path
from urllib.parse import urlparse

ALLOWLIST_FILE = Path(__file__).with_name("allowlist.txt")


def load_allowlist() -> set[str]:
    hosts = set()
    for line in ALLOWLIST_FILE.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            hosts.add(line.lower())
    return hosts


def check_target(target: str) -> str:
    """Return the hostname if allowed, otherwise raise."""
    host = urlparse(target if "://" in target else f"https://{target}").hostname
    if not host or host.lower() not in load_allowlist():
        raise PermissionError(f"Refused: '{host}' is not on the allowlist.")
    return host.lower()
