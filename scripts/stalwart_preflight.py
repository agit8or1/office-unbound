"""Opt-in Stalwart Community lab check. No server changes.

Run python3 scripts/stalwart_preflight.py mail.example.org example.org alias.org
using a trusted, approved instance hostname and its own sysDomainGet token.
Supply the full expected domain and alias inventory for ONE organization.
A match checks visible names only. It cannot establish storage or user isolation.
"""
import getpass
import http.client
import json
import re
import ssl
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ics"))
from ics.stalwart import LIMIT, domain, inventory, request_body


def check(host: str, expected: list[str]) -> bool:
    host = domain(host)
    wanted = {domain(name) for name in expected}
    if not wanted or len(wanted) != len(expected):
        raise ValueError
    payload = request_body()
    token = getpass.getpass("Instance read-only bearer token: ")
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise ValueError
    conn = http.client.HTTPSConnection(host, timeout=10, context=ssl.create_default_context())
    try:
        conn.request("POST", "/jmap/", json.dumps(payload),
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            return False
        raw = response.read(LIMIT + 1)
        return len(raw) <= LIMIT and inventory(json.loads(raw)) == wanted
    finally:
        conn.close()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    try:
        matched = check(sys.argv[1], sys.argv[2:])
    except (ValueError, TypeError, KeyError, AttributeError, OSError, EOFError,
            RecursionError, http.client.HTTPException):
        sys.exit("Cannot verify domain inventory.")
    if not matched:
        sys.exit("Domain inventory mismatch or request rejected.")
    print("Visible domains and aliases match.")
