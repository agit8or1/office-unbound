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

METHOD = "x:Domain/get"
LIMIT = 1024 * 1024


def domain(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or len(value) > 253:
        raise ValueError
    labels = value.lower().split(".")
    if len(labels) < 2 or labels[-1].isdigit() or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError
    return value.lower()


def inventory(reply: dict) -> set[str]:
    ((method, data, tag),) = reply["methodResponses"]
    if method != METHOD or tag != "inventory" or data.get("notFound"):
        raise ValueError
    names = set()
    for row in data["list"]:
        aliases = row.get("aliases", [])
        if not isinstance(aliases, list):
            raise ValueError
        for value in [row["name"], *aliases]:
            name = domain(value)
            if name in names:
                raise ValueError
            names.add(name)
    if not names:
        raise ValueError
    return names


def check(host: str, expected: list[str]) -> bool:
    host = domain(host)
    wanted = {domain(name) for name in expected}
    if not wanted or len(wanted) != len(expected):
        raise ValueError
    args = {"ids": None, "properties": ["id", "name", "aliases"]}
    payload = {"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
               "methodCalls": [[METHOD, args, "inventory"]]}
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
