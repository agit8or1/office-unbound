"""Core of the root helper ou-public-route (ics/deploy/public-entry): points a deployment's public names on this ICS host at its gateway VM's
new address after the VM moved onto its tenant network (owner 2026-12-10: the move must not leave hand edits behind). Standard library only;
paths and commands are parameters so the tests run it against temporary files.

The public entry (ou-public-sni.conf for 443, ou-public-http.conf for 80) passes a deployment's names through to its gateway VM. The lines
that carry that VM's address end with the tag `# ou-gateway:<slug>`. The request is ONE line, `<slug> <IPv4>`, and the helper trusts nothing
else in it:
  * the slug must match the deployment name pattern; the address must be a plain IPv4 address inside one of the ranges listed in the
    root-owned allow file (default: the tenant network pool 10.64.0.0/16), never this host's loopback;
  * only tagged lines change, and in them only the address of `proxy_pass <ip>:<port>`: nothing else in either file can be added or edited;
  * both files are replaced atomically (previous copies kept as .prev), `nginx -t` must accept the result, otherwise both are put back and
    nginx is not reloaded; only then is nginx reloaded.
No tagged line for the slug means this host does not route that deployment's public names: the answer is `OK skipped ...` and nothing
changes."""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys

MAX_BYTES = 256
SLUG = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
_PASS = re.compile(r"(proxy_pass\s+(?:http://)?)(\d{1,3}(?:\.\d{1,3}){3})(:\d{1,5})")
DEFAULT_ALLOW = ["10.64.0.0/16"]


class Refused(Exception):
    pass


def parse(data: bytes, allow: list[str]) -> tuple[str, str]:
    if len(data) > MAX_BYTES:
        raise Refused(f"request larger than {MAX_BYTES} bytes")
    try:
        s = data.decode("ascii").strip()
    except UnicodeDecodeError:
        raise Refused("request is not plain ASCII") from None
    parts = s.split(" ")
    if len(parts) != 2 or "\n" in s:
        raise Refused("expected one line: <deployment> <IPv4 address>")
    slug, ip = parts
    if not SLUG.fullmatch(slug):
        raise Refused("not a deployment name")
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        raise Refused("not an IPv4 address") from None
    nets = []
    for a in allow:
        try:
            nets.append(ipaddress.IPv4Network(a, strict=False))
        except ValueError:
            continue
    if addr.is_loopback or addr.is_unspecified or not any(addr in n for n in nets):
        raise Refused(f"{addr} is not inside the allowed gateway ranges ({', '.join(str(n) for n in nets) or 'none'})")
    return slug, str(addr)


def read_allow(path: str) -> list[str]:
    try:
        with open(path, encoding="ascii") as f:
            out = [ln.split("#", 1)[0].strip() for ln in f]
        return [x for x in out if x] or DEFAULT_ALLOW
    except FileNotFoundError:
        return DEFAULT_ALLOW


def rewrite(text: str, slug: str, ip: str) -> tuple[str, int]:
    """Replace the proxy_pass address on every line tagged `# ou-gateway:<slug>` (the tag must end the line). Returns (text, lines changed)."""
    tag = f"# ou-gateway:{slug}"
    out, n = [], 0
    for line in text.split("\n"):
        if line.rstrip().endswith(tag) and _PASS.search(line):
            line = _PASS.sub(lambda m: m.group(1) + ip + m.group(3), line, count=1)
            n += 1
        out.append(line)
    return "\n".join(out), n


def apply(slug: str, ip: str, targets: list[str], test_cmd: list[str], reload_cmd: list[str]) -> str:
    olds: dict[str, bytes] = {}
    news: dict[str, str] = {}
    for t in targets:
        if not os.path.exists(t):
            continue
        with open(t, "rb") as f:
            olds[t] = f.read()
        new, n = rewrite(olds[t].decode("utf-8"), slug, ip)
        if n:
            news[t] = new
    if not news:
        return f"skipped: this host has no public entry tagged for {slug}"
    if all(news[t].encode("utf-8") == olds[t] for t in news):
        return f"unchanged: {slug} already points at {ip}"
    for t in news:
        _write(t + ".prev", olds[t])
    for t, s in news.items():
        _write(t + ".new", s.encode("utf-8"))
        os.replace(t + ".new", t)
    r = subprocess.run(test_cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        for t in news:
            _write(t + ".new", olds[t])
            os.replace(t + ".new", t)
        raise Refused("nginx rejected the configuration; the previous files were restored: " + (r.stderr or r.stdout).strip()[-300:])
    r = subprocess.run(reload_cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise Refused("configuration accepted but the nginx reload failed: " + (r.stderr or r.stdout).strip()[-300:])
    return f"applied: {slug} -> {ip} ({len(news)} file(s))"


def _write(path: str, data: bytes) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def main(argv: list[str], stdin, targets: list[str], allow_file: str, test_cmd: list[str], reload_cmd: list[str]) -> int:
    sock = argv == ["set", "--socket"]
    if not sock and argv != ["set"]:
        print("usage: ou-public-route set  (one line on stdin: <deployment> <IPv4 address>)", file=sys.stderr)
        return 2
    try:
        slug, ip = parse(stdin.read(MAX_BYTES + 1), read_allow(allow_file))
        msg = apply(slug, ip, targets, test_cmd, reload_cmd)
        print(("OK " if sock else "") + " ".join(msg.split())[:300], flush=True)
        return 0
    except Refused as e:
        if sock:   # socket-activated (Accept=yes): stdin/stdout are the connection; the caller reads exactly one line
            print("ERROR " + " ".join(str(e).split())[:400], flush=True)
            return 0
        print(f"ou-public-route: {e}", file=sys.stderr)
        return 1
