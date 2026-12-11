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
changes.

Since 0.13.64 (owner 2026-12-11, "make sure install is simple"; PA-03) the helper also ADDS and REMOVES a deployment's public entry, so a new
deployment is reachable without editing nginx by hand:
  `publish <slug> <IPv4> <name> [<name> ...]` writes three generated files in /etc/nginx/ou-public.d (<slug>.map: the names -> a local
  second-hop port; <slug>.stream: that port -> the gateway's 443; <slug>.http: port 80 for the names -> the gateway's 80). The main files
  include them (`include .../ou-public.d/*.map;` inside the SNI map, `*.stream` in the stream block, `*.http` in the port-80 file);
  without those includes the answer is `OK skipped ...`.
  `unpublish <slug>` removes the three files.
A name is refused when the main files already route it (the console's own name, or a deployment still written by hand) or another deployment's
generated file has it; the address must be inside the allow ranges as for `set`. Every change is `nginx -t` checked, restored on failure,
then reloaded."""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys

MAX_BYTES = 4096
MAX_NAMES = 40
PORTS = range(4460, 4500)     # second-hop listeners on 127.0.0.1, one per published deployment
NAME = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
VERBS = ("publish", "unpublish")
EXTS = (".map", ".stream", ".http")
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
    if not SLUG.fullmatch(slug) or slug in VERBS:
        raise Refused("not a deployment name")
    return slug, _addr(ip, allow)


def _addr(ip: str, allow: list[str]) -> str:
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
    if _is_local(str(addr)):
        raise Refused(f"{addr} is an address of this host: public traffic must go to a gateway VM, never back into this host")
    return str(addr)


def _is_local(ip: str) -> bool:
    """True when `ip` is configured on this host (only local addresses can be bound)."""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((ip, 0))
            return True
        except OSError:
            return False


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


# ------------------------------------------------------------------ publish / unpublish (generated files in the entry directory)

def parse_request(data: bytes, allow: list[str]) -> tuple:
    """("set", slug, ip) | ("publish", slug, ip, [names]) | ("unpublish", slug)."""
    if len(data) > MAX_BYTES:
        raise Refused(f"request larger than {MAX_BYTES} bytes")
    try:
        s = data.decode("ascii").strip()
    except UnicodeDecodeError:
        raise Refused("request is not plain ASCII") from None
    if "\n" in s or "\r" in s or "\t" in s:
        raise Refused("expected one line")
    parts = s.split(" ")
    if parts[0] not in VERBS:
        return ("set", *parse(data, allow))
    if parts[0] == "unpublish":
        if len(parts) != 2 or not SLUG.fullmatch(parts[1]) or parts[1] in VERBS:
            raise Refused("expected: unpublish <deployment>")
        return ("unpublish", parts[1])
    if len(parts) < 4 or not SLUG.fullmatch(parts[1]) or parts[1] in VERBS:
        raise Refused("expected: publish <deployment> <IPv4 address> <name> [<name> ...]")
    names = parts[3:]
    if len(names) > MAX_NAMES or len(set(names)) != len(names):
        raise Refused(f"1 to {MAX_NAMES} different names")
    for n in names:
        if not NAME.fullmatch(n):
            raise Refused(f"not a host name: {n[:80]}")
    return ("publish", parts[1], _addr(parts[2], allow), sorted(names))


_MAP_LINE = re.compile(r"^\s*([a-z0-9.*-]+)\s+\S+;")
_SERVER_NAME = re.compile(r"^\s*server_name\s+([^;]+);")


def _claimed(text: str) -> set[str]:
    """Names a config routes: literal map entries (not `default`/`hostnames`/includes) and server_name lists."""
    out = set()
    for line in text.split("\n"):
        line = line.split("#", 1)[0]
        m = _SERVER_NAME.match(line)
        if m:
            out.update(x for x in m.group(1).split() if x != "_")
            continue
        m = _MAP_LINE.match(line)
        if m and m.group(1) not in ("default", "hostnames", "include", "listen", "proxy_pass", "return", "server_name", "access_log", "log_format"):
            if "." in m.group(1):
                out.add(m.group(1))
    return out


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def entry_files(entry_dir: str) -> list[str]:
    try:
        return sorted(os.path.join(entry_dir, f) for f in os.listdir(entry_dir) if f.endswith((".stream", ".http")))
    except FileNotFoundError:
        return []


def render(slug: str, ip: str, names: list[str], port: int) -> dict[str, str]:
    head = f"# generated by ou-public-route for deployment {slug}: do not edit (publish/unpublish from the console)\n"
    tag = f"# ou-gateway:{slug}"
    return {
        ".map": head + "".join(f"{n} 127.0.0.1:{port};\n" for n in names),
        ".stream": head + f"server {{ listen 127.0.0.1:{port} proxy_protocol; proxy_pass {ip}:443; proxy_connect_timeout 5s; proxy_timeout 3600s; }}   {tag}\n",
        ".http": head + (
            "server {\n"
            f"    listen {{LISTEN}};\n"
            f"    server_name {' '.join(names)};\n"
            "    location / {\n"
            f"        proxy_pass http://{ip}:80;   {tag}\n"
            "        proxy_set_header Host $host;\n"
            "        proxy_set_header X-Forwarded-For $remote_addr;\n"
            "        proxy_set_header X-Forwarded-Proto http;\n"
            "        proxy_connect_timeout 5s;\n"
            "    }\n"
            "}\n"),
    }


_LISTEN = re.compile(r"^\s*listen\s+([0-9.]+:\d{1,5})[\s;]", re.M)   # the port-80 file's address:port (never a bare port: all addresses)
_PORT = re.compile(r"127\.0\.0\.1:(\d{2,5})")


def _code(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.split("\n"))


def publish(slug: str, ip: str, names: list[str], main: list[str], entry_dir: str, test_cmd: list[str], reload_cmd: list[str]) -> str:
    sni, http = (_read(p) or "" for p in main)
    inc = os.path.join(entry_dir, "*")
    if f"include {inc}.map;" not in sni or f"include {inc}.stream;" not in sni or f"include {inc}.http;" not in http:
        return (f"skipped: this host's public entry does not include {entry_dir} (update ou-public-sni.conf and ou-public-http.conf from "
                "ics/deploy/public-entry; see its README)")
    taken = _claimed(sni) | _claimed(http)
    used = {int(x) for x in _PORT.findall(_code(sni))}
    mine: dict[str, str | None] = {e: _read(os.path.join(entry_dir, slug + e)) for e in EXTS}
    for f in sorted(os.listdir(entry_dir)):
        if f.endswith(EXTS) and f.rsplit(".", 1)[0] != slug:
            t = _read(os.path.join(entry_dir, f)) or ""
            taken |= _claimed(t)
            used |= {int(x) for x in _PORT.findall(_code(t))}
    clash = sorted(set(names) & taken)
    if clash:
        raise Refused("already routed on this host (the console, a hand-written entry or another deployment): " + ", ".join(clash)[:300])
    old_port = _PORT.search(mine[".stream"] or "")
    port = int(old_port.group(1)) if old_port else next((p for p in PORTS if p not in used), None)
    if port is None:
        raise Refused(f"no free local port in {PORTS.start}-{PORTS.stop - 1}")
    m = _LISTEN.search(http)
    if not m:
        raise Refused("the port-80 file has no `listen <IPv4>:<port>` to copy; the generated entry would listen on every address")
    new = render(slug, ip, names, port)
    new[".http"] = new[".http"].replace("{LISTEN}", m.group(1))
    if all(mine[e] == new[e] for e in EXTS):
        return f"unchanged: {slug} already published ({len(names)} names -> {ip})"
    _swap(entry_dir, slug, mine, new, test_cmd, reload_cmd)
    return f"published: {slug} -> {ip} ({len(names)} names, local port {port})"


def unpublish(slug: str, entry_dir: str, test_cmd: list[str], reload_cmd: list[str]) -> str:
    mine = {e: _read(os.path.join(entry_dir, slug + e)) for e in EXTS}
    if all(v is None for v in mine.values()):
        return f"unchanged: {slug} has no generated public entry on this host"
    _swap(entry_dir, slug, mine, {e: None for e in EXTS}, test_cmd, reload_cmd)
    for e in EXTS:   # nginx accepted the removal: no copy of a removed deployment stays behind (found in the lab 2026-12-11)
        try:
            os.unlink(os.path.join(entry_dir, slug + e + ".prev"))
        except FileNotFoundError:
            pass
    return f"unpublished: {slug}"


def _swap(entry_dir: str, slug: str, old: dict, new: dict, test_cmd: list[str], reload_cmd: list[str]) -> None:
    """Write (or remove, value None) the slug's files, keep the old ones as .prev, `nginx -t`, restore everything on failure, reload."""
    def put(e, data):
        p = os.path.join(entry_dir, slug + e)
        if data is None:
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
        else:
            _write(p + ".new", data.encode("utf-8"))
            os.replace(p + ".new", p)
    for e in EXTS:
        if old[e] is not None:
            _write(os.path.join(entry_dir, slug + e + ".prev"), old[e].encode("utf-8"))
    for e in EXTS:
        put(e, new[e])
    r = subprocess.run(test_cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        for e in EXTS:
            put(e, old[e])
        raise Refused("nginx rejected the configuration; the previous files were restored: " + (r.stderr or r.stdout).strip()[-300:])
    r = subprocess.run(reload_cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise Refused("configuration accepted but the nginx reload failed: " + (r.stderr or r.stdout).strip()[-300:])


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


def main(argv: list[str], stdin, targets: list[str], allow_file: str, test_cmd: list[str], reload_cmd: list[str],
         entry_dir: str | None = None) -> int:
    sock = argv == ["set", "--socket"]
    if not sock and argv != ["set"]:
        print("usage: ou-public-route set  (one line on stdin: <deployment> <IPv4 address> | publish <deployment> <IPv4> <name>... | "
              "unpublish <deployment>)", file=sys.stderr)
        return 2
    try:
        req = parse_request(stdin.read(MAX_BYTES + 1), read_allow(allow_file))
        if req[0] == "set":
            msg = apply(req[1], req[2], targets + (entry_files(entry_dir) if entry_dir else []), test_cmd, reload_cmd)
        elif not entry_dir or not os.path.isdir(entry_dir):
            msg = f"skipped: this host has no public entry directory ({entry_dir or 'none'})"
        elif req[0] == "publish":
            msg = publish(req[1], req[2], req[3], targets, entry_dir, test_cmd, reload_cmd)
        else:
            msg = unpublish(req[1], entry_dir, test_cmd, reload_cmd)
        print(("OK " if sock else "") + " ".join(msg.split())[:300], flush=True)
        return 0
    except Refused as e:
        if sock:   # socket-activated (Accept=yes): stdin/stdout are the connection; the caller reads exactly one line
            print("ERROR " + " ".join(str(e).split())[:400], flush=True)
            return 0
        print(f"ou-public-route: {e}", file=sys.stderr)
        return 1
