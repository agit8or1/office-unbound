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
then reloaded.

Since 0.13.76 (security audit 2026-12-12, OU-1212-01 / OU-1212-02):
  * AUTHORIZATION. The ICS can no longer route arbitrary names: every change needs a root-owned GRANT for the deployment
    (/etc/office-unbound/route-grants/<slug>.json, written only by `ou-public-route grant` run as root; owner and mode are checked, symlinks
    refused) that names the gateway ranges and the host names (exact, or `*.<domain>`) this deployment may use. `set` (gateway change) needs the
    new address inside the grant's gateways; `publish` the address and every name; `unpublish` an existing grant. No grant, an unreadable or
    unsafe grant, or a mismatch: refused (fail closed). A compromised ICS can therefore only repeat routing changes root already authorized.
  * AUTHENTICATED REQUESTS. Socket requests are one JSON line signed with Ed25519 (python3-cryptography) by the ICS's routing key
    (/etc/office-unbound/public-route-signer.key, root:ics 0640; the helper reads only the root-owned public key). Each request carries
    `iat`/`exp` (at most 120 s) and a random nonce kept in the root-only state directory: an expired or replayed request is refused. The plain
    one-line language is accepted only from root on the command line (operator use), never on the socket. Operations: set, publish, unpublish.
  * TRANSACTIONS. All changes go through `transact`: one lock serializes them; a recovery journal with the previous contents is written (and
    fsynced) before the first file changes; files are replaced atomically; `nginx -t`, the reload and `systemctl is-active nginx` must all
    pass. Any failure (refusal, reload failure, timeout, exception, interrupted run found at the next start) restores the previous files,
    checks and reloads again and verifies nginx is active. A restore that fails is logged CRITICAL, keeps the journal and refuses every
    further change until an operator recovers it. The last known good copy of the managed files is kept in the state directory.
  * AUDIT. Every allowed, refused, failed, recovered and critical outcome is appended (fsynced, hash-chained) to
    /var/log/office-unbound/public-route.audit and written to the journal."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import time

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


def apply(slug: str, ip: str, targets: list[str], tx: "Tx") -> str:
    olds: dict[str, bytes] = {}
    news: dict[str, bytes] = {}
    for t in targets:
        if not os.path.exists(t):
            continue
        with open(t, "rb") as f:
            olds[t] = f.read()
        new, n = rewrite(olds[t].decode("utf-8"), slug, ip)
        if n:
            news[t] = new.encode("utf-8")
    if not news:
        return f"skipped: this host has no public entry tagged for {slug}"
    if all(news[t] == olds[t] for t in news):
        return f"unchanged: {slug} already points at {ip}"
    transact(tx, news)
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


def publish(slug: str, ip: str, names: list[str], main: list[str], entry_dir: str, tx: "Tx") -> str:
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
    transact(tx, {os.path.join(entry_dir, slug + e): new[e].encode("utf-8") for e in EXTS})
    return f"published: {slug} -> {ip} ({len(names)} names, local port {port})"


def unpublish(slug: str, entry_dir: str, tx: "Tx") -> str:
    mine = {e: _read(os.path.join(entry_dir, slug + e)) for e in EXTS}
    if all(v is None for v in mine.values()):
        return f"unchanged: {slug} has no generated public entry on this host"
    transact(tx, {os.path.join(entry_dir, slug + e): None for e in EXTS})
    for e in EXTS:   # copies left by helpers before 0.13.76 (they kept .prev files): none of a removed deployment stays behind
        try:
            os.unlink(os.path.join(entry_dir, slug + e + ".prev"))
        except FileNotFoundError:
            pass
    return f"unpublished: {slug}"


# ------------------------------------------------------------------ transactions (OU-1212-02)

class Critical(Refused):
    """A failed change whose restore also failed: the journal stays, every later change is refused until an operator recovers."""


class Tx:
    """Where and how a change is applied. `state_dir` is root-only (journal, last known good copy, nonces, lock)."""

    def __init__(self, state_dir: str, test_cmd: list[str], reload_cmd: list[str], verify_cmd: list[str] | None = None,
                 restart_cmd: list[str] | None = None, audit=None, trusted_uid: int = 0, timeout: float = 60):
        self.state_dir, self.test_cmd, self.reload_cmd = state_dir, test_cmd, reload_cmd
        self.verify_cmd, self.restart_cmd, self.timeout = verify_cmd, restart_cmd, timeout
        self.audit = audit or (lambda **k: None)
        self.trusted_uid = trusted_uid

    def path(self, name: str) -> str:
        return os.path.join(self.state_dir, name)


def ensure_state_dir(tx: Tx) -> None:
    """The state directory exists, is a real directory owned by the trusted user and closed to everyone else."""
    try:
        os.mkdir(tx.state_dir, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(tx.state_dir)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != tx.trusted_uid or st.st_mode & 0o077:
        raise Critical(f"state directory {tx.state_dir} is not a private directory of uid {tx.trusted_uid}; refusing every change")


class _Lock:
    def __init__(self, tx: Tx, wait: float = 90):
        self.tx, self.wait, self.fd = tx, wait, None

    def __enter__(self):
        ensure_state_dir(self.tx)
        self.fd = os.open(self.tx.path("lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        t0 = time.monotonic()
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if time.monotonic() - t0 > self.wait:
                    os.close(self.fd)
                    raise Refused("another public entry change is still running; try again") from None
                time.sleep(0.2)

    def __exit__(self, *a):
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def _write(path: str, data: bytes, mode: int = 0o644) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _put(path: str, data: bytes | None, mode: int = 0o644) -> None:
    """Atomically replace (or remove) one file: temporary file, fsync, rename, fsync of the directory."""
    if data is None:
        try:
            os.unlink(path)
        except FileNotFoundError:
            return
    else:
        tmp = path + ".new"
        _write(tmp, data, mode)
        os.replace(tmp, path)
    _fsync_dir(os.path.dirname(path) or ".")


def _b64(b: bytes | None):
    return None if b is None else base64.b64encode(b).decode("ascii")


def _unb64(s):
    return None if s is None else base64.b64decode(s)


def _run(cmd: list[str], timeout: float) -> tuple[bool, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f"{os.path.basename(cmd[0])} timed out after {timeout:.0f} s"
    except OSError as e:
        return False, f"{os.path.basename(cmd[0])} could not run: {e.strerror or type(e).__name__}"
    return r.returncode == 0, (r.stderr or r.stdout or "").strip()[-300:]


def _activate(tx: Tx) -> str | None:
    """nginx -t, reload, is-active. None when all passed, else the reason."""
    ok, out = _run(tx.test_cmd, tx.timeout)
    if not ok:
        return "nginx rejected the configuration: " + out
    ok, out = _run(tx.reload_cmd, tx.timeout)
    if not ok:
        return "the nginx reload failed: " + out
    if tx.verify_cmd:
        ok, out = _run(tx.verify_cmd, tx.timeout)
        if not ok:
            return "nginx is not active after the reload: " + out
    return None


def _lkg_files(tx: Tx) -> dict:
    try:
        return json.loads(_read_bytes(tx.path("last-good.json")) or b"{}").get("files", {})
    except ValueError:
        return {}


def _save_lkg(tx: Tx, files: dict[str, bytes | None]) -> None:
    """Last known good: the managed files as they were after the last verified change (or before a change, the first time)."""
    p = tx.path("last-good.json")
    cur = _lkg_files(tx)
    cur.update({k: _b64(v) for k, v in files.items()})
    _put(p, json.dumps({"v": 1, "saved_at": int(time.time()), "files": cur}, sort_keys=True).encode(), 0o600)


def _read_bytes(path: str) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        return f.read()


def _restore(tx: Tx, old: dict[str, bytes | None], why: str) -> None:
    """Put `old` back and prove nginx serves it. Raises Critical when that is not possible (the journal is kept)."""
    try:
        for path, data in old.items():
            _put(path, data)
        bad = _activate(tx)
        if bad and tx.restart_cmd and not bad.startswith("nginx rejected"):   # a reload cannot start a stopped nginx: restart once, verify
            ok, out = _run(tx.restart_cmd, tx.timeout)
            if ok and tx.verify_cmd:
                ok, out = _run(tx.verify_cmd, tx.timeout)
            bad = None if ok else bad + "; restart: " + out
    except Exception as e:  # noqa: BLE001
        bad = f"restore raised {type(e).__name__}: {e}"
    if bad:
        msg = (f"CRITICAL: {why}; restoring the previous public entry ALSO failed ({bad}). The recovery journal "
               f"{tx.path('journal.json')} is kept; every further change is refused until an operator restores the files and removes it.")
        tx.audit(outcome="critical", reason=msg)
        print("<2>" + " ".join(msg.split())[:900], file=sys.stderr, flush=True)
        raise Critical(msg)
    try:
        os.unlink(tx.path("journal.json"))
        _fsync_dir(tx.state_dir)
    except FileNotFoundError:
        pass
    tx.audit(outcome="recovered", reason=why)


def recover_pending(tx: Tx) -> None:
    """An interrupted earlier change (crash, kill, power loss): restore what its journal recorded before anything else happens. A journal
    that cannot be read falls back to the last known good copy; without either the helper refuses (fail closed)."""
    raw = _read_bytes(tx.path("journal.json"))
    if raw is None:
        return
    try:
        old = {k: _unb64(v) for k, v in json.loads(raw)["files"].items()}
    except (ValueError, KeyError, TypeError):
        try:
            old = {k: _unb64(v) for k, v in json.loads(_read_bytes(tx.path("last-good.json")) or b"")["files"].items()}
        except (ValueError, KeyError, TypeError):
            msg = "CRITICAL: the recovery journal is unreadable and there is no last known good copy; refusing every change"
            tx.audit(outcome="critical", reason=msg)
            raise Critical(msg) from None
    _restore(tx, old, "an earlier change was interrupted; its previous files were restored")


def transact(tx: Tx, changes: dict[str, bytes | None]) -> None:
    """Apply `changes` ({path: new contents, or None to remove}) as one transaction (see the module docstring). Must run under _Lock."""
    old = {p: _read_bytes(p) for p in changes}
    seed = {p: v for p, v in old.items() if p not in _lkg_files(tx)}   # first change of a file: its current state is the known good one
    if seed:
        _save_lkg(tx, seed)
    _put(tx.path("journal.json"), json.dumps({"v": 1, "started": int(time.time()), "files": {p: _b64(v) for p, v in old.items()}},
                                             sort_keys=True).encode(), 0o600)
    try:
        for p, data in changes.items():
            _put(p, data)
        bad = _activate(tx)
    except BaseException as e:  # noqa: BLE001  (a timeout, a full disk, an interrupt: whatever stopped it, the old files go back)
        bad = f"the change stopped: {type(e).__name__}: {str(e)[:200]}"
    if bad:
        _restore(tx, old, bad)
        raise Refused(bad + "; the previous files were restored and nginx verified")
    _save_lkg(tx, changes)
    os.unlink(tx.path("journal.json"))
    _fsync_dir(tx.state_dir)


# ------------------------------------------------------------------ authorization (OU-1212-01)

GRANT_KEYS = {"v", "slug", "gateways", "names", "granted_by", "granted_at"}
WILDCARD = re.compile(r"^\*\.(.+)$")


def _owned_file(path: str, trusted_uid: int, what: str) -> bytes:
    """Read a file that only the trusted user may have written: no symlink, regular, owned by it, not writable by group/others, in a
    directory with the same properties."""
    d = os.path.dirname(path)
    try:
        dst = os.lstat(d)
    except FileNotFoundError:
        raise Refused(f"no {what} directory {d}") from None
    if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != trusted_uid or dst.st_mode & 0o022:
        raise Refused(f"{what} directory {d} is not owned by uid {trusted_uid} or is writable by others; refusing")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise Refused(f"no {what} {path}") from None
    except OSError as e:
        raise Refused(f"{what} {path} cannot be opened safely ({e.strerror})") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != trusted_uid or st.st_mode & 0o022:
            raise Refused(f"{what} {path} is not a regular file owned by uid {trusted_uid} and closed to writes by others; refusing")
        return f.read(MAX_BYTES * 4)


def load_grant(grant_dir: str, slug: str, allow: list[str], trusted_uid: int = 0) -> dict:
    """The root-owned routing grant of `slug`, validated. Refused when absent, unsafe or malformed."""
    if not SLUG.fullmatch(slug):
        raise Refused("not a deployment name")
    raw = _owned_file(os.path.join(grant_dir, slug + ".json"), trusted_uid, "routing grant")
    try:
        g = json.loads(raw.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        raise Refused(f"the routing grant of {slug} is not valid JSON; refusing") from None
    if not isinstance(g, dict) or set(g) != GRANT_KEYS or g["v"] != 1 or g["slug"] != slug:
        raise Refused(f"the routing grant of {slug} has the wrong shape; refusing")
    nets = []
    for n in g["gateways"] if isinstance(g["gateways"], list) else []:
        try:
            nets.append(ipaddress.IPv4Network(n, strict=True))
        except (ValueError, TypeError):
            raise Refused(f"the routing grant of {slug} has an invalid gateway range") from None
    pats = g["names"] if isinstance(g["names"], list) else None
    if not nets or pats is None or len(pats) > MAX_NAMES or not all(isinstance(x, str) and (NAME.fullmatch(x) or
                                                                                            (WILDCARD.fullmatch(x) and NAME.fullmatch(x[2:])))
                                                                     for x in pats):
        raise Refused(f"the routing grant of {slug} has no gateway range or invalid names; refusing")
    return {"slug": slug, "gateways": nets, "names": pats}


def name_granted(name: str, patterns: list[str]) -> bool:
    for p in patterns:
        if p == name or (p.startswith("*.") and name.endswith(p[1:]) and len(name) > len(p) - 1):
            return True
    return False


def authorize(req: tuple, grant: dict) -> None:
    """The request must stay inside the grant: the gateway address in its ranges, every name covered."""
    op, slug = req[0], req[1]
    if op in ("set", "publish"):
        ip = ipaddress.IPv4Address(req[2])
        if not any(ip in n for n in grant["gateways"]):
            raise Refused(f"{ip} is not a gateway address granted to {slug} ({', '.join(map(str, grant['gateways']))})")
    if op == "publish":
        bad = [n for n in req[3] if not name_granted(n, grant["names"])]
        if bad:
            raise Refused(f"not granted to {slug}: {', '.join(bad)[:250]}")


def grant_hint(req: tuple) -> str:
    """The root command that would authorize this request (shown on refusal; the operator decides)."""
    if req[0] == "unpublish":
        return ""
    names = " ".join(f"--name {n}" for n in (req[3] if req[0] == "publish" else []))
    return f" To allow it, an operator runs on this server: sudo ou-public-route grant {req[1]} --gateway {req[2]}/32 {names}".rstrip()


# ------------------------------------------------------------------ signed requests

SIGN_CONTEXT = b"ou-public-route/v2\n"
MAX_TTL = 120
CLOCK_SKEW = 30
NONCE = re.compile(r"^[0-9a-f]{32}$")
OP_KEYS = {"set": {"slug", "ip"}, "publish": {"slug", "ip", "names"}, "unpublish": {"slug"}}


def signing_payload(body: dict) -> bytes:
    return SIGN_CONTEXT + json.dumps({k: v for k, v in body.items() if k != "sig"}, sort_keys=True, separators=(",", ":")).encode("ascii")


def sign_request(priv_raw: bytes, op: str, now: float | None = None, ttl: int = 60, **fields) -> bytes:
    """The ICS side (ics/network/publicroute.py): one signed JSON line."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    iat = int(now if now is not None else time.time())
    body = {"v": 2, "op": op, **fields, "iat": iat, "exp": iat + ttl, "nonce": os.urandom(16).hex()}
    body["sig"] = base64.b64encode(Ed25519PrivateKey.from_private_bytes(priv_raw).sign(signing_payload(body))).decode("ascii")
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def verify_request(data: bytes, pub_raw: bytes, allow: list[str], now: float) -> tuple[tuple, str, int]:
    """(request tuple, nonce, exp) of a correctly signed, unexpired request in the closed language; Refused otherwise."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if len(data) > MAX_BYTES:
        raise Refused(f"request larger than {MAX_BYTES} bytes")
    try:
        body = json.loads(data.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        raise Refused("not a signed request (one JSON line expected)") from None
    if not isinstance(body, dict) or body.get("v") != 2 or body.get("op") not in OP_KEYS:
        raise Refused("unknown request version or operation")
    op = body["op"]
    if set(body) != OP_KEYS[op] | {"v", "op", "iat", "exp", "nonce", "sig"}:
        raise Refused(f"wrong fields for {op}")
    if not isinstance(body["iat"], int) or not isinstance(body["exp"], int) or not isinstance(body["nonce"], str) \
            or not NONCE.fullmatch(body["nonce"]) or not isinstance(body["sig"], str):
        raise Refused("malformed request")
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(base64.b64decode(body["sig"], validate=True), signing_payload(body))
    except (InvalidSignature, ValueError):
        raise Refused("the request signature is not valid") from None
    if not 0 < body["exp"] - body["iat"] <= MAX_TTL or now < body["iat"] - CLOCK_SKEW or now > body["exp"]:
        raise Refused("the request has expired or is not yet valid")
    for k in ("slug", "ip"):
        if k in body and not isinstance(body[k], str):
            raise Refused("malformed request")
    if op == "set":
        line = f"{body['slug']} {body['ip']}"
    elif op == "unpublish":
        line = f"unpublish {body['slug']}"
    else:
        if not isinstance(body["names"], list) or not all(isinstance(n, str) for n in body["names"]):
            raise Refused("malformed request")
        line = " ".join(["publish", body["slug"], body["ip"], *body["names"]])
    if " " in body["slug"] or (op != "unpublish" and " " in body["ip"]):
        raise Refused("malformed request")
    return parse_request(line.encode("ascii", "replace"), allow), body["nonce"], body["exp"]


def consume_nonce(tx: Tx, nonce: str, exp: int, now: float, max_entries: int = 20000) -> None:
    """Single use: a nonce seen before (and not yet expired) is a replay. Under the lock."""
    p = tx.path("nonces.json")
    try:
        seen = json.loads(_read_bytes(p) or b"{}")
    except ValueError:
        seen = {}
    seen = {k: v for k, v in seen.items() if isinstance(v, int) and v >= now - CLOCK_SKEW}
    if nonce in seen:
        raise Refused("this request was already used (replay)")
    if len(seen) >= max_entries:
        raise Refused("too many recent requests; try again later")
    seen[nonce] = exp
    _put(p, json.dumps(seen, sort_keys=True).encode(), 0o600)


# ------------------------------------------------------------------ audit

def audit_writer(path: str | None, base: dict):
    """append(outcome=..., reason=..., **more): one JSON line per event, hash-chained to the previous line, fsynced; also on stderr (journal)."""
    def append(**ev):
        rec = {"ts": round(time.time(), 3), **base, **ev}
        line = None
        if path:
            try:
                os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
                prev = "0" * 64
                tail = _read_bytes(path)
                if tail:
                    last = tail.rstrip(b"\n").rsplit(b"\n", 1)[-1]
                    prev = hashlib.sha256(last).hexdigest()
                rec["prev"] = prev
                line = json.dumps(rec, sort_keys=True, separators=(",", ":"))
                fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
                with os.fdopen(fd, "a") as f:
                    f.write(line + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            except OSError as e:
                print(f"<3>ou-public-route: audit log {path} not written: {e.strerror}", file=sys.stderr, flush=True)
        prio = "<2>" if ev.get("outcome") == "critical" else "<5>"
        print(prio + "ou-public-route audit " + (line or json.dumps(rec, sort_keys=True))[:1500], file=sys.stderr, flush=True)
    return append


def peer_of_stdin(stdin) -> dict:
    """The connected process (SO_PEERCRED) when stdin is the accepted socket; {} otherwise."""
    import socket
    import struct
    try:
        s = socket.socket(fileno=os.dup(stdin.fileno()))
    except (OSError, AttributeError, ValueError):
        return {}
    try:
        pid, uid, gid = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        return {"pid": pid, "uid": uid, "gid": gid}
    except OSError:
        return {}
    finally:
        s.close()


# ------------------------------------------------------------------ grant administration (root, command line only)

def write_grant(grant_dir: str, slug: str, gateways: list[str], names: list[str], by: str, allow: list[str], trusted_uid: int = 0) -> dict:
    if not SLUG.fullmatch(slug) or slug in VERBS:
        raise Refused("not a deployment name")
    nets = []
    for g in gateways:
        try:
            n = ipaddress.IPv4Network(g, strict=True)
        except ValueError:
            raise Refused(f"not an IPv4 range: {g}") from None
        _addr(str(n.network_address if n.prefixlen < 32 else n.network_address), allow)   # inside the allow file, never local/loopback
        nets.append(str(n))
    for x in names:
        if not (NAME.fullmatch(x) or (WILDCARD.fullmatch(x) and NAME.fullmatch(x[2:]))):
            raise Refused(f"not a host name or *.<domain>: {x[:80]}")
    if not nets:
        raise Refused("give at least one --gateway")
    if len(names) > MAX_NAMES:
        raise Refused(f"at most {MAX_NAMES} names")
    os.makedirs(grant_dir, mode=0o755, exist_ok=True)
    st = os.lstat(grant_dir)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != trusted_uid or st.st_mode & 0o022:
        raise Refused(f"{grant_dir} is not a directory owned by uid {trusted_uid} and closed to writes by others")
    g = {"v": 1, "slug": slug, "gateways": sorted(set(nets)), "names": sorted(set(names)), "granted_by": by[:80],
         "granted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    _put(os.path.join(grant_dir, slug + ".json"), (json.dumps(g, indent=1, sort_keys=True) + "\n").encode("ascii"), 0o644)
    return g


def import_existing(grant_dir: str, targets: list[str], entry_dir: str | None, allow: list[str], trusted_uid: int = 0) -> list[dict]:
    """Migration (install.sh, root): a grant for every deployment this host routes today, from the root-owned nginx files themselves:
    generated entries (names from <slug>.map, gateway from <slug>.stream) and hand-written tagged lines (gateway only). Existing grants are
    kept. The gateway is granted as /32: a later move to another address needs a new grant."""
    out, found = [], {}
    for f in entry_files(entry_dir) if entry_dir else []:
        slug = os.path.basename(f).rsplit(".", 1)[0]
        if not SLUG.fullmatch(slug):
            continue
        for m in _PASS.finditer(_code(_read(f) or "")):
            found.setdefault(slug, [set(), set()])[0].add(m.group(2))
        names = _claimed(_read(os.path.join(entry_dir, slug + ".map")) or "")
        found.setdefault(slug, [set(), set()])[1].update(names)
    tag = re.compile(r"# ou-gateway:([a-z][a-z0-9-]{1,30})\s*$")
    for t in targets:
        for line in (_read(t) or "").split("\n"):
            m, p = tag.search(line), _PASS.search(line)
            if m and p:
                found.setdefault(m.group(1), [set(), set()])[0].add(p.group(2))
    for slug, (ips, names) in sorted(found.items()):
        if os.path.exists(os.path.join(grant_dir, slug + ".json")):
            continue
        try:
            out.append(write_grant(grant_dir, slug, [f"{ip}/32" for ip in sorted(ips)], sorted(names), "install.sh import-existing", allow,
                                   trusted_uid))
        except Refused as e:
            print(f"ou-public-route: no grant imported for {slug}: {e}", file=sys.stderr)
    return out


def main_admin(argv: list[str], grant_dir: str, targets: list[str], entry_dir: str | None, allow: list[str], audit, trusted_uid: int = 0) -> int:
    """`grant <slug> --gateway CIDR... [--name N...]`, `revoke <slug>`, `grants`, `import-existing`: root only, never over the socket."""
    if os.geteuid() != trusted_uid:
        print("ou-public-route: grant administration needs root", file=sys.stderr)
        return 1
    try:
        if argv[0] == "grants":
            for f in sorted(os.listdir(grant_dir)) if os.path.isdir(grant_dir) else []:
                if f.endswith(".json"):
                    g = load_grant(grant_dir, f[:-5], allow, trusted_uid)
                    print(f"{g['slug']}: gateways {', '.join(map(str, g['gateways']))}; names {', '.join(g['names']) or '(none)'}")
            return 0
        if argv[0] == "import-existing" and len(argv) == 1:
            for g in import_existing(grant_dir, targets, entry_dir, allow, trusted_uid):
                audit(outcome="granted", op="import-existing", slug=g["slug"], gateways=g["gateways"], names=g["names"])
                print(f"granted {g['slug']}: {', '.join(g['gateways'])} ({len(g['names'])} names)")
            return 0
        if argv[0] == "revoke" and len(argv) == 2 and SLUG.fullmatch(argv[1]):
            p = os.path.join(grant_dir, argv[1] + ".json")
            if os.path.exists(p):
                _put(p, None)
                audit(outcome="revoked", op="revoke", slug=argv[1])
            print(f"revoked {argv[1]}")
            return 0
        if argv[0] == "grant" and len(argv) >= 4 and len(argv) % 2 == 0:
            gws, names = [], []
            for k, v in zip(argv[2::2], argv[3::2]):
                if k == "--gateway":
                    gws.append(v)
                elif k == "--name":
                    names.append(v)
                else:
                    raise Refused(f"unknown option {k}")
            by = os.environ.get("SUDO_USER") or "root"
            g = write_grant(grant_dir, argv[1], gws, names, by, allow, trusted_uid)
            audit(outcome="granted", op="grant", slug=g["slug"], gateways=g["gateways"], names=g["names"], by=by)
            print(f"granted {g['slug']}: gateways {', '.join(g['gateways'])}; names {', '.join(g['names']) or '(none)'}")
            return 0
    except Refused as e:
        print(f"ou-public-route: {e}", file=sys.stderr)
        return 1
    print("usage: ou-public-route grant <deployment> --gateway <IPv4 range> [--gateway ...] [--name <host or *.domain> ...] | "
          "revoke <deployment> | grants | import-existing", file=sys.stderr)
    return 2


ADMIN_VERBS = ("grant", "revoke", "grants", "import-existing")


def main(argv: list[str], stdin, targets: list[str], allow_file: str, test_cmd: list[str], reload_cmd: list[str],
         entry_dir: str | None = None, *, grant_dir: str, state_dir: str, pubkey_file: str, audit_file: str | None = None,
         verify_cmd: list[str] | None = None, restart_cmd: list[str] | None = None, trusted_uid: int = 0, now=time.time) -> int:
    sock = argv == ["set", "--socket"]
    base = {"peer": peer_of_stdin(stdin)} if sock else {"peer": {"uid": os.geteuid(), "cli": True}}
    audit = audit_writer(audit_file, base)
    if argv and argv[0] in ADMIN_VERBS:
        return main_admin(argv, grant_dir, targets, entry_dir, read_allow(allow_file), audit, trusted_uid)
    if not sock and argv != ["set"]:
        print("usage: ou-public-route set  (one line on stdin: <deployment> <IPv4 address> | publish <deployment> <IPv4> <name>... | "
              "unpublish <deployment>; root only)  |  grant ... | revoke ... | grants | import-existing", file=sys.stderr)
        return 2
    req, nonce = None, None

    def ev(**k):
        d = {"op": req[0], "slug": req[1]} if req else {}
        if req and req[0] in ("set", "publish"):
            d["ip"] = req[2]
        if req and req[0] == "publish":
            d["names"] = req[3]
        audit(**d, **({"nonce": nonce} if nonce else {}), **k)
    try:
        allow = read_allow(allow_file)
        tx = Tx(state_dir, test_cmd, reload_cmd, verify_cmd, restart_cmd, audit=ev, trusted_uid=trusted_uid)
        data = stdin.read(MAX_BYTES + 1)
        with _Lock(tx):
            recover_pending(tx)          # an interrupted earlier change is undone first; Critical when that is impossible (fail closed)
            if sock:
                pub = _owned_file(pubkey_file, trusted_uid, "routing public key")
                if len(pub) != 32:
                    raise Refused("the routing public key is not 32 raw bytes; refusing")
                req, nonce, exp = verify_request(data, pub, allow, now())
                consume_nonce(tx, nonce, exp, now())
            else:
                if os.geteuid() != trusted_uid:
                    raise Refused("the plain request language is accepted from root on the command line only")
                req = parse_request(data, allow)
            try:
                authorize(req, load_grant(grant_dir, req[1], allow, trusted_uid))
            except Refused as e:
                raise Refused(str(e) + "." + grant_hint(req)) from None
            if req[0] == "set":
                msg = apply(req[1], req[2], targets + (entry_files(entry_dir) if entry_dir else []), tx)
            elif not entry_dir or not os.path.isdir(entry_dir):
                msg = f"skipped: this host has no public entry directory ({entry_dir or 'none'})"
            elif req[0] == "publish":
                msg = publish(req[1], req[2], req[3], targets, entry_dir, tx)
            else:
                msg = unpublish(req[1], entry_dir, tx)
        ev(outcome="allowed", result=" ".join(msg.split())[:300])
        print(("OK " if sock else "") + " ".join(msg.split())[:300], flush=True)
        return 0
    except Exception as e:  # noqa: BLE001  (fail closed: anything unexpected is a refusal, audited, nothing half-done stays: transact restored it)
        if not isinstance(e, Critical):
            ev(outcome="refused" if isinstance(e, Refused) else "failed",
               reason=" ".join(str(e).split())[:400] if isinstance(e, Refused) else f"internal error {type(e).__name__}")
        text = str(e) if isinstance(e, Refused) else f"internal error ({type(e).__name__}); nothing was changed"
        if sock:   # socket-activated (Accept=yes): stdin/stdout are the connection; the caller reads exactly one line
            print("ERROR " + " ".join(text.split())[:600], flush=True)
            return 0
        print(f"ou-public-route: {text}", file=sys.stderr)
        return 1
