"""Points a deployment's public names on this ICS host at its gateway VM's new address (owner 2026-12-10: moving a deployment onto its tenant
network must not leave hand edits behind). The console service never runs anything as root (NoNewPrivileges): it hands ONE line,
`<deployment> <IPv4>`, to the root helper ou-public-route through its socket (root-owned, group ics, one connection at a time); the helper
validates it, rewrites only the lines tagged `# ou-gateway:<deployment>`, checks with `nginx -t`, restores on failure and reloads
(ics/public_route_core.py, ics/deploy/public-entry/README.md)."""
from __future__ import annotations

import ipaddress
import socket

SOCKET = "/run/ou-public-route.sock"


class PublicRouteError(Exception):
    pass


def set_gateway(slug: str, ip: str, sock_path: str | None = None, timeout: float = 120) -> str:
    """Returns the helper's message ("applied: ...", "unchanged: ...", "skipped: ..."). Raises PublicRouteError on refusal or failure."""
    ip = str(ipaddress.IPv4Address(ip))
    path = sock_path or SOCKET
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            s.sendall(f"{slug} {ip}\n".encode("ascii"))
            s.shutdown(socket.SHUT_WR)
            out = b""
            while len(out) < 4096 and b"\n" not in out:   # the helper answers exactly one line
                chunk = s.recv(4096)
                if not chunk:
                    break
                out += chunk
    except OSError as e:
        raise PublicRouteError(f"could not reach the public entry helper ({path}): {e.strerror or type(e).__name__}; "
                               "is ou-public-route.socket installed and active (ICS 0.13.61+)?") from None
    line = out.decode("utf-8", "replace").strip().splitlines()[:1]
    if not line or not line[0].startswith("OK"):
        raise PublicRouteError(("the public entry helper refused or failed: " + (line[0] if line else "no answer"))[:400])
    return line[0][3:][:300]


def h_public_entry(ctx) -> dict:
    """Step public.entry:<gateway VM>: runs right after the gateway VM moved, so public traffic follows it at once."""
    ip = str(ipaddress.IPv4Interface(ctx.step["params"]["address"]).ip)
    msg = set_gateway(ctx.slug, ip)
    ctx.log(f"public entry on this console server: {msg}")
    return {"address": ip, "result": msg}
