"""Points a deployment's public names on this ICS host at its gateway VM's new address (owner 2026-12-10: moving a deployment onto its tenant
network must not leave hand edits behind). The console service never runs anything as root (NoNewPrivileges): it hands ONE line,
`<deployment> <IPv4>` (since 0.13.76 a signed JSON request, OU-1212-01), to the root helper ou-public-route through its socket (root-owned, group ics, one connection at a time); the helper
validates it, rewrites only the lines tagged `# ou-gateway:<deployment>`, checks with `nginx -t`, restores on failure and reloads
(ics/public_route_core.py, ics/deploy/public-entry/README.md).

Since 0.13.64 (PA-03) a new deployment publishes its gateway's names the same way (`publish <deployment> <IPv4> <names...>`, the last step of
deployment.create) and destroying it unpublishes them, so no deployment needs a hand edit of nginx. Both are best effort: a refusal (a name
already routed, an address outside the allow ranges) is logged on the step and shown on the job, the deployment itself is not failed."""
from __future__ import annotations

import ipaddress
import os
import socket

from .. import public_route_core as core

SOCKET = "/run/ou-public-route.sock"
# Ed25519 key (32 raw bytes, root:ics 0640, made by install.sh) that signs every request (OU-1212-01). The helper checks it with the root-owned
# public key AND requires the deployment's root-owned grant, so this key alone cannot route anything root did not authorize.
KEY_FILE = os.environ.get("ICS_PUBLIC_ROUTE_KEY_FILE", "/etc/office-unbound/public-route-signer.key")


class PublicRouteError(Exception):
    pass


def set_gateway(slug: str, ip: str, sock_path: str | None = None, timeout: float = 120, key_file: str | None = None) -> str:
    """Returns the helper's message ("applied: ...", "unchanged: ...", "skipped: ..."). Raises PublicRouteError on refusal or failure."""
    return _ask(_signed(key_file, "set", slug=slug, ip=str(ipaddress.IPv4Address(ip))), sock_path, timeout)


def publish(slug: str, ip: str, names: list[str], sock_path: str | None = None, timeout: float = 120, key_file: str | None = None) -> str:
    if not names:
        raise PublicRouteError("the deployment has no public names to publish")
    return _ask(_signed(key_file, "publish", slug=slug, ip=str(ipaddress.IPv4Address(ip)), names=sorted(names)), sock_path, timeout)


def unpublish(slug: str, sock_path: str | None = None, timeout: float = 120, key_file: str | None = None) -> str:
    return _ask(_signed(key_file, "unpublish", slug=slug), sock_path, timeout)


def _signed(key_file: str | None, op: str, **fields) -> bytes:
    path = key_file or KEY_FILE
    try:
        with open(path, "rb") as f:
            key = f.read(64)
    except OSError as e:
        raise PublicRouteError(f"the public entry signing key {path} cannot be read ({e.strerror}); run the installer (ICS 0.13.76+)") from None
    if len(key) != 32:
        raise PublicRouteError(f"the public entry signing key {path} is not 32 raw bytes")
    return core.sign_request(key, op, **fields)


def _ask(line: bytes, sock_path: str | None, timeout: float) -> str:
    path = sock_path or SOCKET
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            s.sendall(line)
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
    """Steps of kind public_entry. action "route" (public.entry:<gateway>, after a move): public traffic follows the moved gateway at once.
    "publish" (public.publish:<gateway>, last step of deployment.create) and "unpublish" (public.unpublish:<gateway>, first step of
    deployment.destroy): best effort, a refusal is logged and returned, never fails the deployment."""
    action = ctx.step.get("op")
    if action == "route":
        ip = str(ipaddress.IPv4Interface(ctx.step["params"]["address"]).ip)
        msg = set_gateway(ctx.slug, ip)
        ctx.log(f"public entry on this console server: {msg}")
        return {"address": ip, "result": msg}
    try:
        if action == "publish":
            from ..deploy import configure
            vm = ctx.step["target"]
            names = configure.edge_served_names(ctx.plan, vm, None)
            ip = gateway_address(ctx, vm)
            msg = publish(ctx.slug, ip, names)
            out = {"address": ip, "names": names, "result": msg}
        else:
            msg = unpublish(ctx.slug)
            out = {"result": msg}
        ctx.log(f"public entry on this console server: {msg}")
        return out
    except (PublicRouteError, ValueError) as e:
        ctx.log(f"public entry on this console server NOT updated: {e}. The deployment itself is fine; see Network & domains, or the "
                "public-entry README to add the names by hand.")
        return {"result": "not updated", "error": str(e)[:400]}


def gateway_address(ctx, vm: str) -> str:
    """The gateway VM's address: the address its node agent enrolled with."""
    from sqlalchemy import text
    with ctx.rt.session() as db:
        row = db.execute(text("SELECT n.address FROM deployment_resources r JOIN nodes n ON n.id::text = r.provider_ref->>'agent_node_id' "
                              "WHERE r.deployment_id = :d AND r.kind = 'vm' AND r.logical_name = :n AND r.state <> 'removed'"),
                         {"d": ctx.deployment_id, "n": vm}).first()
    if row is None or not row.address:
        raise PublicRouteError(f"{vm} has no enrolled address")
    return str(ipaddress.IPv4Address(row.address))
