"""Does the ICS host route the customer VNets? (read-only: /proc/net/route, no command, no change).

The VNets are routed by the Proxmox node (SDN simple zone: the node is every subnet's gateway). The ICS reaches its guests only with a route for
the address pool via the node, which the operator adds once, persistently (docs/admin/proxmox-sdn-isolation.md part B):
    /etc/netplan/60-ou-vnets.yaml   routes: [{to: 10.64.0.0/16, via: 192.168.22.17}]"""
from __future__ import annotations

import ipaddress
import socket
import struct

ROUTE_FILE = "/proc/net/route"


def _ip(hexle: str) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(socket.inet_ntoa(struct.pack("<L", int(hexle, 16))))


def routes(path: str | None = None) -> list[dict]:
    out = []
    with open(path or ROUTE_FILE) as f:
        for ln in f.read().splitlines()[1:]:
            c = ln.split()
            if len(c) < 8:
                continue
            dest, gw, flags, mask = _ip(c[1]), _ip(c[2]), int(c[3], 16), _ip(c[7])
            if not flags & 0x1:   # RTF_UP
                continue
            net = ipaddress.IPv4Network(f"{dest}/{mask}", strict=False)
            out.append({"iface": c[0], "network": str(net), "via": str(gw) if flags & 0x2 else None, "prefixlen": net.prefixlen})
    return out


def check(target: str, node_ip: str | None, path: str | None = None) -> dict:
    """The most specific route covering `target` (a subnet); ok when it is a non-default route via `node_ip` (any gateway when node_ip is
    unknown). `needed` names the route the operator must add."""
    t = ipaddress.IPv4Network(target)
    try:
        rs = routes(path)
    except OSError as e:
        return {"ok": False, "error": f"cannot read the route table: {type(e).__name__}", "needed": _needed(target, node_ip)}
    cover = sorted((r for r in rs if t.subnet_of(ipaddress.IPv4Network(r["network"]))), key=lambda r: -r["prefixlen"])
    best = cover[0] if cover else None
    ok = bool(best and best["prefixlen"] > 0 and best["via"] and (node_ip is None or best["via"] == node_ip))
    return {"ok": ok, "route": best, "needed": None if ok else _needed(target, node_ip)}


def _needed(target: str, node_ip: str | None) -> str:
    return f"ip route add {target} via {node_ip or '<Proxmox node address>'} (persistently: docs/admin/proxmox-sdn-isolation.md part B)"
