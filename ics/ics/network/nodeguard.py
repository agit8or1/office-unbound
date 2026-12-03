"""Is the Proxmox node's VNet guard in place? (security review 9: R9-M1, R9-M3; read-only, GET only)

The owner prerequisite script (ics/deploy/pve-sdn-prereq.sh, step 6) installs `ou-sdn-guard` on the node. Keyed on the ingress interface
`ouc*` (every customer VNet, present and future) it stops customer VMs from reaching the node itself over IPv4 or IPv6 (link-local included,
any source address) and exempts guest traffic to the ICS from the subnets' SNAT (so the ICS sees each guest's own address: per-guest rate
limits, attribution, allowlists that admit the node do not admit every tenant). The ICS has no shell on the node and no node write right; what
it CAN read with the inventory token (Sys.Audit) is the node firewall: the guard publishes an inert, disabled rule whose comment is the
attestation `ou:guard:v1 iface-prefix=ouc pool=<supernet> nosnat=<a,b>` only after enforcing and verifying, re-checks every 2 minutes and
deletes the marker when anything is missing. This module compares that marker (and the node firewall switches and the two `ou:vnet-to-host-*`
input rules) with the endpoint's network settings."""
from __future__ import annotations

import ipaddress
import urllib.parse

MARK_PREFIX = "ou:guard:v1 "
FIX = "run ics/deploy/pve-sdn-prereq.sh --apply on {node} (docs/admin/proxmox-sdn-isolation.md part A, step 6)"


def parse_marker(comment: str) -> dict | None:
    if not str(comment or "").startswith(MARK_PREFIX):
        return None
    out: dict = {}
    for part in comment[len(MARK_PREFIX):].split():
        k, _, v = part.partition("=")
        out[k] = v
    out["nosnat"] = [x for x in out.get("nosnat", "").split(",") if x]
    return out


def check(node: str, options: dict, rules: list[dict], supernet: str, ics_ip: str) -> dict:
    """-> {"ok", "node", "problems": [...], "marker": {...} | None, "fix"}. Pure."""
    problems = []
    if str(options.get("enable")) != "1" or str(options.get("nftables")) != "1":
        problems.append("node firewall is not enabled with the nftables backend")
    names = {str(r.get("comment") or ""): r for r in rules}
    for c in ("ou:vnet-to-host-deny", "ou:vnet-to-host-icmp"):
        r = names.get(c)
        if r is None or str(r.get("enable", 0)) != "1":
            problems.append(f"node input rule {c} missing or disabled")
    marks = [m for m in (parse_marker(str(r.get("comment") or "")) for r in rules) if m is not None]
    mk = marks[0] if len(marks) == 1 else None
    if mk is None:
        problems.append("the VNet guard attestation is missing (ou-sdn-guard not installed, or it failed): customer VMs may reach the node over "
                        "IPv6 link-local and guest traffic to the ICS may be SNATed" if not marks else "more than one VNet guard attestation")
    else:
        if mk.get("iface-prefix") != "ouc":
            problems.append(f"the VNet guard covers interfaces {mk.get('iface-prefix')!r}*, not ouc*")
        try:
            same_pool = ipaddress.ip_network(mk.get("pool", ""), strict=False) == ipaddress.ip_network(supernet, strict=False)
        except ValueError:
            same_pool = False
        if not same_pool:
            problems.append(f"the VNet guard exempts pool {mk.get('pool')!r}, not {supernet}")
        if ics_ip not in mk["nosnat"]:
            problems.append(f"guest traffic to the ICS ({ics_ip}) is not exempted from SNAT (guard nosnat: {', '.join(mk['nosnat']) or 'none'})")
    return {"ok": not problems, "node": node, "problems": problems, "marker": mk, "fix": FIX.format(node=node) if problems else None}


def read(get, zone_info: dict | None, supernet: str, ics_ip: str) -> dict:
    """Check every node of the zone. `get(path)` is a GET-only client with Sys.Audit on the node (the endpoint's inventory token)."""
    nodes = [n for n in str((zone_info or {}).get("nodes") or "").split(",") if n]
    if not nodes:
        return {"ok": False, "nodes": [], "problems": ["the SDN zone names no node (or it could not be read)"], "fix": FIX.format(node="the zone's node")}
    out = []
    for n in nodes:
        q = urllib.parse.quote(n, safe="")
        try:
            out.append(check(n, dict(get(f"/nodes/{q}/firewall/options") or {}), list(get(f"/nodes/{q}/firewall/rules") or []), supernet, ics_ip))
        except Exception as e:  # noqa: BLE001  - unreadable = not proven (reported, never guessed)
            out.append({"ok": False, "node": n, "problems": [f"the node firewall could not be read ({type(e).__name__}): the inventory token needs "
                                                             "Sys.Audit on the node"], "marker": None, "fix": FIX.format(node=n)})
    return {"ok": all(x["ok"] for x in out), "nodes": out, "problems": [f"{x['node']}: {p}" for x in out for p in x["problems"]],
            "fix": next((x["fix"] for x in out if x["fix"]), None)}
