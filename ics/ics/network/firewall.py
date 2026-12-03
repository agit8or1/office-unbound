"""The VNet firewall of one customer, generated from the endpoint's flows (pure, deterministic).

Proxmox VNet firewall (PVE >= 8.3, nftables backend `proxmox-firewall`): rules of type `forward` on /cluster/sdn/vnets/<vnet>/firewall/rules,
evaluated in order for every packet forwarded through the VNet (guest <-> guest, guest <-> routed networks); the options set
`policy_forward DROP`, so anything no rule accepts is dropped. Allowed (owner brief, docs/admin/proxmox-sdn-isolation.md):
  intra-VNet; guest -> ICS callback / artifact ports, repository, backup, DNS, NTP; ICS -> guests (agent port, 80/443, published ports);
  guest -> internet but NOT RFC 1918 / CGNAT / link-local. Everything else DROP.
Each rule's comment is `ou:<id>:<digest>`: the digest covers the rule's fields, so drift detection compares the exact rule, and the ICS only
ever touches rules carrying its own `ou:` marker on its own VNets."""
from __future__ import annotations

import hashlib
import json

from .model import NON_PUBLIC, EndpointFlows

OPTIONS = {"enable": 1, "policy_forward": "DROP"}
MARK = "ou:"
FIELDS = ("type", "action", "source", "dest", "proto", "dport", "enable")


def _digest(r: dict) -> str:
    return hashlib.sha256(json.dumps({k: r.get(k) for k in FIELDS}, sort_keys=True).encode()).hexdigest()[:12]


def _rule(rid: str, action: str, source: str | None, dest: str | None, proto: str | None = None, dport: str | None = None) -> dict:
    r = {"type": "forward", "action": action, "enable": 1}
    if source:
        r["source"] = source
    if dest:
        r["dest"] = dest
    if proto:
        r["proto"] = proto
    if dport:
        r["dport"] = dport
    r["comment"] = f"{MARK}{rid}:{_digest(r)}"
    return r


def _ports(ps) -> str:
    return ",".join(str(p) for p in sorted(set(ps)))


def rules(subnet: str, flows: EndpointFlows) -> list[dict]:
    """The complete ordered rule list for one customer subnet."""
    s, ics = subnet, f"{flows.ics_ip}/32"
    out = [_rule("intra", "ACCEPT", s, s)]
    out.append(_rule("mgmt-agent", "ACCEPT", ics, s, "tcp", str(flows.agent_port)))
    for e in flows.edge():
        out.append(_rule(f"edge-tcp-{e}", "ACCEPT", e, s, "tcp", _ports([80, 443, *flows.published_tcp])))
        if flows.published_udp:
            out.append(_rule(f"edge-udp-{e}", "ACCEPT", e, s, "udp", _ports(flows.published_udp)))
    out.append(_rule("guest-ics", "ACCEPT", s, ics, "tcp", _ports(flows.callback_ports)))
    for x in flows.repo:
        ip, port = x.split(":")
        out.append(_rule(f"repo-{x}", "ACCEPT", s, f"{ip}/32", "tcp", port))
    for x in flows.backup:
        ip, port = x.split(":")
        out.append(_rule(f"backup-{x}", "ACCEPT", s, f"{ip}/32", "tcp", port))
    for d in flows.dns:
        out.append(_rule(f"dns-udp-{d}", "ACCEPT", s, f"{d}/32", "udp", "53"))
        out.append(_rule(f"dns-tcp-{d}", "ACCEPT", s, f"{d}/32", "tcp", "53"))
    for n in flows.ntp:
        out.append(_rule(f"ntp-{n}", "ACCEPT", s, f"{n}/32", "udp", "123"))
    for n in NON_PUBLIC:
        out.append(_rule(f"deny-private-{n}", "DROP", s, n))
    out.append(_rule("deny-inbound", "DROP", None, s))
    out.append(_rule("internet", "ACCEPT", s, None))
    return out


def _norm(r: dict) -> dict:
    """A rule as Proxmox returns it, reduced to the compared fields (PVE answers numbers as ints or strings, omits empty fields)."""
    out = {k: r.get(k) for k in FIELDS if r.get(k) not in (None, "")}
    out["enable"] = int(out.get("enable", 0))
    for k in ("source", "dest", "dport", "proto"):
        if k in out:
            out[k] = str(out[k])
    out["comment"] = r.get("comment") or ""
    return out


def diff(want: list[dict], have: list[dict]) -> dict:
    """Compare the desired list with the live list (in position order). `rules_ok`: our rules are exactly the wanted ones, in order, and come
    before any rule without our marker. `foreign` counts such rules (never modified by the ICS; they are reported as drift because they are not
    ours, although nothing reaches them: every packet from or to the subnet matches one of our final rules first)."""
    h = [_norm(r) for r in sorted(have, key=lambda r: int(r.get("pos", 0)))]
    w = [_norm(r) for r in want]
    ours = [r for r in h if r["comment"].startswith(MARK)]
    foreign = len(h) - len(ours)
    wc, hc = [r["comment"] for r in w], [r["comment"] for r in ours]
    missing = [c for c in wc if c not in hc]
    extra = [c for c in hc if c not in wc]
    changed = [c for c in wc if c in hc and next(r for r in w if r["comment"] == c) != next(r for r in ours if r["comment"] == c)]
    order_ok = ours == w and h[:len(ours)] == ours
    rules_ok = not missing and not extra and not changed and order_ok
    return {"in_sync": rules_ok and not foreign, "rules_ok": rules_ok, "missing": missing, "extra": extra, "changed": changed,
            "foreign": foreign, "order_ok": order_ok}


def options_diff(have: dict) -> dict:
    bad = {k: {"want": v, "have": have.get(k)} for k, v in OPTIONS.items() if str(have.get(k, "")) != str(v)}
    return {"in_sync": not bad, "changed": bad}
