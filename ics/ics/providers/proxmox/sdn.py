"""Proxmox SDN operations for per-customer network isolation (roadmap P2.10). PVE 9 API, through the endpoint's pinned TLS client.

Reads (inventory + drift; any client with SDN.Audit):    the zone, the zone's vnets, a vnet's subnets, its VNet firewall options and rules, and
                                                         the cluster-wide pending SDN state.
Mutations (job execution only, ProxmoxMutations):        create the vnet + subnet in the ONE configured zone, set the VNet firewall options and
                                                         rules, apply the pending SDN configuration (PUT /cluster/sdn).

Scope rules (the zone grant alone would allow more): only vnets named ouc<NN> in the configured zone are created or changed; an existing vnet of
that name in ANOTHER zone, or with another subnet, is refused, never repurposed; only firewall rules carrying the `ou:` marker are deleted; and
the SDN apply is refused while anything outside our own vnets is pending (PUT /cluster/sdn applies EVERY pending change cluster-wide, so applying
someone else's half-finished change is not ours to do)."""
from __future__ import annotations

import ipaddress
import urllib.parse

from ...network import firewall as fw
from ...network.model import VNET_RE, ZONE_RE
from ..base import ProviderError, TaskRef, require_job_execution


def _q(s: str) -> str:
    return urllib.parse.quote(str(s), safe="")


def subnet_id(zone: str, cidr: str) -> str:
    n = ipaddress.IPv4Network(cidr)
    return f"{zone}-{n.network_address}-{n.prefixlen}"


class SdnReader:
    """`get(path)` -> JSON (a provider's _get bound to a client). Never mutates."""

    def __init__(self, get, zone: str):
        if not ZONE_RE.fullmatch(zone):
            raise ProviderError("invalid_request", "invalid SDN zone id")
        self._g, self.zone = get, zone

    def zone_info(self) -> dict | None:
        try:
            return self._g(f"/cluster/sdn/zones/{_q(self.zone)}")
        except ProviderError as e:
            if e.code in ("not_found", "pve_error"):
                return None
            raise

    def vnets(self, pending: bool = False) -> list[dict]:
        return list(self._g("/cluster/sdn/vnets" + ("?pending=1" if pending else "")) or [])

    def subnets(self, vnet: str, pending: bool = False) -> list[dict]:
        return list(self._g(f"/cluster/sdn/vnets/{_q(vnet)}/subnets" + ("?pending=1" if pending else "")) or [])

    def fw_options(self, vnet: str) -> dict:
        return dict(self._g(f"/cluster/sdn/vnets/{_q(vnet)}/firewall/options") or {})

    def fw_rules(self, vnet: str) -> list[dict]:
        return list(self._g(f"/cluster/sdn/vnets/{_q(vnet)}/firewall/rules") or [])

    def foreign_pending(self, ours: set[str]) -> list[str]:
        """Pending SDN changes that are NOT ours (any zone, any vnet / subnet outside `ours`). PUT /cluster/sdn would apply them too."""
        out = []
        for z in self._g("/cluster/sdn/zones?pending=1") or []:
            if z.get("state") and z.get("zone") != self.zone:
                out.append(f"zone {z.get('zone')} ({z.get('state')})")
            elif z.get("state") and z.get("zone") == self.zone and z.get("state") != "new":
                out.append(f"zone {z.get('zone')} ({z.get('state')}; zone changes are made by the owner script, not the ICS)")
        for v in self.vnets(pending=True):
            name = v.get("vnet")
            if name in ours:
                continue
            if v.get("state"):
                out.append(f"vnet {name} ({v.get('state')})")
            try:
                for s in self.subnets(name, pending=True):
                    if s.get("state"):
                        out.append(f"subnet {s.get('subnet') or s.get('cidr')} of {name} ({s.get('state')})")
            except ProviderError:
                out.append(f"vnet {name}: subnets not readable (SDN.Audit missing on /sdn?)")
        return sorted(out)

    def inspect(self, vnet: str, subnet: str, gateway: str, want_rules: list[dict]) -> dict:
        """Live state of ONE assignment and its drift: {"vnet": present|missing|other_zone, "subnet": ok|missing|changed, "firewall": {...},
        "pending": bool, "in_sync": bool}."""
        if not VNET_RE.fullmatch(vnet):
            raise ProviderError("invalid_request", "invalid vnet id")
        out: dict = {"vnet_id": vnet, "zone": self.zone}
        v = next((x for x in self.vnets(pending=True) if x.get("vnet") == vnet), None)
        if v is None:
            out.update(vnet="missing", subnet="missing", firewall={"options": "missing", "rules": "missing"}, pending=False, in_sync=False)
            return out
        z = (v.get("pending") or {}).get("zone") or v.get("zone")
        if z != self.zone:
            out.update(vnet="other_zone", other_zone=z, in_sync=False)
            return out
        out["vnet"] = "present"
        out["pending"] = bool(v.get("state"))
        subs = self.subnets(vnet, pending=True)
        sid = subnet_id(self.zone, subnet)
        s = next((x for x in subs if x.get("subnet") == sid or x.get("cidr") == subnet), None)
        if s is None:
            out["subnet"] = "missing"
        else:
            cur = {**s, **(s.get("pending") or {})}
            ok = str(cur.get("gateway") or "") == gateway and str(cur.get("snat") or 0) == "1"
            out["subnet"] = "ok" if ok else "changed"
            out["subnet_live"] = {"gateway": cur.get("gateway"), "snat": cur.get("snat")}
            out["pending"] = out["pending"] or bool(s.get("state"))
        others = [x.get("cidr") or x.get("subnet") for x in subs if x is not s]
        if others:
            out["extra_subnets"] = sorted(str(x) for x in others)
        try:
            od = fw.options_diff(self.fw_options(vnet))
            rd = fw.diff(want_rules, self.fw_rules(vnet))
        except ProviderError as e:
            out["firewall"] = {"error": e.message[:200]}
            out["in_sync"] = False
            return out
        out["firewall"] = {"options": od, "rules": rd}
        out["in_sync"] = (out["subnet"] == "ok" and not others and not out["pending"] and od["in_sync"] and rd["in_sync"])
        return out


class SdnWriter:
    """Mutations through a ProxmoxMutations instance (its write client, error mapping and task polling)."""

    def __init__(self, mutations, zone: str):
        require_job_execution()
        self.m = mutations
        self.r = SdnReader(lambda p: mutations._get(p, mutations._w), zone)
        self.zone = zone

    def _do(self, method: str, path: str, data: dict | None = None):
        require_job_execution()
        return self.m._do(method, path, data)

    def ensure_vnet(self, vnet: str, subnet: str, gateway: str, alias: str) -> list[str]:
        """Create the vnet (and its one subnet, SNAT on) when missing. Never moves a vnet between zones, never replaces another subnet."""
        if not VNET_RE.fullmatch(vnet):
            raise ProviderError("invalid_request", "invalid vnet id")
        n = ipaddress.IPv4Network(subnet)
        if ipaddress.IPv4Address(gateway) not in n:
            raise ProviderError("invalid_request", "gateway outside the subnet")
        changes = []
        z = self.r.zone_info()
        if z is None:
            raise ProviderError("not_found", f"SDN zone {self.zone!r} does not exist (or the token cannot read it); run the owner prerequisite script first")
        v = next((x for x in self.r.vnets(pending=True) if x.get("vnet") == vnet), None)
        if v is None:
            self._do("post", "/cluster/sdn/vnets", {"vnet": vnet, "zone": self.zone, "alias": alias[:256]})
            changes.append(f"vnet {vnet} created in zone {self.zone}")
        elif ((v.get("pending") or {}).get("zone") or v.get("zone")) != self.zone:
            raise ProviderError("conflict", f"vnet {vnet} already exists in zone {v.get('zone')!r}; it is not ours and is not changed")
        subs = self.r.subnets(vnet, pending=True)
        sid = subnet_id(self.zone, subnet)
        cur = next((x for x in subs if x.get("subnet") == sid or x.get("cidr") == str(n)), None)
        foreign = [x for x in subs if x is not cur]
        if foreign:
            raise ProviderError("conflict", f"vnet {vnet} carries other subnets ({', '.join(str(x.get('cidr') or x.get('subnet')) for x in foreign)}); refusing")
        if cur is None:
            self._do("post", f"/cluster/sdn/vnets/{_q(vnet)}/subnets", {"subnet": str(n), "type": "subnet", "gateway": gateway, "snat": 1})
            changes.append(f"subnet {n} (gateway {gateway}, SNAT) created")
        else:
            live = {**cur, **(cur.get("pending") or {})}
            if str(live.get("gateway") or "") != gateway or str(live.get("snat") or 0) != "1":
                self._do("put", f"/cluster/sdn/vnets/{_q(vnet)}/subnets/{_q(sid)}", {"gateway": gateway, "snat": 1})
                changes.append(f"subnet {n}: gateway/SNAT corrected")
        return changes

    def apply(self, ours: set[str], timeout: float = 300.0) -> str | None:
        """PUT /cluster/sdn, refused while anything else is pending. Returns the task status message (None when nothing was pending)."""
        pend = [v for v in self.r.vnets(pending=True) if v.get("state")]
        sub_pending = any(s.get("state") for v in ours for s in self._subs_or_empty(v))
        if not pend and not sub_pending:
            return None
        other = self.r.foreign_pending(ours)
        if other:
            raise ProviderError("conflict", "other SDN changes are pending on the cluster and would be applied together with ours: "
                                + "; ".join(other[:5]) + ". Apply or revert them in Proxmox first.")
        up = self._do("put", "/cluster/sdn", {})
        if isinstance(up, str) and up.startswith("UPID:"):
            node = up.split(":")[1]
            st = self.m.wait(TaskRef(node, up, None, "sdn.apply"), timeout=timeout)
            return st.message or "OK"
        return "OK"

    def _subs_or_empty(self, vnet: str) -> list[dict]:
        try:
            return self.r.subnets(vnet, pending=True)
        except ProviderError:
            return []

    def ensure_firewall(self, vnet: str, want_rules: list[dict]) -> list[str]:
        """Options first (enable + policy_forward DROP: fail closed), then the rules. A rule set that is not exactly ours (content, order,
        position before any foreign rule) is rebuilt: our rules are deleted from the highest position down, then created in REVERSE order
        (Proxmox inserts every new rule at position 0), and the result is read back and compared."""
        if not VNET_RE.fullmatch(vnet):
            raise ProviderError("invalid_request", "invalid vnet id")
        changes = []
        od = fw.options_diff(self.r.fw_options(vnet))
        if not od["in_sync"]:
            self._do("put", f"/cluster/sdn/vnets/{_q(vnet)}/firewall/options", dict(fw.OPTIONS))
            changes.append("firewall options: enable=1, policy_forward=DROP")
        have = self.r.fw_rules(vnet)
        d = fw.diff(want_rules, have)
        if d["rules_ok"]:
            return changes
        ours = sorted((r for r in have if str(r.get("comment") or "").startswith(fw.MARK)), key=lambda r: int(r.get("pos", 0)), reverse=True)
        for r in ours:
            self._do("delete", f"/cluster/sdn/vnets/{_q(vnet)}/firewall/rules/{int(r['pos'])}")
        for r in reversed(want_rules):
            self._do("post", f"/cluster/sdn/vnets/{_q(vnet)}/firewall/rules", dict(r))
        after = fw.diff(want_rules, self.r.fw_rules(vnet))
        if not after["rules_ok"]:
            raise ProviderError("pve_error", f"the VNet firewall rules of {vnet} do not read back as written ({after})")
        changes.append(f"firewall rules: {len(ours)} removed, {len(want_rules)} written (digest-checked, ordered)")
        return changes
