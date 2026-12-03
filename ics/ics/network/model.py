"""Pure data and pure functions of the network model: per-endpoint service flows, the deterministic allocator and the conversion into the
planner's NetworkModel (deploy/netmodel.py). No I/O."""
from __future__ import annotations

import ipaddress
import re

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from ..deploy import netmodel

ZONE_RE = re.compile(r"^[a-z][a-z0-9]{0,7}$")
VNET_RE = re.compile(r"^ouc[0-9]{2,4}$")
DEFAULT_ZONE = "oucust"
DEFAULT_SUPERNET = "10.64.0.0/16"
SUBNET_PREFIX = 24
MAX_VNET = 9999
# never handed to a customer: the first /24 of the pool stays free (operator use, e.g. a future transit/management network)
RESERVED_FIRST = 1
# the console's ports on the ICS: the public entry (SNI stream, 443), its nginx backend (4443) and uvicorn (8088). Guests must never be allowed to
# open them (security review 9, M3): callback_ports names only the bootstrap callback and the artifact service.
CONSOLE_PORTS = (443, 4443, 8088)
NON_PUBLIC = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")   # RFC 1918, CGNAT, link-local
_HOSTPORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$")


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _ip(v: str) -> str:
    a = ipaddress.IPv4Address(v)
    if a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local:
        raise ValueError(f"{v} is not a usable unicast address")
    return str(a)


class EndpointFlows(_M):
    """What guests on this endpoint's VNets may talk to outside their own subnet, and what may reach them. Site-wide, one set per endpoint."""
    ics_ip: str = Field(description="the ICS address the guests and the cluster see (also the agent-control source and the public edge)")
    agent_port: int = Field(default=8443, ge=1, le=65535)
    callback_ports: list[int] = Field(default_factory=lambda: [8444], min_length=1, max_length=6,
                                      description="TCP ports on the ICS guests may open: bootstrap callback, artifact service. NEVER a console "
                                                  "port (CONSOLE_PORTS: 443, 4443, 8088)")
    repo: list[str] = Field(default_factory=list, max_length=8, description="<ip>:<port> of signed apt repositories / registries NOT on the ICS")
    backup: list[str] = Field(default_factory=list, max_length=8, description="<ip>:<port> of backup targets")
    dns: list[str] = Field(min_length=1, max_length=4, description="resolver addresses (UDP+TCP 53)")
    ntp: list[str] = Field(default_factory=list, max_length=4, description="NTP servers (UDP 123)")
    edge_sources: list[str] = Field(default_factory=list, max_length=8, description="CIDRs of the public entry (default: the ICS itself)")
    published_tcp: list[int] = Field(default_factory=list, max_length=16, description="TCP ports the edge may open besides 80/443 (mail 25/465/587/993, ...)")
    published_udp: list[int] = Field(default_factory=list, max_length=16, description="UDP ports the edge may open (media, e.g. 10000)")
    route_via: str | None = Field(default=None, description="the Proxmox node address the ICS routes the address pool through (host route check)")

    @field_validator("route_via")
    @classmethod
    def _v_via(cls, v: str | None) -> str | None:
        return _ip(v) if v else None

    @field_validator("ics_ip")
    @classmethod
    def _v_ip(cls, v: str) -> str:
        return _ip(v)

    @field_validator("dns", "ntp")
    @classmethod
    def _v_ips(cls, v: list[str]) -> list[str]:
        out = [_ip(x) for x in v]
        if len(set(out)) != len(out):
            raise ValueError("duplicate address")
        return out

    @field_validator("repo", "backup")
    @classmethod
    def _v_hp(cls, v: list[str]) -> list[str]:
        out = []
        for x in v:
            m = _HOSTPORT.match(x)
            if not m or not 1 <= int(m.group(2)) <= 65535:
                raise ValueError(f"expected <ipv4>:<port>, got {x!r}")
            out.append(f"{_ip(m.group(1))}:{int(m.group(2))}")
        return sorted(set(out))

    @field_validator("edge_sources")
    @classmethod
    def _v_cidrs(cls, v: list[str]) -> list[str]:
        return sorted({str(ipaddress.IPv4Network(x, strict=True)) for x in v})

    @field_validator("callback_ports", "published_tcp", "published_udp")
    @classmethod
    def _v_ports(cls, v: list[int], info: ValidationInfo) -> list[int]:
        if any(not 1 <= p <= 65535 for p in v):
            raise ValueError("ports are 1..65535")
        # settings already stored are read back with context {"stored": True}: network.isolation.verify reports them instead of failing
        if info.field_name == "callback_ports" and not (info.context or {}).get("stored") and (bad := sorted(set(v) & set(CONSOLE_PORTS))):
            raise ValueError(f"callback_ports must never include a console port ({', '.join(map(str, bad))}): guests would reach the console")
        return sorted(set(v))

    def edge(self) -> list[str]:
        return self.edge_sources or [f"{self.ics_ip}/32"]

    def service_networks(self) -> list[ipaddress.IPv4Network]:
        out = [ipaddress.IPv4Network(f"{self.ics_ip}/32")] + [ipaddress.IPv4Network(e) for e in self.edge()]
        out += [ipaddress.IPv4Network(f"{x.split(':')[0]}/32") for x in self.repo + self.backup]
        out += [ipaddress.IPv4Network(f"{x}/32") for x in self.dns + self.ntp]
        return out

    def to_service_flows(self) -> netmodel.ServiceFlows:
        """The planner's view (plan["network"]["flows"]): the repository list there is required, so the ICS (artifact service) stands in."""
        return netmodel.ServiceFlows(mgmt_sources=[f"{self.ics_ip}/32"], agent_port=self.agent_port, ics_callback=f"{self.ics_ip}:{self.callback_ports[0]}",
                                     repo=self.repo or [f"{self.ics_ip}:{p}" for p in self.callback_ports[:1]], backup=self.backup, dns=self.dns,
                                     ntp=self.ntp, edge_sources=self.edge())


class EndpointNetwork(_M):
    zone: str = DEFAULT_ZONE
    supernet: str = DEFAULT_SUPERNET
    bootstrap_bridge: str = Field(default="vmbr0", pattern=r"^[A-Za-z0-9_.-]{1,10}$")
    enforce: bool = False
    flows: EndpointFlows

    @field_validator("zone")
    @classmethod
    def _v_zone(cls, v: str) -> str:
        if not ZONE_RE.fullmatch(v):
            raise ValueError("zone: lowercase letters/digits, max 8, starting with a letter")
        return v

    @field_validator("supernet")
    @classmethod
    def _v_super(cls, v: str) -> str:
        n = ipaddress.IPv4Network(v, strict=True)
        if not n.is_private or not 8 <= n.prefixlen <= 22:
            raise ValueError("supernet must be a private /8../22")
        return str(n)

    @model_validator(mode="after")
    def _no_overlap(self):
        sn = ipaddress.IPv4Network(self.supernet)
        for s in self.flows.service_networks():
            if s.overlaps(sn):
                raise ValueError(f"service address {s} lies inside the customer address pool {sn}")
        return self


class Allocation(_M):
    vnet: str
    subnet: str
    gateway: str


def next_allocation(supernet: str, taken_vnets: set[str], taken_subnets: set[str], avoid: list[ipaddress.IPv4Network] = ()) -> Allocation:
    """Deterministic: the lowest free VNet number (ouc01, ouc02 ...) and the lowest free /24 of the pool (the first /24 stays reserved), skipping
    any /24 that overlaps an existing assignment or a service address. Raises ValueError when the pool or the numbers are exhausted."""
    used = {int(v[3:]) for v in taken_vnets if VNET_RE.fullmatch(v)}
    num = next((i for i in range(1, MAX_VNET + 1) if i not in used), None)
    if num is None:
        raise ValueError("no free VNet number")
    taken = [ipaddress.IPv4Network(s, strict=False) for s in taken_subnets]
    for i, sub in enumerate(ipaddress.IPv4Network(supernet).subnets(new_prefix=SUBNET_PREFIX)):
        if i < RESERVED_FIRST:
            continue
        if any(sub.overlaps(t) for t in taken) or any(sub.overlaps(a) for a in avoid):
            continue
        return Allocation(vnet=f"ouc{num:02d}", subnet=str(sub), gateway=str(sub.network_address + 1))
    raise ValueError(f"the address pool {supernet} has no free /{SUBNET_PREFIX}")


def to_netmodel(endpoint_name: str, net: EndpointNetwork, rows: list[dict]) -> netmodel.NetworkModel:
    """The planner's NetworkModel for one endpoint from the ready assignments (`rows`: customer, zone, vnet, subnet, gateway)."""
    return netmodel.NetworkModel(
        assignments=[netmodel.NetworkAssignment(customer_id=r["customer"], endpoint=endpoint_name, zone=r["zone"], vnet=r["vnet"],
                                                subnet=str(r["subnet"]), gateway=str(r["gateway"])) for r in rows],
        flows={endpoint_name: net.flows.to_service_flows()})
