"""Typed parameters of the MAILBOX ADMINISTRATION runbooks of deployed VMs (roadmap P4.2): aliases, shared mailboxes with their rights, mailbox
size limits, and the OpenCloud personal-drive size. Pure functions, stdlib only. Run by the cfg root helper (ou-rb-cfg@<rid>.service,
gwmbx.py), like the deprovisioning runbooks (lcspec), so a deployed groupware VM needs no extra unit or polkit rule: the request is spooled
0600 like every cfg runbook (cfg.oc_quota carries the deployment administrator's password).

  cfg.gw_mbx_state     groupware VM, read only: mailboxes with state, aliases, shared mailboxes with their rights, quota and usage
  cfg.gw_aliases       groupware VM: replace one person's alternative addresses (only the deployment's own mail domain)
  cfg.gw_shared_create groupware VM: a mailbox nobody signs in to (gromox address_status 4)
  cfg.gw_shared_delete groupware VM: drop every right and alias, then retire it like a kept mailbox (store moved aside, never erased)
  cfg.gw_shared_access groupware VM: give or take full access / send as / send on behalf for one person
  cfg.gw_quota         groupware VM: one mailbox's size limits (storage warning, send and receive limit, KiB; none = unlimited)
  cfg.oc_quota         files VM: list the personal drives with size limit and usage, and optionally set one person's limit
  cfg.gw_lists         groupware VM: the complete set of group mail addresses (a distribution list per mail-enabled group) as one
                       postfix lookup table; the ICS sends the whole set every time, so a run never leaves an old member behind
  cfg.gw_group_mail    groupware VM: cfg.gw_lists plus which group addresses take mail only from the organisation (the VM itself and people
                       signed in on submission); agent 0.10.19
  cfg.gw_group_senders groupware VM: cfg.gw_group_mail plus the group addresses that take mail only from their own members (`members`):
                       the envelope sender must be one of the group's members, and that sender must still be the VM itself or a person
                       signed in on submission (where postfix refuses a sender address the login does not own); agent 0.10.20 (0.10.21: also on submission 587/465, whose own recipient list skipped the check)

The mail runbooks reuse the lab-proven mailbox helper (mbxspec/mbxhelper): the root helper starts `python3 -m ou_agent.mbxhelper --stdin`
through runuser as the gromox user (NOT root), which re-validates every parameter with mbxspec. Only cfg.gw_shared_delete's last step (moving
the store aside, lchelper.gw_retire) runs as root, as directory.mailbox.retire does."""
import re

from . import mbxspec as _m
from .guestspec import _exact, _s
from .proto import Reject

GW_MBX_RUNBOOKS = ("cfg.gw_mbx_state", "cfg.gw_aliases", "cfg.gw_shared_create", "cfg.gw_shared_delete", "cfg.gw_shared_access", "cfg.gw_quota",
                   "cfg.oc_quota", "cfg.gw_lists", "cfg.gw_group_mail", "cfg.gw_group_senders")
# enabled wherever the role's marker runbook is (cfgspec.IMPLIED), so VMs created earlier get them with the agent update
IMPLIED = {**{r: "cfg.gromox" for r in GW_MBX_RUNBOOKS if r.startswith("cfg.gw_")}, "cfg.oc_quota": "podman.deploy_unit"}

FQDN_RE = re.compile(r"^(?=.{4,200}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")   # = lcspec.FQDN_RE
UID_RE = re.compile(r"^[a-z][a-z0-9.-]{0,30}[a-z0-9]$")                                       # = lcspec.UID_RE (a directory person)
REALM_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
PASSWORD_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")                                           # ICS-generated (the deployment's admin-password)
MAX_QUOTA_BYTES = 10_000_000 * 1024 * 1024                                                     # 10 TB (= ics mailadmin.MAX_MB)
MAX_LISTS, MAX_LIST_MEMBERS = 200, 500                                                         # = ics groups.MAX_LISTS / MAX_LIST_MEMBERS


def _dom(p):
    return _s(p["domain"], FQDN_RE, "domain")


def _person(v, what="user"):
    return _s(v, UID_RE, what)


def check_gw_mbx_state(p, cfg):
    _exact(p, ("domain",))
    return {"domain": _dom(p)}


def check_gw_aliases(p, cfg):
    _exact(p, ("domain", "user", "aliases"))
    dom = _dom(p)
    inner = _m.check_set_aliases({"user": _person(p["user"]), "aliases": p["aliases"]})
    if any(a.rsplit("@", 1)[1] != dom for a in inner["aliases"]):
        raise Reject("bad_params", "an alias must be an address of the deployment's own mail domain")
    if any(a.split("@", 1)[0] == inner["user"] for a in inner["aliases"]):
        raise Reject("bad_params", "an alias cannot be the person's own address")
    return {"domain": dom, **inner}


def check_gw_shared_create(p, cfg):
    _exact(p, ("domain", "name", "display_name"))
    return {"domain": _dom(p), **_m.check_shared_create({"name": _person(p["name"], "mailbox name"), "display_name": p["display_name"]})}


def check_gw_shared_delete(p, cfg):
    _exact(p, ("domain", "name"))
    return {"domain": _dom(p), **_m.check_shared_delete({"name": _person(p["name"], "mailbox name")})}


def check_gw_shared_access(p, cfg):
    _exact(p, ("domain", "name", "user", "kind", "grant"))
    inner = _m.check_shared_access({"name": _person(p["name"], "mailbox name"), "user": _person(p["user"]), "kind": p["kind"], "grant": p["grant"]})
    return {"domain": _dom(p), **inner}


def check_gw_quota(p, cfg):
    _exact(p, ("domain", "user", "send_kb", "receive_kb", "storage_kb"))
    inner = _m.check_set_quota({"user": _person(p["user"]), **{k: p[k] for k in ("send_kb", "receive_kb", "storage_kb")}})
    return {"domain": _dom(p), **inner}


def check_oc_quota(p, cfg):
    _exact(p, ("files_host", "auth_host", "realm", "username", "admin_password", "set"))
    if not isinstance(p["admin_password"], str) or not PASSWORD_RE.fullmatch(p["admin_password"]):
        raise Reject("bad_params", "admin_password must be 16-128 characters of [A-Za-z0-9_-]")
    st = p["set"]
    if st is not None:
        _exact(st, ("uid", "quota_bytes"))
        q = st["quota_bytes"]
        if type(q) is not int or not 0 <= q <= MAX_QUOTA_BYTES:
            raise Reject("bad_params", f"quota_bytes: 0 (unlimited) to {MAX_QUOTA_BYTES}")
        st = {"uid": _person(st["uid"], "uid"), "quota_bytes": q}
    return {"files_host": _s(p["files_host"], FQDN_RE, "files_host"), "auth_host": _s(p["auth_host"], FQDN_RE, "auth_host"),
            "realm": _s(p["realm"], REALM_RE, "realm"), "username": _person(p["username"], "username"), "admin_password": p["admin_password"],
            "set": st}


def check_gw_lists(p, cfg):
    """{domain, lists: {local part: [member user names]}}. Every address is built here from the deployment's own domain: a list can only
    deliver to mailboxes of that domain (never forward outside), and a member list is never empty (postfix needs at least one target)."""
    _exact(p, ("domain", "lists"))
    dom = _dom(p)
    lists = p["lists"]
    if not isinstance(lists, dict) or len(lists) > MAX_LISTS:
        raise Reject("bad_params", f"lists: an object of at most {MAX_LISTS} group addresses")
    out = {}
    for local, members in lists.items():
        _person(local, "group address")
        if not isinstance(members, list) or not 1 <= len(members) <= MAX_LIST_MEMBERS:
            raise Reject("bad_params", f"{local}: 1 to {MAX_LIST_MEMBERS} members")
        ms = [_person(m, "member") for m in members]
        if len(set(ms)) != len(ms):
            raise Reject("bad_params", f"{local}: each member once")
        if local in ms:
            raise Reject("bad_params", f"{local}: a group address cannot list itself")
        out[local] = sorted(ms)
    if set(out) & {m for ms in out.values() for m in ms}:
        raise Reject("bad_params", "a group address cannot be a member of another group address")
    return {"domain": dom, "lists": dict(sorted(out.items()))}


def check_gw_group_mail(p, cfg):
    """{domain, lists, internal: [group addresses (local parts) that take mail only from the organisation]}; every internal address must be
    one of the lists."""
    _exact(p, ("domain", "lists", "internal"))
    out = check_gw_lists({"domain": p["domain"], "lists": p["lists"]}, cfg)
    internal = p["internal"]
    if not isinstance(internal, list) or len(internal) > MAX_LISTS:
        raise Reject("bad_params", f"internal: a list of at most {MAX_LISTS} group addresses")
    ins = [_person(v, "group address") for v in internal]
    if len(set(ins)) != len(ins):
        raise Reject("bad_params", "internal: each group address once")
    if set(ins) - set(out["lists"]):
        raise Reject("bad_params", "internal: only group addresses that are in lists")
    return {**out, "internal": sorted(ins)}


def check_gw_group_senders(p, cfg):
    """{domain, lists, internal, members: [group addresses (local parts) that take mail only from their own members]}; internal and members
    are both addresses in lists and never the same one."""
    _exact(p, ("domain", "lists", "internal", "members"))
    out = check_gw_group_mail({k: p[k] for k in ("domain", "lists", "internal")}, cfg)
    members = p["members"]
    if not isinstance(members, list) or len(members) > MAX_LISTS:
        raise Reject("bad_params", f"members: a list of at most {MAX_LISTS} group addresses")
    ms = [_person(v, "group address") for v in members]
    if len(set(ms)) != len(ms):
        raise Reject("bad_params", "members: each group address once")
    if set(ms) - set(out["lists"]):
        raise Reject("bad_params", "members: only group addresses that are in lists")
    if set(ms) & set(out["internal"]):
        raise Reject("bad_params", "a group address is either organisation-only or members-only")
    return {**out, "members": sorted(ms)}


CHECKS = {"cfg.gw_mbx_state": check_gw_mbx_state, "cfg.gw_aliases": check_gw_aliases, "cfg.gw_shared_create": check_gw_shared_create,
          "cfg.gw_shared_delete": check_gw_shared_delete, "cfg.gw_shared_access": check_gw_shared_access, "cfg.gw_quota": check_gw_quota,
          "cfg.oc_quota": check_oc_quota, "cfg.gw_lists": check_gw_lists, "cfg.gw_group_mail": check_gw_group_mail,
          "cfg.gw_group_senders": check_gw_group_senders}
