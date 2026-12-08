"""Groups of a deployment the ICS created (roadmap P4.2): LDAP groups in the deployment's own directory that people can be put in ("Sales").

OpenCloud (Files) reads every groupOfNames under ou=groups (catalog templates/files/opencloud.env OC_LDAP_GROUP_*), so a group can be picked
when sharing a file or folder.

Group mail (a distribution-list address, directory.group.set_mail): the groupware (gromox) reads people from the directory only for sign-in
and mailbox lookup, so a group's address is NOT kept in the directory. The ICS keeps it (system_settings key glist.<deployment id>) and sends
the COMPLETE set of group addresses with their members to the mail server (cfg.gw_lists, agent: LISTS_NEEDED), which postfix expands at RCPT
time. Only members with an active mailbox are listed; a group without any is left out (mail to it is refused like an unknown address). The
set is sent again after every member change, rename or delete of a group with an address, so the table follows the directory. A group
address never forwards outside.

Who may write to a group address (`senders`): "organisation" (the default, like a Microsoft 365 distribution group) takes mail only from
people of the deployment (webmail, Outlook/MAPI, ActiveSync through the mail server itself, and mail apps signed in on submission); mail from
outside is refused at RCPT (554). "anyone" also takes mail from outside, like a public list. "members" takes mail only from the group's own
members (their own address, sent through the mail server itself or signed in on submission, where postfix refuses a sender address the login
does not own); anyone else, inside or outside, is refused at RCPT. The sender rule needs agent SENDERS_NEEDED (cfg.gw_group_mail), "members"
needs MEMBERS_NEEDED (cfg.gw_group_senders); with an older agent only "anyone" can be set, and addresses stored before the setting existed
are "anyone".

Typed actions (actions.py), every one admin only, scoped to the deployment's tenant like directory.account.* (tenancy/resolve.py REFS):
  directory.group.create       {deployment, name, description?}                normal
  directory.group.update       {deployment, name, new_name?, description?}     normal  (rename keeps the entry: shares and members stay)
  directory.group.delete       {deployment, name}                              high    (members lose what was shared with the group)
  directory.group.set_members  {deployment, name, add: [uid], remove: [uid]}   normal
  directory.group.set_mail     {deployment, name, address: local part | null, senders: organisation | members | anyone}
                                                                               normal  (null removes the group's address)
System groups (accounts.GROUPS / USER_GROUPS / NEVER_GROUPS, configure.LDAP_GROUPS) and every name the sign-in service or OpenCloud may give
a meaning to (every group is also a Keycloak realm role: realm.json role-ldap-mapper) are refused when the plan is made, again when it
runs, and on the node (cfgspec.reserved_group): they can never be created, renamed to, edited, deleted or have their members changed here.
Read: GET /deployments/{slug}/groups (deploy/api.py)."""
from __future__ import annotations

import json
import re

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import text

from .. import audit
from . import accounts, configure

GROUP_NAME = r"^[A-Za-z][A-Za-z0-9-]{0,30}[A-Za-z0-9]$"            # = the agent's cfgspec.GROUP_RE
DESCRIPTION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,&()'/+-]{0,99}$")  # = cfgspec.GROUP_DESC_RE
SYSTEM = frozenset(g.lower() for g in (*accounts.GROUPS, *accounts.USER_GROUPS, *accounts.NEVER_GROUPS, *configure.LDAP_GROUPS))
RESERVED_PREFIXES = ("opencloud", "org-", "mail-", "ou-", "default-roles", "offline", "uma", "admin", "realm", "svc-")   # = cfgspec
MAX_CHANGES = 50
GROUP_RUNBOOK = "cfg.ldap_group"
LISTS_RUNBOOK = "cfg.gw_lists"
LISTS_NEEDED = "node agent 0.10.18 (catalog pin 0.10.18-ou37); update the deployment's node agent"
SENDERS_RUNBOOK = "cfg.gw_group_mail"
SENDERS_NEEDED = "node agent 0.10.19 (catalog pin 0.10.19-ou38); update the deployment's node agent"
MEMBERS_RUNBOOK = "cfg.gw_group_senders"
MEMBERS_NEEDED = "node agent 0.10.20 (catalog pin 0.10.20-ou39); update the deployment's node agent"
SENDERS = ("organisation", "members", "anyone")
MAX_LISTS, MAX_LIST_MEMBERS = 200, 500                              # = the agent's gwmbxspec
LOCAL_PART = r"^[a-z][a-z0-9.-]{0,30}[a-z0-9]$"                   # = accounts.UID (a mailbox name of this deployment)
RESERVED_LOCAL = frozenset({"postmaster", "abuse", "hostmaster", "webmaster", "mailer-daemon", "root", "noreply", "no-reply", "admin",
                            "administrator", "security"})


def is_system(name: str) -> bool:
    low = name.lower()
    return low in SYSTEM or low.startswith(RESERVED_PREFIXES)


def _name(v: str) -> str:
    if is_system(v):
        raise ValueError(f"{v} is a system group (or a name the system reserves): it cannot be created, changed or deleted here")
    return v


def _desc(v: str | None) -> str | None:
    if v not in (None, "") and not DESCRIPTION.fullmatch(v):
        raise ValueError("one line of up to 100 characters: letters, digits, spaces and . , & ( ) ' / + -; starts with a letter or digit")
    return v


class GroupCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=accounts.SLUG)
    name: str = Field(pattern=GROUP_NAME)
    description: str | None = Field(default=None, max_length=100)

    @field_validator("name")
    @classmethod
    def _n(cls, v: str) -> str:
        return _name(v)

    @field_validator("description")
    @classmethod
    def _d(cls, v: str | None) -> str | None:
        return _desc(v)


class GroupUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=accounts.SLUG)
    name: str = Field(pattern=GROUP_NAME)
    new_name: str | None = Field(default=None, pattern=GROUP_NAME)
    description: str | None = Field(default=None, max_length=100)   # "" removes the description

    @field_validator("name", "new_name")
    @classmethod
    def _n(cls, v: str | None) -> str | None:
        return v if v is None else _name(v)

    @field_validator("description")
    @classmethod
    def _d(cls, v: str | None) -> str | None:
        return _desc(v)

    @model_validator(mode="after")
    def _something(self):
        if (self.new_name is None or self.new_name == self.name) and self.description is None:
            raise ValueError("nothing to change: give a new name or a description")
        return self


class GroupDelete(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=accounts.SLUG)
    name: str = Field(pattern=GROUP_NAME)

    @field_validator("name")
    @classmethod
    def _n(cls, v: str) -> str:
        return _name(v)


class GroupMembers(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=accounts.SLUG)
    name: str = Field(pattern=GROUP_NAME)
    add: list[str] = Field(default_factory=list, max_length=MAX_CHANGES)
    remove: list[str] = Field(default_factory=list, max_length=MAX_CHANGES)

    @field_validator("name")
    @classmethod
    def _n(cls, v: str) -> str:
        return _name(v)

    @field_validator("add", "remove")
    @classmethod
    def _uids(cls, v: list[str]) -> list[str]:
        if any(not isinstance(x, str) or not re.fullmatch(accounts.UID, x) for x in v) or len(set(v)) != len(v):
            raise ValueError("user names: lowercase letters, digits, . and -, each once")
        return v

    @model_validator(mode="after")
    def _disjoint(self):
        if set(self.add) & set(self.remove):
            raise ValueError("a person cannot be both added and removed")
        if not self.add and not self.remove:
            raise ValueError("nothing to change: add or remove at least one person")
        return self


class GroupMail(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=accounts.SLUG)
    name: str = Field(pattern=GROUP_NAME)
    address: str | None = Field(default=None, pattern=LOCAL_PART)   # the part before @; the domain is always the deployment's own
    senders: Literal["organisation", "members", "anyone"] = "organisation"   # who may write to it (ignored when the address is removed)

    @field_validator("name")
    @classmethod
    def _n(cls, v: str) -> str:
        return _name(v)

    @field_validator("address")
    @classmethod
    def _a(cls, v: str | None) -> str | None:
        if v is not None and v in RESERVED_LOCAL:
            raise ValueError(f"{v} is an address mail servers reserve for their own use")
        return v


# ---------------------------------------------------------------- group addresses (kept in the ICS)
def _lists_key(dep_id) -> str:
    return "glist." + str(dep_id).replace("-", "")


def stored_lists(db, dep_id) -> dict:
    """{group name lower: {"cn": name, "local": local part, "senders": organisation | members | anyone}} of one deployment (no "senders": anyone)."""
    v = db.execute(text("SELECT value FROM system_settings WHERE key = :k"), {"k": _lists_key(dep_id)}).scalar()
    return dict((v or {}).get("lists") or {})


def _store_lists(db, dep_id, lists: dict) -> None:
    db.execute(text("INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES (:k, CAST(:v AS jsonb), now(), 'groups') "
                    "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by"),
               {"k": _lists_key(dep_id), "v": json.dumps({"lists": dict(sorted(lists.items()))})})


def group_address_owner(db, slug: str, addr: str) -> str | None:
    """The group that uses `addr` as its mail address in this deployment, in plain words, or None. Used by the alias, shared-mailbox and new-
    person checks (deploy/mailadmin.py) so no two things share an address."""
    try:
        d, _plan, _node, domain = accounts._target(db, slug)
    except LookupError:
        return None
    local, _, dom = addr.partition("@")
    if dom != domain:
        return None
    hit = next((v["cn"] for v in stored_lists(db, d.id).values() if v.get("local") == local), None)
    return f"the mail address of the group {hit}" if hit else None


def _mail_node(db, slug: str):
    return accounts._gw_node(db, slug, LISTS_RUNBOOK, "deliver mail to groups", LISTS_NEEDED)


def senders_of(v: dict) -> str:
    return v.get("senders") if v.get("senders") in SENDERS else "anyone"


def build_lists(stored: dict, groups: list[dict], active: set[str]) -> tuple[dict, list[str]]:
    """The table for cfg.gw_lists: {local: [member user names with an active mailbox]} for every stored address whose group still exists.
    Returns (lists, addresses left out because no member has a mailbox). Pure."""
    by_name = {str(g.get("cn", "")).lower(): g for g in groups}
    lists, empty = {}, []
    for low, v in sorted(stored.items()):
        g = by_name.get(low)
        if g is None:
            continue
        members = sorted(u for u in (g.get("members") or []) if u in active and u != v["local"])[:MAX_LIST_MEMBERS]
        if members:
            lists[v["local"]] = members
        else:
            empty.append(v["local"])
    return dict(list(lists.items())[:MAX_LISTS]), empty


def sync_lists(rt, db, slug: str, res: dict | None = None) -> dict:
    """Send the COMPLETE set of this deployment's group addresses to its mail server. Returns what was sent (addresses -> member count)."""
    from ..gateway import _run
    from . import mailadmin
    d, node, domain = _mail_node(db, slug)
    if res is None:
        _d, _n, _dom, res = _directory(rt, db, slug)
    st = mailadmin.mail_state(rt, db, slug)
    active = {u for u in st["_people"] if (st["_boxes"].get(f"{u}@{domain}") or {}).get("state") == "active"}
    stored = stored_lists(db, d.id)
    lists, empty = build_lists(stored, res.get("groups", []), active)
    internal, only_members = internal_of(stored, lists), members_of(stored, lists)
    caps = accounts.node_caps(db, node)
    if MEMBERS_RUNBOOK in caps:
        out = _run(rt, node, MEMBERS_RUNBOOK, {"domain": domain, "lists": lists, "internal": internal, "members": only_members})
    elif only_members:   # never send a members-only address as a wider one
        raise LookupError(f"the mail server cannot keep group addresses to their members: needs {MEMBERS_NEEDED}")
    elif SENDERS_RUNBOOK in caps:
        out = _run(rt, node, SENDERS_RUNBOOK, {"domain": domain, "lists": lists, "internal": internal})
    elif internal:   # never send an organisation-only address as an open one
        raise LookupError(f"the mail server cannot keep group addresses to the organisation: needs {SENDERS_NEEDED}")
    else:
        out = _run(rt, node, LISTS_RUNBOOK, {"domain": domain, "lists": lists})
    return {"sent": out.get("lists", {}), "organisation_only": [f"{x}@{domain}" for x in internal],
            "members_only": [f"{x}@{domain}" for x in only_members], "without_mailboxes": [f"{x}@{domain}" for x in empty]}


def internal_of(stored: dict, lists: dict) -> list[str]:
    """The local parts in `lists` whose group takes mail only from the organisation. Pure."""
    return sorted(v["local"] for v in stored.values() if v["local"] in lists and senders_of(v) == "organisation")


def members_of(stored: dict, lists: dict) -> list[str]:
    """The local parts in `lists` whose group takes mail only from its own members. Pure."""
    return sorted(v["local"] for v in stored.values() if v["local"] in lists and senders_of(v) == "members")


def _resync(rt, db, slug: str, dep_id) -> dict | None:
    """After a member change, rename or delete: send the set again when the deployment has any group address. Never fails the job (the
    directory change is already made); a failure is reported in the result and the audit so the admin can save the address again."""
    if not stored_lists(db, dep_id):
        return None
    try:
        return sync_lists(rt, db, slug)
    except Exception as e:  # noqa: BLE001  - reported, not raised: the LDAP change above is done and must not look failed
        return {"error": f"the group mail addresses were not updated on the mail server: {str(e)[:300]}"}


# ---------------------------------------------------------------- reads
def _directory(rt, db, slug: str):
    """(deployment row, identity node, domain, raw cfg.ldap_list result)."""
    from ..gateway import _run
    d, _plan, node, domain = accounts._target(db, slug)
    return d, node, domain, _run(rt, node, "cfg.ldap_list", {"domain": domain})


def listing(rt, db, slug: str) -> dict:
    """READ-ONLY: the deployment's groups with their members (user names; the read account is never shown) and the people who can be added.
    `system` groups are shown for completeness but cannot be changed; `can_manage` says whether the node's agent can create/rename/delete."""
    d, node, domain, res = _directory(rt, db, slug)
    names = {p.get("uid"): (p.get("display_name") or p.get("uid")) for p in res.get("people", []) if p.get("uid")}
    groups = [{"name": g.get("cn"), "description": g.get("description") or "", "members": sorted(g.get("members") or []),
               "system": is_system(str(g.get("cn") or ""))} for g in res.get("groups", []) if g.get("cn")]
    groups.sort(key=lambda g: (g["system"], g["name"].lower()))
    caps = accounts.node_caps(db, node)
    lists = stored_lists(db, d.id)
    for g in groups:
        v = lists.get(g["name"].lower())
        g["mail"] = f"{v['local']}@{domain}" if v else None
        g["mail_senders"] = senders_of(v) if v else None
    try:
        _mail_node(db, slug)
        mail_ok, mail_why = True, None
    except Exception as e:  # noqa: BLE001  - shown as the reason group mail is unavailable
        mail_ok, mail_why = False, str(e)[:300]
    mcaps = caps_of_mail(db, slug) if mail_ok else set()
    senders_ok = mail_ok and SENDERS_RUNBOOK in mcaps
    members_ok = mail_ok and MEMBERS_RUNBOOK in mcaps
    return {"deployment": d.slug, "domain": domain, "groups": groups,
            "people": [{"username": u, "name": n} for u, n in sorted(names.items())], "truncated": bool(res.get("truncated")),
            "can_manage": GROUP_RUNBOOK in caps, "manage_unavailable_reason": None if GROUP_RUNBOOK in caps else
            f"creating, renaming and deleting groups needs {accounts.GROUP_NEEDED}",
            "mail_distribution": mail_ok, "mail_unavailable_reason": mail_why,
            "mail_senders_available": senders_ok,
            "mail_senders_unavailable_reason": None if senders_ok else f"keeping a group address to the organisation needs {SENDERS_NEEDED}",
            "mail_members_available": members_ok,
            "mail_members_unavailable_reason": None if members_ok else f"keeping a group address to its members needs {MEMBERS_NEEDED}"}


def caps_of_mail(db, slug: str) -> set:
    try:
        _d, node, _dom = _mail_node(db, slug)
    except Exception:  # noqa: BLE001  - no mail node: nothing available
        return set()
    return set(accounts.node_caps(db, node))


def _find(res: dict, name: str) -> dict | None:
    return next((g for g in res.get("groups", []) if str(g.get("cn", "")).lower() == name.lower()), None)


def _need_runbook(db, node) -> None:
    if GROUP_RUNBOOK not in accounts.node_caps(db, node):
        raise LookupError(f"the directory VM's agent cannot manage groups yet: needs {accounts.GROUP_NEEDED}")


def precheck(db, rt, action: str, m) -> dict:
    """Plan time, against the live directory: create needs a free name, the others an existing non-system group; members must be people.
    Raises LookupError (409). Returned extras are shown to the approvers."""
    from ..agentclient import AgentError
    from ..gateway import GatewayError
    try:
        d, node, domain, res = _directory(rt, db, m.deployment)
    except (GatewayError, AgentError) as e:
        raise LookupError(f"the directory could not be read: {str(e)[:300]}") from None
    if res.get("truncated"):
        raise LookupError("the directory is too large to be read completely here: groups cannot be changed safely")
    cur = _find(res, m.name)
    if action == "directory.group.create":
        _need_runbook(db, node)
        if cur is not None:
            raise LookupError(f"a group named {cur['cn']} already exists in {domain}")
        return {"group": {"deployment": d.slug, "name": m.name, "exists": False}}
    if cur is None:
        raise LookupError(f"{m.name} is not a group of {domain}")
    if is_system(str(cur["cn"])):   # the stored spelling, should it differ from the request's
        raise LookupError(f"{cur['cn']} is a system group")
    members = sorted(cur.get("members") or [])
    info = {"group": {"deployment": d.slug, "name": cur["cn"], "members_now": len(members)}}
    if action == "directory.group.update":
        _need_runbook(db, node)
        if m.new_name and m.new_name.lower() != str(cur["cn"]).lower() and _find(res, m.new_name) is not None:
            raise LookupError(f"a group named {m.new_name} already exists in {domain}")
    elif action == "directory.group.delete":
        _need_runbook(db, node)
        info["warning"] = (f"{len(members)} member(s) leave the group; files and folders shared with the group are no longer shared with them. "
                           "The people themselves and their own files are not changed.")
    elif action == "directory.group.set_members":
        people = {p.get("uid") for p in res.get("people", [])}
        unknown = [u for u in m.add if u not in people]
        if unknown:
            raise LookupError("not a person in this directory: " + ", ".join(unknown))
        info["group"]["adding"], info["group"]["removing"] = list(m.add), [u for u in m.remove if u in members]
    elif action == "directory.group.set_mail":
        info["group"]["mail"] = _mail_check(rt, db, d, domain, cur, m, members)
    return info


def _mail_check(rt, db, d, domain: str, cur: dict, m, members: list[str]) -> dict:
    """The address rules, live: the mail server can take group addresses, the address is free (people, aliases, shared and kept mailboxes,
    other groups) and something changes. Raises LookupError. Returns what the approvers see."""
    from . import mailadmin
    _d, node, _dom = _mail_node(db, d.slug)
    have = stored_lists(db, d.id).get(str(cur["cn"]).lower())
    before = f"{have['local']}@{domain}" if have else None
    if m.address is None:
        if have is None:
            raise LookupError(f"{cur['cn']} has no mail address")
        return {"before": before, "after": None}
    addr = f"{m.address}@{domain}"
    if m.senders == "organisation" and SENDERS_RUNBOOK not in accounts.node_caps(db, node):
        raise LookupError(f"the mail server cannot keep a group address to the organisation: needs {SENDERS_NEEDED}; "
                          "update the node agent or choose senders: anyone")
    if m.senders == "members" and MEMBERS_RUNBOOK not in accounts.node_caps(db, node):
        raise LookupError(f"the mail server cannot keep a group address to its members: needs {MEMBERS_NEEDED}; "
                          "update the node agent or choose another setting")
    if before == addr:
        if senders_of(have) == m.senders:
            raise LookupError(f"{addr} is already the address of {cur['cn']}")
        return {"before": before, "after": addr, "senders_before": senders_of(have), "senders": m.senders}
    st = mailadmin.mail_state(rt, db, d.slug)
    if not st["complete"]:
        raise LookupError("the directory or the mailbox list is too long to be read completely here: an address cannot be checked safely")
    who = mailadmin.address_owner(st, addr) or group_address_owner(db, d.slug, addr)
    if who:
        raise LookupError(f"{addr} is already in use: it is {who}")
    active = [u for u in members if (st["_boxes"].get(f"{u}@{domain}") or {}).get("state") == "active"]
    return {"before": before, "after": addr, "senders": m.senders, "delivers_to": len(active),
            "members_without_mailbox": len(members) - len(active)}


# ---------------------------------------------------------------- executors
def _exec_target(rt, db, m):
    """Execution time: the group is checked again live (TOCTOU) before anything is sent."""
    from ..gateway import GatewayError
    d, node, domain, res = _directory(rt, db, m.deployment)
    return d, node, domain, res, GatewayError


def _audit(db, kind: str, d, plan_row, details: dict) -> None:
    """Always the LAST step of an executor: audit.append takes the chain's advisory lock in the job's transaction until it commits, and every
    agent call (agentcall.execute) appends its own event in a separate transaction, so an agent call after this would wait on the job forever
    (found live 2026-12-07: directory.group.set_members stalled the worker)."""
    audit.append(db, kind, actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "plan_id": str(plan_row.id), **details})


def exec_create(rt, db, m: GroupCreate, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    d, node, domain, res, Err = _exec_target(rt, db, m)
    if _find(res, m.name) is not None:
        raise Err(f"a group named {m.name} exists now; nothing was changed")
    params = {"domain": domain, "op": "create", "cn": m.name, **({"description": m.description} if m.description else {})}
    out = _run(rt, node, GROUP_RUNBOOK, params)
    _audit(db, "deployment.group_created", d, plan_row, {"group": m.name, "description": m.description or ""})
    return {"deployment": d.slug, "group": m.name, "created": bool(out.get("created", True))}


def _existing(res, m, Err) -> dict:
    cur = _find(res, m.name)
    if cur is None:
        raise Err(f"{m.name} is no longer a group of this directory; nothing was changed")
    if is_system(str(cur["cn"])):
        raise Err(f"{cur['cn']} is a system group; nothing was changed")
    return cur


def exec_update(rt, db, m: GroupUpdate, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    d, node, domain, res, Err = _exec_target(rt, db, m)
    cur = _existing(res, m, Err)
    params = {"domain": domain, "op": "update", "cn": cur["cn"]}
    if m.new_name and m.new_name != cur["cn"]:
        params["new_cn"] = m.new_name
    if m.description is not None:
        params["description"] = m.description
    out = _run(rt, node, GROUP_RUNBOOK, params)
    lists = stored_lists(db, d.id)
    if "new_cn" in params and str(cur["cn"]).lower() in lists:   # the address (and who may write to it) follows the group to its new name
        v = lists.pop(str(cur["cn"]).lower())
        lists[params["new_cn"].lower()] = {**v, "cn": params["new_cn"]}
        _store_lists(db, d.id, lists)
    synced = _with_lists(rt, db, d, "new_cn" in params)   # agent calls BEFORE the audit append (see _audit)
    _audit(db, "deployment.group_updated", d, plan_row, {"group": cur["cn"], "new_name": params.get("new_cn"), "description": m.description})
    return {"deployment": d.slug, "group": out.get("cn", cur["cn"]), "renamed_from": out.get("renamed_from"), **synced}


def _with_lists(rt, db, d, changed: bool) -> dict:
    """The result part of a resync (see _resync); empty when nothing was sent."""
    r = _resync(rt, db, d.slug, d.id) if changed else None
    return {} if r is None else {"mail_lists": r}


def exec_delete(rt, db, m: GroupDelete, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    d, node, domain, res, Err = _exec_target(rt, db, m)
    cur = _find(res, m.name)
    if cur is None:
        _audit(db, "deployment.group_deleted", d, plan_row, {"group": m.name, "deleted": False, "members": 0})
        return {"deployment": d.slug, "group": m.name, "deleted": False}
    cur = _existing(res, m, Err)
    out = _run(rt, node, GROUP_RUNBOOK, {"domain": domain, "op": "delete", "cn": cur["cn"]})
    lists = stored_lists(db, d.id)
    had = lists.pop(str(cur["cn"]).lower(), None)
    if had:
        _store_lists(db, d.id, lists)
    synced = _with_lists_after_delete(rt, db, d, had)   # agent calls BEFORE the audit append (see _audit)
    _audit(db, "deployment.group_deleted", d, plan_row, {"group": cur["cn"], "deleted": bool(out.get("deleted", True)),
                                                          "members": len(cur.get("members") or []),
                                                          **({"mail_address_freed": f"{had['local']}@{domain}"} if had else {})})
    return {"deployment": d.slug, "group": cur["cn"], "deleted": bool(out.get("deleted", True)), **synced}


def _with_lists_after_delete(rt, db, d, had) -> dict:
    """A deleted group's address leaves the table: the remaining set is sent (an empty set too, so the old address stops working)."""
    if not had:
        return {}
    try:
        return {"mail_lists": sync_lists(rt, db, d.slug)}
    except Exception as e:  # noqa: BLE001  - reported, not raised (the group is already deleted)
        return {"mail_lists": {"error": f"the group mail addresses were not updated on the mail server: {str(e)[:300]}"}}


def exec_members(rt, db, m: GroupMembers, plan_row, known: list[str]) -> dict:
    """One cfg.ldap_groups call per person whose membership changes (the same closed runbook People uses; agent >= 0.8.0)."""
    from ..gateway import _run
    d, node, domain, res, Err = _exec_target(rt, db, m)
    cur = _existing(res, m, Err)
    people = {p.get("uid") for p in res.get("people", [])}
    unknown = [u for u in m.add if u not in people]
    if unknown:
        raise Err("not a person in this directory any more: " + ", ".join(unknown) + "; nothing was changed")
    members = set(cur.get("members") or [])
    added, removed = [], []
    for u in m.add:
        if u not in members:
            _run(rt, node, "cfg.ldap_groups", {"domain": domain, "uid": u, "add": [cur["cn"]], "remove": []})
            added.append(u)
    for u in m.remove:
        if u in members:
            _run(rt, node, "cfg.ldap_groups", {"domain": domain, "uid": u, "add": [], "remove": [cur["cn"]]})
            removed.append(u)
    has_addr = str(cur["cn"]).lower() in stored_lists(db, d.id)
    synced = _with_lists(rt, db, d, has_addr and bool(added or removed))   # agent calls BEFORE the audit append (see _audit)
    _audit(db, "deployment.group_members_changed", d, plan_row, {"group": cur["cn"], "added": added, "removed": removed})
    return {"deployment": d.slug, "group": cur["cn"], "added": added, "removed": removed, **synced}


def exec_set_mail(rt, db, m: GroupMail, plan_row, known: list[str]) -> dict:
    """Checked again live (the address may have been taken since the plan), stored, then the whole set is sent. A failed send raises: the
    stored value is rolled back with the job's transaction, so the console never shows an address the mail server does not know."""
    d, node, domain, res, Err = _exec_target(rt, db, m)
    cur = _existing(res, m, Err)
    try:
        info = _mail_check(rt, db, d, domain, cur, m, sorted(cur.get("members") or []))
    except LookupError as e:
        raise Err(f"{e}; nothing was changed") from None
    lists = stored_lists(db, d.id)
    if m.address is None:
        lists.pop(str(cur["cn"]).lower(), None)
    else:
        lists[str(cur["cn"]).lower()] = {"cn": cur["cn"], "local": m.address, "senders": m.senders}
    _store_lists(db, d.id, lists)
    try:
        sent = sync_lists(rt, db, d.slug, res)
    except LookupError as e:   # the agent lost the runbook since the plan: the stored value rolls back with the job
        raise Err(f"{e}; nothing was changed") from None
    senders = None if m.address is None else m.senders
    _audit(db, "deployment.group_mail_changed", d, plan_row, {"group": cur["cn"], "before": info["before"], "after": info["after"],
                                                               "senders": senders})
    return {"deployment": d.slug, "group": cur["cn"], "mail": info["after"], "senders": senders, "mail_lists": sent}


MODELS = {"directory.group.create": GroupCreate, "directory.group.update": GroupUpdate, "directory.group.delete": GroupDelete,
          "directory.group.set_members": GroupMembers, "directory.group.set_mail": GroupMail}
SPECS = {a: {"model": mdl, "risk": "high" if a == "directory.group.delete" else "normal", "secrets": (), "admin_only": True}
         for a, mdl in MODELS.items()}


def _pre(action: str):
    def pre(db, rt, p):
        from ..actions import PlanError
        try:
            return precheck(db, rt, action, p)
        except LookupError as e:
            raise PlanError(409, str(e)) from None
    return pre


PRECHECK = {a: _pre(a) for a in MODELS}
EXECUTORS = {"directory.group.create": exec_create, "directory.group.update": exec_update, "directory.group.delete": exec_delete,
             "directory.group.set_members": exec_members, "directory.group.set_mail": exec_set_mail}
