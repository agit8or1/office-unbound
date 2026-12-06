"""Groups of a deployment the ICS created (roadmap P4.2): LDAP groups in the deployment's own directory that people can be put in ("Sales").

OpenCloud (Files) reads every groupOfNames under ou=groups (catalog templates/files/opencloud.env OC_LDAP_GROUP_*), so a group can be picked
when sharing a file or folder. Mail delivery to a group (a distribution-list address) is NOT offered: the groupware (gromox) reads people
from the directory only for sign-in and mailbox lookup (ldap_adaptor.cfg, ldap_user_filter = people); its mailing lists live in its own
database, and no closed runbook manages them yet.

Typed actions (actions.py), every one admin only, scoped to the deployment's tenant like directory.account.* (tenancy/resolve.py REFS):
  directory.group.create       {deployment, name, description?}                normal
  directory.group.update       {deployment, name, new_name?, description?}     normal  (rename keeps the entry: shares and members stay)
  directory.group.delete       {deployment, name}                              high    (members lose what was shared with the group)
  directory.group.set_members  {deployment, name, add: [uid], remove: [uid]}   normal
System groups (accounts.GROUPS / USER_GROUPS / NEVER_GROUPS, configure.LDAP_GROUPS) and every name the sign-in service or OpenCloud may give
a meaning to (every group is also a Keycloak realm role: realm.json role-ldap-mapper) are refused when the plan is made, again when it
runs, and on the node (cfgspec.reserved_group): they can never be created, renamed to, edited, deleted or have their members changed here.
Read: GET /deployments/{slug}/groups (deploy/api.py)."""
from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .. import audit
from . import accounts, configure

GROUP_NAME = r"^[A-Za-z][A-Za-z0-9-]{0,30}[A-Za-z0-9]$"            # = the agent's cfgspec.GROUP_RE
DESCRIPTION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,&()'/+-]{0,99}$")  # = cfgspec.GROUP_DESC_RE
SYSTEM = frozenset(g.lower() for g in (*accounts.GROUPS, *accounts.USER_GROUPS, *accounts.NEVER_GROUPS, *configure.LDAP_GROUPS))
RESERVED_PREFIXES = ("opencloud", "org-", "mail-", "ou-", "default-roles", "offline", "uma", "admin", "realm", "svc-")   # = cfgspec
MAX_CHANGES = 50
GROUP_RUNBOOK = "cfg.ldap_group"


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
    return {"deployment": d.slug, "domain": domain, "groups": groups,
            "people": [{"username": u, "name": n} for u, n in sorted(names.items())], "truncated": bool(res.get("truncated")),
            "can_manage": GROUP_RUNBOOK in caps, "manage_unavailable_reason": None if GROUP_RUNBOOK in caps else
            f"creating, renaming and deleting groups needs {accounts.GROUP_NEEDED}",
            "mail_distribution": False}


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
    return info


# ---------------------------------------------------------------- executors
def _exec_target(rt, db, m):
    """Execution time: the group is checked again live (TOCTOU) before anything is sent."""
    from ..gateway import GatewayError
    d, node, domain, res = _directory(rt, db, m.deployment)
    return d, node, domain, res, GatewayError


def _audit(db, kind: str, d, plan_row, details: dict) -> None:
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
    _audit(db, "deployment.group_updated", d, plan_row, {"group": cur["cn"], "new_name": params.get("new_cn"), "description": m.description})
    return {"deployment": d.slug, "group": out.get("cn", cur["cn"]), "renamed_from": out.get("renamed_from")}


def exec_delete(rt, db, m: GroupDelete, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    d, node, domain, res, Err = _exec_target(rt, db, m)
    cur = _find(res, m.name)
    if cur is None:
        _audit(db, "deployment.group_deleted", d, plan_row, {"group": m.name, "deleted": False, "members": 0})
        return {"deployment": d.slug, "group": m.name, "deleted": False}
    cur = _existing(res, m, Err)
    out = _run(rt, node, GROUP_RUNBOOK, {"domain": domain, "op": "delete", "cn": cur["cn"]})
    _audit(db, "deployment.group_deleted", d, plan_row, {"group": cur["cn"], "deleted": bool(out.get("deleted", True)),
                                                          "members": len(cur.get("members") or [])})
    return {"deployment": d.slug, "group": cur["cn"], "deleted": bool(out.get("deleted", True))}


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
    _audit(db, "deployment.group_members_changed", d, plan_row, {"group": cur["cn"], "added": added, "removed": removed})
    return {"deployment": d.slug, "group": cur["cn"], "added": added, "removed": removed}


MODELS = {"directory.group.create": GroupCreate, "directory.group.update": GroupUpdate, "directory.group.delete": GroupDelete,
          "directory.group.set_members": GroupMembers}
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
             "directory.group.set_members": exec_members}
