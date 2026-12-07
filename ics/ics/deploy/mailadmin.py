"""Mailbox and file-storage administration of a DEPLOYMENT (roadmap P4.2): the deployment equivalents of the lab stack's ics/mailadmin.py.

  directory.account.set_aliases       a person's alternative addresses (replace semantics; only the deployment's own mail domain; unique across
                                      the deployment: never a person's, a shared mailbox's, a kept or retired mailbox's address or another alias)
  directory.shared_mailbox.create     a mailbox nobody signs in to (gromox address_status 4); people get rights to it
  directory.shared_mailbox.delete     HIGH risk: every right and alias is removed and the mailbox is retired like a kept one: its content is
                                      moved aside on the mail server and kept, never erased
  directory.shared_mailbox.grant      full access / send as / send on behalf for one person
  directory.shared_mailbox.revoke
  directory.account.set_mail_quota    one size limit for a person's mailbox (warning, send and receive limit; none = unlimited)
  directory.account.set_storage_quota a person's OpenCloud personal drive size (none = unlimited)

Every change is a typed action (plan -> approval -> job -> audit), admin only, scoped to the deployment's tenant like the other directory.*
actions (tenancy/resolve.REFS). The node side is gwmbxspec/gwmbx in the agent (cfg root helper; the mail steps run as the gromox user through
the lab-proven mbxhelper). The ICS keeps no copy: everything is read live from the groupware and files VMs (GET .../mail and .../storage),
checked when the plan is made AND again when the job runs (an address taken between plan and execution is refused, nothing changed)."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .. import audit
from . import accounts, appaccess, configure

# TODO(P4.2 integration): the controller sets the real agent version and catalog pin of the release that ships gwmbx (cfg.gw_* / cfg.oc_quota)
MAILADMIN_NEEDED = "node agent 0.10.17 (catalog pin 0.10.17-ou36); update the deployment's node agent"
SLUG, UID = accounts.SLUG, accounts.UID
KINDS = ("full_access", "send_as", "send_on_behalf")
KIND_LABELS = {"full_access": "open and manage the mailbox", "send_as": "send as the mailbox", "send_on_behalf": "send on behalf of the mailbox"}
MAX_ALIASES = 20
MAX_MAIL_MB = 1_900_000            # gromox stores the limits as int32 KiB (mbxspec.MAX_KB)
MAX_FILES_MB = 10_000_000          # 10 TB (= gwmbxspec.MAX_QUOTA_BYTES)
ALIAS_LOCAL = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")        # no "+": that is how retired mailboxes are renamed (lchelper.gw_retire)
DOMAIN = re.compile(r"^(?=.{4,200}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
DISPLAY = re.compile(r"^[^\x00-\x1f\x7f<>]{1,100}$")
ACTIONS = ("directory.account.set_aliases", "directory.shared_mailbox.create", "directory.shared_mailbox.delete", "directory.shared_mailbox.grant",
           "directory.shared_mailbox.revoke", "directory.account.set_mail_quota", "directory.account.set_storage_quota")


def _person(v: str) -> str:
    return accounts._not_protected(v)


# ---------------------------------------------------------------- models
class AliasesSet(BaseModel):
    """The person's complete list of alternative addresses after the change (an empty list removes them all)."""
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)
    aliases: list[str] = Field(default_factory=list, max_length=MAX_ALIASES)

    _u = field_validator("username")(lambda cls, v: _person(v))

    @field_validator("aliases")
    @classmethod
    def _aliases(cls, v: list[str]) -> list[str]:
        out = set()
        for a in v:
            a = str(a).strip().lower()
            local, at, dom = a.partition("@")
            if not at or not ALIAS_LOCAL.fullmatch(local) or not DOMAIN.fullmatch(dom):
                raise ValueError(f"{a or '(empty)'} is not a valid e-mail address (letters, digits, . _ - before the @)")
            out.add(a)
        return sorted(out)


class _Shared(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    name: str = Field(pattern=UID, description="the part before the @ of the shared mailbox's address")

    _n = field_validator("name")(lambda cls, v: _person(v))


class SharedCreate(_Shared):
    display_name: str = Field(min_length=1, max_length=100)

    @field_validator("display_name")
    @classmethod
    def _dn(cls, v: str) -> str:
        if v != v.strip() or not DISPLAY.fullmatch(v):
            raise ValueError("a name of 1 to 100 characters, without < > and without spaces at either end")
        return v


class SharedDelete(_Shared):
    pass


class SharedAccess(_Shared):
    username: str = Field(pattern=UID, description="the person who gets (or loses) the right")
    kind: Literal["full_access", "send_as", "send_on_behalf"]

    _u = field_validator("username")(lambda cls, v: _person(v))

    @model_validator(mode="after")
    def _self(self):
        if self.name == self.username:
            raise ValueError("a mailbox cannot be given rights to itself")
        return self


class MailQuota(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)
    limit_mb: int | None = Field(ge=1, le=MAX_MAIL_MB, description="mailbox size limit in MB; null = unlimited")

    _u = field_validator("username")(lambda cls, v: _person(v))

    def kb(self) -> dict:
        v = None if self.limit_mb is None else self.limit_mb * 1024
        return {"send_kb": v, "receive_kb": v, "storage_kb": v}


class StorageQuota(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)
    quota_mb: int | None = Field(ge=1, le=MAX_FILES_MB, description="personal drive size limit in MB; null = unlimited")

    _u = field_validator("username")(lambda cls, v: _person(v))


MODELS = {"directory.account.set_aliases": AliasesSet, "directory.shared_mailbox.create": SharedCreate,
          "directory.shared_mailbox.delete": SharedDelete, "directory.shared_mailbox.grant": SharedAccess,
          "directory.shared_mailbox.revoke": SharedAccess, "directory.account.set_mail_quota": MailQuota,
          "directory.account.set_storage_quota": StorageQuota}
# risk tiers: deleting a shared mailbox is high (its address and content leave every app), the rest normal; admin only like directory.mailbox.retire
SPECS = {a: {"model": m, "risk": "high" if a == "directory.shared_mailbox.delete" else "normal", "secrets": (), "admin_only": True}
         for a, m in MODELS.items()}


# ---------------------------------------------------------------- live state
def _gw(db, slug: str, runbook: str):
    return accounts._gw_node(db, slug, runbook, "administer mailboxes", MAILADMIN_NEEDED)


def mail_state(rt, db, slug: str) -> dict:
    """The groupware VM's view (cfg.gw_mbx_state) joined with the directory: who has which aliases and mailbox size, the shared mailboxes with
    their rights. READ-ONLY. Raises LookupError / GatewayError / AgentError when it cannot be read (the API shows that as unavailable)."""
    from ..gateway import _run
    d, node, domain = _gw(db, slug, "cfg.gw_mbx_state")
    st = _run(rt, node, "cfg.gw_mbx_state", {"domain": domain})
    ppl = accounts.live_people(rt, db, slug)
    people = {p.get("username"): p for p in ppl.get("people", []) if p.get("username")}
    boxes = {b.get("mail"): b for b in st.get("mailboxes", []) if isinstance(b, dict)}
    aliases = st.get("aliases") or {}
    out_people = []
    for u, p in sorted(people.items()):
        mail = f"{u}@{domain}"
        b = boxes.get(mail) or {}
        q = b.get("quota") or None
        out_people.append({"username": u, "email": mail, "name": p.get("name"), "system": u == accounts.PROTECTED,
                           "mailbox": b.get("state") == "active", "aliases": sorted(aliases.get(mail, [])),
                           "mail_quota": None if not q else {"limit_kb": q.get("storage_kb"), "used_bytes": q.get("used_bytes")}})

    def who(addrs):
        return sorted(a.split("@", 1)[0] for a in (addrs or []) if a.endswith("@" + domain))
    shared = []
    for mail, b in sorted(boxes.items()):
        if b.get("state") != "shared":
            continue
        m = b.get("members") or {}
        shared.append({"name": mail.split("@", 1)[0], "mail": mail, "display_name": b.get("display_name") or mail.split("@", 1)[0],
                       "members": {k: who(m.get(k)) for k in KINDS}, "members_readable": b.get("members") is not None,
                       "used_bytes": (b.get("quota") or {}).get("used_bytes")})
    return {"deployment": d.slug, "domain": domain, "people": out_people, "shared": shared,
            "complete": not (st.get("truncated") or ppl.get("truncated")), "_boxes": boxes, "_aliases": aliases, "_people": people}


def public(state: dict) -> dict:
    return {k: v for k, v in state.items() if not k.startswith("_")}


def address_owner(state: dict, addr: str) -> str | None:
    """Who uses `addr` in this deployment, in plain words, or None when it is free. A kept mailbox (a deleted person's) and a retired one keep
    their address reserved here: an alias or shared mailbox never takes it over."""
    local = addr.split("@", 1)[0]
    domain = state["domain"]
    if addr.endswith("@" + domain) and local in state["_people"]:
        return f"the address of the person {local}"
    for mail, b in state["_boxes"].items():
        if mail == addr:
            # no person has the address (checked above): any other mailbox with it is a deleted person's kept one
            return "a shared mailbox" if b.get("state") == "shared" else "a kept mailbox of a deleted person"
        if b.get("state") == "retired" and mail.split("+retired-", 1)[0] + "@" + mail.rsplit("@", 1)[-1] == addr:
            return "the address of a retired mailbox"
    for main, al in state["_aliases"].items():
        if addr in (al or []):
            return f"an alternative address of {main.split('@', 1)[0]}"
    return None


def _group_owner(db, slug: str, addr: str) -> str | None:
    from . import groups   # lazy: groups uses this module for its own address check
    return groups.group_address_owner(db, slug, addr)


def _needs_mailbox(state: dict, username: str) -> None:
    if username not in state["_people"]:
        raise LookupError(f"{username} is not a person in this deployment's directory")
    b = state["_boxes"].get(f"{username}@{state['domain']}") or {}
    if b.get("state") != "active":
        raise LookupError(f"{username} has no mailbox yet (save the person once in People to create it)")


def _shared_box(state: dict, name: str) -> dict:
    b = state["_boxes"].get(f"{name}@{state['domain']}") or {}
    if b.get("state") != "shared":
        raise LookupError(f"{name}@{state['domain']} is not a shared mailbox")
    return b


def check(rt, db, action: str, m, state: dict | None = None) -> tuple[dict, dict]:
    """The rules, against the LIVE state: (state, what the approvers see). Raises LookupError (409) or ValueError (422)."""
    if action == "directory.account.set_storage_quota":
        ppl = accounts.live_people(rt, db, m.deployment)
        if not any(p.get("username") == m.username for p in ppl.get("people", [])):
            raise LookupError(f"{m.username} is not a person in this deployment's directory")
        return {}, {"storage_limit": "unlimited" if m.quota_mb is None else f"{m.quota_mb} MB"}
    st = state or mail_state(rt, db, m.deployment)
    if not st["complete"] and action in ("directory.account.set_aliases", "directory.shared_mailbox.create"):
        raise LookupError("the directory or the mailbox list is too long to be read completely here: an address cannot be checked safely")
    dom = st["domain"]
    if action == "directory.account.set_aliases":
        _needs_mailbox(st, m.username)
        mail = f"{m.username}@{dom}"
        have = set(st["_aliases"].get(mail, []))
        for a in m.aliases:
            if a.rsplit("@", 1)[1] != dom:
                raise ValueError(f"{a}: an alternative address must end with @{dom} (the deployment's mail domain)")
            if a == mail:
                raise ValueError(f"{a} is already {m.username}'s own address")
        for a in sorted(set(m.aliases) - have):
            who = address_owner(st, a) or _group_owner(db, m.deployment, a)
            if who:
                raise LookupError(f"{a} is already in use: it is {who}")
        return st, {"mail": mail, "aliases_before": sorted(have), "aliases_after": m.aliases}
    if action == "directory.shared_mailbox.create":
        addr = f"{m.name}@{dom}"
        who = address_owner(st, addr) or _group_owner(db, m.deployment, addr)
        if who:
            raise LookupError(f"{addr} is already in use: it is {who}")
        return st, {"mail": addr}
    if action == "directory.shared_mailbox.delete":
        b = _shared_box(st, m.name)
        return st, {"mail": b["mail"], "warning": ("Nothing is erased: everyone loses access, the content is moved aside on the mail server and "
                                                   "kept, but no app can open it any more. The address is then free.")}
    if action in ("directory.shared_mailbox.grant", "directory.shared_mailbox.revoke"):
        b = _shared_box(st, m.name)
        has = m.username in next((s["members"].get(m.kind, []) for s in st.get("shared", []) if s["name"] == m.name), [])
        if action == "directory.shared_mailbox.grant":
            _needs_mailbox(st, m.username)
            if has:
                raise LookupError(f"{m.username} already may {KIND_LABELS[m.kind]}")
        elif not has:
            raise LookupError(f"{m.username} does not have that right")
        return st, {"mail": b["mail"], "right": KIND_LABELS[m.kind]}
    if action == "directory.account.set_mail_quota":
        _needs_mailbox(st, m.username)
        return st, {"mail": f"{m.username}@{dom}", "mailbox_limit": "unlimited" if m.limit_mb is None else f"{m.limit_mb} MB"}
    raise ValueError("unknown action")


def _pre(action: str):
    def pre(db, rt, p):
        from ..actions import PlanError
        from ..agentclient import AgentError
        from ..gateway import GatewayError
        try:
            _st, info = check(rt, db, action, p)
            return info
        except LookupError as e:
            raise PlanError(409, str(e)) from None
        except ValueError as e:
            raise PlanError(422, str(e)) from None
        except (GatewayError, AgentError) as e:
            raise PlanError(409, str(e)[:400]) from None
    return pre


PRECHECK = {a: _pre(a) for a in ACTIONS}


def taken_for_person(rt, db, slug: str, username: str) -> str | None:
    """directory.account.set guard: a NEW person must not take the address of a shared mailbox or someone's alternative address (postfix would
    deliver their mail to the alias owner). None when free, or when the groupware VM has no such runbook yet (then none of these can exist)."""
    from ..gateway import _run
    grp = _group_owner(db, slug, f"{username}@{accounts._target(db, slug)[3]}")
    if grp:
        return grp
    try:
        _d, node, domain = _gw(db, slug, "cfg.gw_mbx_state")
    except LookupError:
        return None
    st = _run(rt, node, "cfg.gw_mbx_state", {"domain": domain})
    addr = f"{username}@{domain}"
    if any(b.get("mail") == addr and b.get("state") == "shared" for b in st.get("mailboxes", []) if isinstance(b, dict)):
        return "a shared mailbox"
    owner = next((m for m, al in (st.get("aliases") or {}).items() if addr in (al or [])), None)
    return f"an alternative address of {owner.split('@', 1)[0]}" if owner else None


# ---------------------------------------------------------------- executors
def _again(rt, db, action: str, m) -> dict:
    """Execution time (TOCTOU): the same rules against the state now; anything taken or removed since the plan refuses the job."""
    from ..gateway import GatewayError
    try:
        st, _ = check(rt, db, action, m)
        return st
    except (LookupError, ValueError) as e:
        raise GatewayError(f"{e}; nothing was changed: plan it again") from None


def _audit(db, event: str, d_id: str, slug: str, plan_row, **details) -> None:
    audit.append(db, event, actor_name="worker", resource="deployment", resource_id=str(d_id),
                 details={"deployment": slug, **details, "plan_id": str(plan_row.id)})


def exec_set_aliases(rt, db, m: AliasesSet, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    st = _again(rt, db, "directory.account.set_aliases", m)
    d, node, domain = _gw(db, m.deployment, "cfg.gw_aliases")
    before = sorted(st["_aliases"].get(f"{m.username}@{domain}", []))
    res = _run(rt, node, "cfg.gw_aliases", {"domain": domain, "user": m.username, "aliases": list(m.aliases)})
    _audit(db, "deployment.aliases_set", d.id, d.slug, plan_row, username=m.username, before=before, after=res.get("aliases"),
           postfix_map_updated=bool(res.get("postfix_map_updated")))
    return {"deployment": d.slug, "username": m.username, "aliases": res.get("aliases", [])}


def exec_shared_create(rt, db, m: SharedCreate, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    _again(rt, db, "directory.shared_mailbox.create", m)
    d, node, domain = _gw(db, m.deployment, "cfg.gw_shared_create")
    res = _run(rt, node, "cfg.gw_shared_create", {"domain": domain, "name": m.name, "display_name": m.display_name})
    _audit(db, "deployment.shared_mailbox_created", d.id, d.slug, plan_row, name=m.name, mail=res.get("mail"), display_name=m.display_name)
    return {"deployment": d.slug, "name": m.name, "mail": res.get("mail")}


def exec_shared_delete(rt, db, m: SharedDelete, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    _again(rt, db, "directory.shared_mailbox.delete", m)
    d, node, domain = _gw(db, m.deployment, "cfg.gw_shared_delete")
    res = _run(rt, node, "cfg.gw_shared_delete", {"domain": domain, "name": m.name})
    _audit(db, "deployment.shared_mailbox_deleted", d.id, d.slug, plan_row, name=m.name, mail=res.get("mail"), deleted=bool(res.get("deleted")),
           kept_as=res.get("kept_as"), store=res.get("store"), data_retained=True)
    return {"deployment": d.slug, "name": m.name, **{k: res.get(k) for k in ("mail", "deleted", "kept_as", "store", "note")}}


def _exec_access(rt, db, m: SharedAccess, plan_row, grant: bool) -> dict:
    from ..gateway import _run
    _again(rt, db, "directory.shared_mailbox.grant" if grant else "directory.shared_mailbox.revoke", m)
    d, node, domain = _gw(db, m.deployment, "cfg.gw_shared_access")
    res = _run(rt, node, "cfg.gw_shared_access", {"domain": domain, "name": m.name, "user": m.username, "kind": m.kind, "grant": grant})
    _audit(db, "deployment.shared_mailbox_granted" if grant else "deployment.shared_mailbox_revoked", d.id, d.slug, plan_row,
           name=m.name, username=m.username, kind=m.kind)
    return {"deployment": d.slug, "name": m.name, "username": m.username, "kind": m.kind, "granted": grant, "members": res.get("members")}


def exec_shared_grant(rt, db, m, plan_row, known):
    return _exec_access(rt, db, m, plan_row, True)


def exec_shared_revoke(rt, db, m, plan_row, known):
    return _exec_access(rt, db, m, plan_row, False)


def exec_set_mail_quota(rt, db, m: MailQuota, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    _again(rt, db, "directory.account.set_mail_quota", m)
    d, node, domain = _gw(db, m.deployment, "cfg.gw_quota")
    res = _run(rt, node, "cfg.gw_quota", {"domain": domain, "user": m.username, **m.kb()})
    _audit(db, "deployment.mail_quota_set", d.id, d.slug, plan_row, username=m.username, limit_mb=m.limit_mb, **m.kb())
    return {"deployment": d.slug, "username": m.username, "limit_mb": m.limit_mb, "used_bytes": res.get("used_bytes")}


# ---------------------------------------------------------------- file storage (OpenCloud personal drive, files VM)
def _files(rt, db, slug: str, known: list[str] | None = None):
    """(deployment, files node, cfg.oc_quota base params). The deployment administrator's password travels only inside the signed request
    (cfg family: spooled 0600, redacted in the audit, scrubbed from results)."""
    from ..gateway import GatewayError, _edge_node
    d, plan, _node, _domain = accounts._target(db, slug)
    vm = configure.vm_of(plan, "files", None)
    if vm is None:
        raise LookupError("this deployment has no files (OpenCloud) VM")
    node = _edge_node(db, d, vm)
    if not node:
        raise GatewayError(f"the files VM {vm} has no enrolled agent")
    if "cfg.oc_quota" not in accounts.node_caps(db, node):
        raise LookupError(f"the files VM's agent cannot set storage sizes: needs {MAILADMIN_NEEDED}")
    pw = appaccess.admin_password(rt, db, d)
    if pw is None:
        raise LookupError("the deployment administrator's password is not stored: file storage sizes cannot be read or set")
    if known is not None:
        known.append(pw)
    return d, node, {"files_host": configure.fq(plan, None, "cloud"), "auth_host": configure.fq(plan, None, "auth"), "realm": configure.REALM,
                     "username": appaccess.ADMIN_UID, "admin_password": pw}


def storage(rt, db, slug: str) -> dict:
    """READ-ONLY: every personal drive's size limit and usage (cfg.oc_quota without a change)."""
    from ..gateway import _run
    d, node, base = _files(rt, db, slug)
    res = _run(rt, node, "cfg.oc_quota", {**base, "set": None})
    return {"deployment": d.slug, "drives": [{"username": x.get("uid"), "limit_bytes": x.get("total") or None, "used_bytes": x.get("used")}
                                             for x in res.get("drives", []) if isinstance(x, dict)]}


def exec_set_storage_quota(rt, db, m: StorageQuota, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    _again(rt, db, "directory.account.set_storage_quota", m)
    d, node, base = _files(rt, db, m.deployment, known)
    total = (m.quota_mb or 0) * 1024 * 1024
    res = _run(rt, node, "cfg.oc_quota", {**base, "set": {"uid": m.username, "quota_bytes": total}})
    _audit(db, "deployment.storage_quota_set", d.id, d.slug, plan_row, username=m.username, quota_mb=m.quota_mb, total_bytes=total)
    return {"deployment": d.slug, "username": m.username, "quota_mb": m.quota_mb, "set": res.get("set")}


EXECUTORS = {"directory.account.set_aliases": exec_set_aliases, "directory.shared_mailbox.create": exec_shared_create,
             "directory.shared_mailbox.delete": exec_shared_delete, "directory.shared_mailbox.grant": exec_shared_grant,
             "directory.shared_mailbox.revoke": exec_shared_revoke, "directory.account.set_mail_quota": exec_set_mail_quota,
             "directory.account.set_storage_quota": exec_set_storage_quota}


# ---------------------------------------------------------------- read endpoints (console)
def register_routes(app, rt) -> None:
    from fastapi import Depends
    from sqlalchemy.orm import Session
    from ..agentclient import AgentError
    from ..auth import User, get_db, require
    from ..gateway import GatewayError
    from fastapi import HTTPException
    from sqlalchemy import text
    from ..tenancy import scope as tscope
    from .api import API

    def deployment_in_scope(db, slug: str):
        # the same operator <-> customer scope as every deployment read (deploy/api.py _get): out of scope = 404
        d = db.execute(text(f"SELECT * FROM deployments WHERE slug = :s AND {tscope.endpoint_clause(db)}"), {"s": slug}).first()
        if d is None:
            raise HTTPException(404, "deployment not found")
        return d

    @app.get(f"{API}/deployments/{{slug}}/mail")
    def deployment_mail(slug: str, user: User = Depends(require("admin")), db: Session = Depends(get_db)):
        """READ-ONLY: per person their alternative addresses and mailbox size, and the shared mailboxes with who may do what, read live on the
        groupware VM (cfg.gw_mbx_state). Changes are the approval-gated directory.account.set_aliases / set_mail_quota and
        directory.shared_mailbox.* actions."""
        d = deployment_in_scope(db, slug)   # scope first: an out-of-scope deployment is a 404
        try:
            return {"available": True, "reason": None, **public(mail_state(rt, db, d.slug))}
        except (GatewayError, AgentError, LookupError) as e:
            return {"available": False, "reason": f"The mailboxes could not be read: {e}", "deployment": d.slug, "domain": None,
                    "people": [], "shared": [], "complete": False}

    @app.get(f"{API}/deployments/{{slug}}/storage")
    def deployment_storage(slug: str, user: User = Depends(require("admin")), db: Session = Depends(get_db)):
        """READ-ONLY: every person's file storage (OpenCloud personal drive) size limit and usage, read on the files VM (cfg.oc_quota). A drive
        exists only after the person's first sign-in to Files. Changing one is directory.account.set_storage_quota."""
        d = deployment_in_scope(db, slug)
        try:
            return {"available": True, "reason": None, **storage(rt, db, d.slug)}
        except (GatewayError, AgentError, LookupError) as e:
            return {"available": False, "reason": f"File storage could not be read: {e}", "deployment": d.slug, "drives": []}
