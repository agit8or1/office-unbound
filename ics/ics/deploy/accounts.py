"""Sign-in accounts an administrator sets on a deployment (owner 2026-11-20: "make the login admin/...", "change password to 8 char min").

Typed action directory.account.set {deployment, username, password}: creates or updates the directory person `username@<domain>` (portal,
sign-in, files, documents through the directory; groups opencloudUser, mail-users, org-admin) and gives it a mailbox. The password travels only
as the plan's encrypted secret and inside the signed agent request; the ICS keeps the account NAME (to recreate the mailbox list), never the
password."""
from __future__ import annotations

import json
import re

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from sqlalchemy import text

from .. import audit
from . import appaccess, configure

KEY = "deployment.accounts"
HOOKS = {"people": None}   # tests replace the live directory read (shared with the tenant console); None = people() below (agent cfg.ldap_list)
_RISK = {"low": 0, "normal": 1, "high": 2}
# administrator: portal admin area (org-admin) but an ordinary OpenCloud user - administration happens in the console, never inside
# OpenCloud (owner 2026-11-21). opencloudAdmin is kept only by the built-in ou-admin (configure.identity_runbooks) for recovery.
GROUPS = ["opencloudUser", configure.MAIL_GROUP, configure.ORG_ADMIN_GROUP]
USER_GROUPS = ["opencloudUser", configure.MAIL_GROUP]                                    # regular user
# never held by a People account: removed on every set, so an administrator made earlier (then in opencloudAdmin) loses OpenCloud Admin
# when saved again (OpenCloud's OIDC role mapper picks the highest mapped role, so opencloudAdmin would otherwise win over opencloudUser)
NEVER_GROUPS = ["opencloudAdmin"]
ROLE_GROUPS = {"admin": GROUPS, "user": USER_GROUPS}
SLUG = r"^[a-z0-9][a-z0-9-]{1,30}$"
UID = r"^[a-z][a-z0-9.-]{0,30}[a-z0-9]$"
# A person's password (owner 2026-12-12: "add symbol support for passwords"): 8-128 printable characters, symbols and inner spaces allowed
# (passphrases), no control or line characters, no space at either end (a pasted password with a trailing space is a mistake, not a choice).
# It only ever reaches the directory as a salted hash (agent cfg.ldap_user) and is checked by an LDAP bind, so no character needs escaping.
# Node agents before 0.10.32 accept only LEGACY_PASSWORD; they report the cfg.ldap_user feature ANY_PASSWORD_FEATURE when they take the rest.
PASSWORD_HELP = "8 to 128 characters; letters, digits, symbols and spaces (not at the start or end)"
LEGACY_PASSWORD = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
ANY_PASSWORD_FEATURE = "any_password"


def user_password_ok(v: str) -> bool:
    return isinstance(v, str) and 8 <= len(v) <= 128 and v == v.strip() and v.isprintable()


# the deployment's own administrator: its password is the stored `admin-password` secret (shown by the reveal) and it is the organisation
# administrator that always remains, so a lock, delete or demotion can never leave the organisation without one. Never changed from People.
PROTECTED = appaccess.ADMIN_UID
# same rule as the agent's PERSON_RE (cfgspec) for each part, so a name is refused when the plan is made, not after approval
NAME_PART = re.compile(r"^[A-Za-z][A-Za-z .'-]{0,62}$")


def _not_protected(v: str) -> str:
    if v == PROTECTED:
        raise ValueError(f"{PROTECTED} is the deployment's own administrator and is not changed here (its password is shown under Open your apps)")
    return v


class AccountLock(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)
    locked: bool

    @field_validator("username")
    @classmethod
    def _protected(cls, v: str) -> str:
        return _not_protected(v)


class ChatSync(BaseModel):
    """directory.chat.sync: every person of the deployment's directory gets a chat account now (made in advance, owner 2026-12-10), so they
    can be found, invited and called in chat before they first open it. Accounts that exist are left as they are."""
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)


class AccountDelete(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)


class AccountSet(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,30}$")
    username: str = Field(pattern=r"^[a-z][a-z0-9.-]{0,30}[a-z0-9]$")
    password: SecretStr
    role: Literal["admin", "user"] = "admin"
    display_name: str | None = Field(default=None, max_length=61)

    @field_validator("username")
    @classmethod
    def _protected(cls, v: str) -> str:
        return _not_protected(v)

    @field_validator("display_name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        if v is not None and not all(NAME_PART.fullmatch(x) for x in v.split(None, 1)):
            raise ValueError("letters, spaces, . ' and -; the first and last name each start with a letter")
        return v

    @field_validator("password")
    @classmethod
    def _pw(cls, v: SecretStr) -> SecretStr:
        if not user_password_ok(v.get_secret_value()):
            raise ValueError(PASSWORD_HELP)
        return v


def accounts(db) -> dict:
    row = db.execute(text("SELECT value FROM system_settings WHERE key = :k"), {"k": KEY}).first()
    return dict(row.value) if row else {}


def accounts_for(rt, slug: str) -> list[str]:
    with rt.session() as db:
        return list(accounts(db).get(slug, []))


def _target(db, slug: str):
    """(deployment row, applied plan, directory node id, domain) of a deployment's own scope. Agent requests are pinned to that node."""
    from ..gateway import GatewayError, _edge_node
    d = db.execute(text("SELECT * FROM deployments WHERE slug = :s AND status NOT IN ('destroyed', 'destroying')"), {"s": slug}).first()
    if d is None:
        raise GatewayError(f"deployment {slug} not found")
    plan = appaccess._applied_plan(db, d)
    if plan is None:
        raise GatewayError("the deployment has no applied plan yet")
    idvm = configure.vm_of(plan, "identity", None)
    if idvm is None:
        raise GatewayError("this deployment has no directory in the deployment scope (multi-tenant: per tenant, not supported here yet)")
    node = _edge_node(db, d, idvm)
    if not node:
        raise GatewayError(f"the directory VM {idvm} has no enrolled agent")
    return d, plan, node, configure.scope(plan, None)["domain"]


def _remember(db, slug: str, username: str, present: bool) -> None:
    st = accounts(db)
    names = set(st.get(slug, []))
    names = names | {username} if present else names - {username}
    st[slug] = sorted(names)
    db.execute(text("INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES (:k, CAST(:v AS jsonb), now(), 'accounts') "
                    "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by"),
               {"k": KEY, "v": json.dumps(st)})


def _mailboxes(rt, db, d, plan):
    from ..gateway import _Ctx, _edge_node, _run
    gwvm = configure.vm_of(plan, "groupware", None)
    if not gwvm:
        return None
    ctx = _Ctx(rt, d, plan, appaccess._addresses(db, d))
    gro = next(r for r in configure.groupware_runbooks(ctx, gwvm) if r["runbook"] == "cfg.gromox")
    return _run(rt, _edge_node(db, d, gwvm), "cfg.gromox", gro["params"]).get("mailboxes")


def live_people(rt, db, slug: str) -> dict:
    return (HOOKS["people"] or people)(rt, db, slug)


def required_risk(rt, db, action: str, m) -> tuple[str, dict]:
    """The least risk a directory change needs, from the directory's LIVE state (security review 9, M2; ADR-0021 3). High when it makes an
    administrator, touches an account that is an administrator now, or the directory cannot be read (then the worst is assumed). The same
    rule holds whichever way the plan is made (console tenant context, POST /plans, demo seed) and is re-checked when the job runs."""
    if action == "directory.account.delete":
        return "high", {}
    try:
        res = live_people(rt, db, m.deployment)
        cur = next((p for p in res.get("people", []) if p.get("username") == m.username), None)
        readable = True
    except Exception:  # noqa: BLE001  - unreadable for any reason = assume an administrator (never guessed lower)
        cur, readable = None, False
    reasons = []
    if action == "directory.account.set" and getattr(m, "role", None) == "admin":
        reasons.append("grants organisation administrator rights")
    if cur is not None and cur.get("role") == "admin":
        reasons.append("the account is an administrator now")
    if not readable:
        reasons.append("the directory could not be read: assumed an administrator")
    return ("high" if reasons else "normal"), {"directory_target": {"deployment": m.deployment, "username": m.username, "readable": readable,
                                                                    "exists": (cur is not None) if readable else None,
                                                                    "role_now": cur.get("role") if cur else None},
                                               "risk_reasons": reasons}


def recheck(rt, db, action: str, m, plan_row) -> None:
    """Execution time (TOCTOU): refuse when the live state now needs a higher risk than the plan was approved at (e.g. the target was made an
    administrator between plan and execution)."""
    from ..gateway import GatewayError
    need, info = required_risk(rt, db, action, m)
    if _RISK[need] > _RISK.get(plan_row.risk, 0):
        raise GatewayError(f"this change now needs {need}-risk approval ({'; '.join(info.get('risk_reasons', []))}) but was approved at "
                          f"{plan_row.risk}; nothing was changed: plan it again")


KEPT_MAILBOX = "is linked to another directory entry"   # cfg.gromox (ou_agent cfghelper._mailbox): the address has a mailbox of an earlier entry


def _undo_new(rt, db, d, node, domain: str, username: str, why: str) -> None:
    """A NEW person whose mailbox could not be set up is removed again: no half-created account (signs in, has no mailbox) stays behind, and
    the deployment's mailbox list (which every later cfg.gromox run walks, stopping at the first refusal) does not keep the failing address.
    Found live on northstar-demo 2026-12-04: re-creating a deleted username left the entry, then every new account's mailbox failed."""
    from ..gateway import _run
    db.rollback()
    _run(rt, node, "cfg.ldap_delete", {"domain": domain, "uid": username})
    _remember(db, d.slug, username, False)
    audit.append(db, "deployment.account_set_undone", actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "username": username, "reason": why[:300]})
    db.commit()


def exec_set(rt, db, m: AccountSet, plan_row, known: list[str]) -> dict:
    """Create or update a person: password, role (administrator / user; the other role's groups are removed) and a mailbox."""
    from ..gateway import GatewayError, _run
    recheck(rt, db, "directory.account.set", m, plan_row)
    from . import mailadmin   # P4.2: the address must not be a shared mailbox or someone's alternative address
    taken = mailadmin.taken_for_person(rt, db, m.deployment, m.username)
    if taken:
        raise GatewayError(f"{m.username} cannot be used: the address is {taken}. Choose another username; nothing was created.")
    pw = m.password.get_secret_value()
    known.append(pw)
    d, plan, node, domain = _target(db, m.deployment)
    if not LEGACY_PASSWORD.fullmatch(pw):
        from ..gateway import _node_features
        if ANY_PASSWORD_FEATURE not in _node_features(db, node, "cfg.ldap_user"):
            raise GatewayError("This deployment's directory VM runs a node agent older than 0.10.32, which accepts only letters, digits, - and _ "
                               "in passwords. Update the deployment's agent (Rollouts) to use symbols or spaces, or choose such a password for now. "
                               "Nothing was changed.")
    parts = (m.display_name or "").split(None, 1)
    given = parts[0] if parts else m.username.capitalize()
    surname = parts[1] if len(parts) > 1 else ("Administrator" if m.role == "admin" else "User")
    groups = ROLE_GROUPS[m.role]
    res = _run(rt, node, "cfg.ldap_user", {"domain": domain, "uid": m.username, "given_name": given, "surname": surname,
                                           "mail": f"{m.username}@{domain}", "password": pw, "groups": groups})
    other = [g for g in NEVER_GROUPS + ROLE_GROUPS["user" if m.role == "admin" else "admin"] if g not in groups]
    _run(rt, node, "cfg.ldap_groups", {"domain": domain, "uid": m.username, "add": [], "remove": other})
    _remember(db, m.deployment, m.username, True)
    db.commit()   # the mailbox list below reads it
    try:
        mailbox = _mailboxes(rt, db, d, plan)
    except Exception as e:
        if res.get("created"):
            _undo_new(rt, db, d, node, domain, m.username, str(e))
            if KEPT_MAILBOX in str(e):
                raise GatewayError(f"{m.username}@{domain} still has the mailbox of a deleted account (Office Unbound keeps a deleted person's "
                                   "mail). A new account cannot take over that mailbox: choose another username, or retire the kept mailbox first (People > "
                                   "Kept mailboxes; its content is kept on the mail server, the new mailbox starts empty). Nothing was created.") from None
        raise
    # a chat account right away, so coworkers can find and call the person before they first open chat. Not a reason to fail: the person
    # exists and signs in everywhere; chat would make the account at their first sign-in, as it did before (the result says what happened)
    chat = chat_accounts(rt, db, d, plan, [{"username": m.username, "display_name": m.display_name or None}], known)
    audit.append(db, "deployment.account_set", actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "username": m.username, "role": m.role, "created": res.get("created"), "groups": groups,
                          "mailbox": mailbox is not None, "chat": {k: v for k, v in chat.items() if k != "result"}, "plan_id": str(plan_row.id)})
    return {"deployment": d.slug, "username": m.username, "email": f"{m.username}@{domain}", "role": m.role, "created": res.get("created"),
            "mailboxes": mailbox, "chat": chat}


# ---------------------------------------------------------------- chat accounts made in advance (owner 2026-12-10)
CHAT_NEEDED = "node agent 0.10.29 (catalog pin 0.10.29-ou48); update the deployment's node agent"
CHAT_NAME = re.compile(r"^[^\x00-\x1f\x7f<>\"\\]{1,100}$")   # = ou_agent chatspec.NAME_RE


def chat_accounts(rt, db, d, plan, people: list[dict], known: list[str]) -> dict:
    """cfg.chat_users on the deployment's chat VM: {status: done|skipped|failed, result|reason}. Never raises."""
    from ..agentclient import AgentError
    from ..gateway import GatewayError, _edge_node, _run
    vm = configure.vm_of(plan, "chat", None)
    if vm is None:
        return {"status": "skipped", "reason": "this deployment has no chat"}
    node = _edge_node(db, d, vm)
    if not node:
        return {"status": "failed", "reason": f"the chat VM {vm} has no enrolled agent"}
    if "cfg.chat_users" not in node_caps(db, node):
        return {"status": "skipped", "reason": f"the chat VM's agent lacks cfg.chat_users: needs {CHAT_NEEDED}"}
    people = [{"username": x["username"], "display_name": x["display_name"] if x.get("display_name") and CHAT_NAME.fullmatch(x["display_name"]) else None}
              for x in people]
    sec = configure.mas_admin_secret(rt, str(d.id), None)
    known.append(sec)
    try:
        res = _run(rt, node, "cfg.chat_users", {"mas_host": configure.fq(plan, None, "mas"), "client_id": configure.MAS_ADMIN_CLIENT,
                                                "client_secret": sec, "people": people})
    except (GatewayError, AgentError, ValueError) as e:
        return {"status": "failed", "reason": str(e)[:400]}
    return {"status": "done", "result": res}


def exec_chat_sync(rt, db, m: ChatSync, plan_row, known: list[str]) -> dict:
    from ..gateway import GatewayError
    d, plan, _node, _domain = _target(db, m.deployment)
    if configure.vm_of(plan, "chat", None) is None:
        raise GatewayError("this deployment has no chat")
    listed = live_people(rt, db, m.deployment)
    people = [{"username": p["username"], "display_name": p.get("name") or None} for p in listed["people"]
              if p.get("username") and not p.get("system") and not p.get("locked")]
    if not people:
        return {"deployment": d.slug, "chat": {"status": "skipped", "reason": "no unlocked people in the directory"}}
    chat = chat_accounts(rt, db, d, plan, people, known)
    audit.append(db, "deployment.chat_synced", actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "people": len(people), "status": chat["status"], "reason": chat.get("reason"),
                          "created": (chat.get("result") or {}).get("created"), "existing": (chat.get("result") or {}).get("existing"),
                          "plan_id": str(plan_row.id)})
    db.commit()
    if chat["status"] != "done":
        raise GatewayError(f"chat accounts were not made: {chat.get('reason')}")
    return {"deployment": d.slug, "people": len(people), "chat": chat}


# ---------------------------------------------------------------- deprovisioning across the services (roadmap P1.8, agent 0.10.12)
# A lock or delete of a person also ends what the directory lock alone does not: Keycloak sessions and refresh/offline tokens (OpenCloud web,
# desktop and mobile, portal, webmail SSO, chat), OpenCloud app tokens (when the deployment enables them), open IMAP sessions and hanging
# ActiveSync requests. The directory step is never skipped; a revocation step that cannot run on an older agent or a deployment without that
# service is reported as skipped with the reason, one that fails makes the job fail AFTER every other step ran (the account stays locked,
# the audit records each step). Remote wipe is never part of this: it is the separate action directory.account.wipe_devices.
def node_caps(db, node: str) -> dict:
    """The runbooks the node's agent reported (enrollment, refreshed after an in-place agent upgrade)."""
    return db.execute(text("SELECT capabilities FROM nodes WHERE id::text = :i"), {"i": node}).scalar() or {}


AGENT_NEEDED = "node agent 0.10.12 (catalog pin 0.10.12-ou31); update the deployment's node agent"
CHAT_LOCK_NEEDED = "node agent 0.10.30 (catalog pin 0.10.30-ou49); update the deployment's node agent"


class Revocation:
    def __init__(self, rt, db, d, plan):
        self.rt, self.db, self.d, self.plan, self.steps = rt, db, d, plan, []

    def node(self, role: str):
        """(node id, reason): the enrolled agent of the scope's `role` VM, or why there is none."""
        from ..gateway import _edge_node
        vm = configure.vm_of(self.plan, role, None)
        if vm is None:
            return None, f"this deployment has no {role} VM"
        node = _edge_node(self.db, self.d, vm)
        return (node, None) if node else (None, f"the {role} VM {vm} has no enrolled agent")

    def offers(self, node: str, runbook: str) -> bool:
        return runbook in node_caps(self.db, node)

    def ready(self, role: str, runbook: str, name: str, needed: str = AGENT_NEEDED) -> str | None:
        """The node to run `runbook` on, or None after recording why the step is skipped (no such VM, older agent) or failed (no agent)."""
        node, why = self.node(role)
        if node is None:
            self.steps.append({"step": name, "status": "skipped" if ("has no " + role) in why else "failed", "reason": why})
            return None
        if not self.offers(node, runbook):
            self.steps.append({"step": name, "status": "skipped", "reason": f"the {role} VM's agent lacks {runbook}: needs {needed}"})
            return None
        return node

    def run(self, role: str, runbook: str, params: dict, name: str, node: str | None = None) -> dict | None:
        from ..agentclient import AgentError
        from ..gateway import GatewayError, _run
        node = node or self.ready(role, runbook, name)
        if node is None:
            return None
        try:
            res = _run(self.rt, node, runbook, params)
        except (GatewayError, AgentError, ValueError) as e:
            self.steps.append({"step": name, "status": "failed", "reason": str(e)[:400]})
            return None
        self.steps.append({"step": name, "status": "done", "result": res})
        return res

    def failed(self) -> list[str]:
        return [f"{s['step']}: {s['reason']}" for s in self.steps if s["status"] == "failed"]


def _revoke_before(rv: Revocation, uid: str) -> None:
    """OpenCloud resolves only unlocked people, so app tokens are listed and deleted BEFORE the directory lock."""
    rv.run("files", "cfg.oc_revoke", {"uid": uid}, "files.app_tokens")


def _revoke_after(rv: Revocation, uid: str, domain: str, known: list[str], closing: bool = False) -> None:
    """After the lock (no new sign-in can replace what is ended): Keycloak sessions/consents, then IMAP sessions and ActiveSync requests."""
    node = rv.ready("identity", "cfg.kc_logout", "signin.sessions")
    if node is not None:
        pw = appaccess.keycloak_admin_password(rv.rt, rv.db, rv.d)
        if pw is None:
            rv.steps.append({"step": "signin.sessions", "status": "failed", "reason": "the deployment's Keycloak administrator secret is missing"})
        else:
            known.append(pw)
            rv.run("identity", "cfg.kc_logout", {"realm": configure.REALM, "username": uid, "admin_password": pw}, "signin.sessions", node)
    rv.run("groupware", "cfg.gw_sessions", {"mail": f"{uid}@{domain}"}, "mail.sessions")
    _chat_lock(rv, uid, "close" if closing else "lock", known)


def _chat_lock(rv: Revocation, uid: str, mode: str, known: list[str]) -> None:
    """Chat (PA-12): mode lock ends every chat session and locks the chat account: a phone or desktop chat app keeps its own session at the
    chat sign-in service long after the Keycloak session that started it has ended, so the back-channel logout of cfg.kc_logout can miss it.
    close (delete) also deactivates the account, so nobody later given the same user name inherits it; unlock gives a locked account back."""
    name = {"lock": "chat.sessions", "close": "chat.close", "unlock": "chat.unlock"}[mode]
    if mode == "unlock" and configure.vm_of(rv.plan, "chat", None) is None:
        return   # nothing to give back on a deployment without chat (a lock still records the skip, like every revocation step)
    node = rv.ready("chat", "cfg.chat_lock", name, CHAT_LOCK_NEEDED)
    if node is None:
        return
    try:
        sec = configure.stored_mas_admin_secret(rv.rt, str(rv.d.id), None)
    except Exception as e:  # noqa: BLE001 - a vault error is recorded as this step's failure, the job still audits every step
        rv.steps.append({"step": name, "status": "failed", "reason": f"the chat administrator secret cannot be read: {type(e).__name__}"})
        return
    if sec is None:
        rv.steps.append({"step": name, "status": "failed", "reason": "the deployment's chat administrator secret is missing"})
        return
    known.append(sec)
    rv.run("chat", "cfg.chat_lock", {"mas_host": configure.fq(rv.plan, None, "mas"), "client_id": configure.MAS_ADMIN_CLIENT,
                                     "client_secret": sec, "username": uid, "mode": mode}, name, node)


def _finish(db, rv: Revocation, kind: str, d, m, plan_row, extra: dict) -> list[dict]:
    """Audits every step (no secret: results carry counts and names only), commits, and fails the job when a step failed."""
    from ..gateway import GatewayError
    steps = [{k: v for k, v in s.items()} for s in rv.steps]
    audit.append(db, kind, actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "username": m.username, "plan_id": str(plan_row.id), "revocation": steps, **extra})
    bad = rv.failed()
    if bad:
        db.commit()   # the lock/delete happened and is recorded; the job still fails so nobody reads "done" for an incomplete revocation
        state = {"deployment.account_locked": "locked", "deployment.account_unlocked": "unlocked"}.get(kind, "deleted")
        what = "giving the chat account back failed" if kind == "deployment.account_unlocked" else "revocation is incomplete"
        raise GatewayError(f"{m.username} is {state} in the directory, but {what}: " + "; ".join(bad))
    return steps


def exec_lock(rt, db, m: AccountLock, plan_row, known: list[str]) -> dict:
    from ..gateway import _run
    recheck(rt, db, "directory.account.lock", m, plan_row)
    d, plan, node, domain = _target(db, m.deployment)
    rv = Revocation(rt, db, d, plan)
    if m.locked:
        _revoke_before(rv, m.username)
    res = _run(rt, node, "cfg.ldap_lock", {"domain": domain, "uid": m.username, "locked": m.locked})
    if m.locked:
        _revoke_after(rv, m.username, domain, known)
    else:
        _chat_lock(rv, m.username, "unlock", known)
    steps = _finish(db, rv, "deployment.account_locked" if m.locked else "deployment.account_unlocked", d, m, plan_row, {})
    return {"deployment": d.slug, "username": m.username, "locked": m.locked, "result": res, "revocation": steps}


def exec_delete(rt, db, m: AccountDelete, plan_row, known: list[str]) -> dict:
    """Delete = revoke what can only be revoked while the person still resolves, lock, end sessions, then remove the entry."""
    from ..gateway import _run
    d, plan, node, domain = _target(db, m.deployment)
    rv = Revocation(rt, db, d, plan)
    _revoke_before(rv, m.username)
    _run(rt, node, "cfg.ldap_lock", {"domain": domain, "uid": m.username, "locked": True})
    _revoke_after(rv, m.username, domain, known, closing=True)
    res = _run(rt, node, "cfg.ldap_delete", {"domain": domain, "uid": m.username})
    _remember(db, m.deployment, m.username, False)
    from . import groups   # P4.2: the person leaves every group mail address (no-op when the deployment has none); BEFORE the audit append
    lists = groups._resync(rt, db, d.slug, d.id)
    steps = _finish(db, rv, "deployment.account_deleted", d, m, plan_row,
                    {"note": "the mailbox content is kept (gromox); it is no longer reachable without the directory entry"})
    return {"deployment": d.slug, "username": m.username, "deleted": res.get("deleted", True), "revocation": steps,
            **({"mail_lists": lists} if lists is not None else {})}


# ---------------------------------------------------------------- ActiveSync devices and remote wipe (never automatic)
DEVICE_ID = r"^[A-Za-z0-9]{1,64}$"


class AccountWipeDevices(BaseModel):
    """directory.account.wipe_devices: an ActiveSync remote wipe of NAMED devices of one person. High risk, admin only; the device ids come
    from the device list (GET .../people/{username}/devices) and are checked against it again when the plan is made and on the node."""
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)
    devices: list[str] = Field(min_length=1, max_length=20)

    @field_validator("username")
    @classmethod
    def _protected(cls, v: str) -> str:
        return _not_protected(v)

    @field_validator("devices")
    @classmethod
    def _devices(cls, v: list[str]) -> list[str]:
        if any(not re.fullmatch(DEVICE_ID, x) for x in v) or len(set(v)) != len(v):
            raise ValueError("device ids: 1 to 64 letters and digits, each once")
        return v


def _gw_node(db, slug: str, runbook: str = "cfg.gw_devices", what: str = "list ActiveSync devices", needed: str = AGENT_NEEDED):
    from ..gateway import GatewayError, _edge_node
    d, plan, _node, domain = _target(db, slug)
    vm = configure.vm_of(plan, "groupware", None)
    if vm is None:
        raise LookupError("this deployment has no mail (groupware) VM")
    node = _edge_node(db, d, vm)
    if not node:
        raise GatewayError(f"the groupware VM {vm} has no enrolled agent")
    if runbook not in node_caps(db, node):
        raise LookupError(f"the groupware VM's agent cannot {what}: needs {needed}")
    return d, node, domain


def devices(rt, db, slug: str, username: str) -> dict:
    """READ-ONLY: the person's ActiveSync devices (id, last sync, wipe state and history) and whether a wipe can be delivered here."""
    from ..gateway import _run
    d, node, domain = _gw_node(db, slug)
    from .. import experimental
    res = _run(rt, node, "cfg.gw_devices", {"mail": f"{username}@{domain}"})
    ok, why = bool(res.get("wipe_available")), res.get("wipe_unavailable_reason")
    if not experimental.enabled("remote-wipe"):   # PA-30: off unless the host owner opted in (ICS_EXPERIMENTAL=remote-wipe)
        ok, why = False, "remote wipe is experimental and off on this installation (the host owner can enable ICS_EXPERIMENTAL=remote-wipe)"
    return {"deployment": d.slug, "username": username, "mail": f"{username}@{domain}", "devices": res.get("devices", []),
            "wipe_available": ok, "wipe_unavailable_reason": why}


def precheck_wipe(db, rt, m: AccountWipeDevices) -> dict:
    """Plan time: the device list is read live and shown to the approvers; a device that is not this person's, or a node that cannot deliver
    a wipe, refuses the plan (409) instead of failing after approval."""
    from .. import experimental
    from ..agentclient import AgentError
    from ..gateway import GatewayError
    experimental.require("remote-wipe")   # PA-30 (NotEnabled -> 422 with the reason), before anything is read
    try:
        listing = devices(rt, db, m.deployment, m.username)
    except (GatewayError, AgentError) as e:
        raise LookupError(f"the device list could not be read: {e}") from None
    if not listing["wipe_available"]:
        raise LookupError("remote wipe cannot be delivered on this deployment: " + str(listing.get("wipe_unavailable_reason") or "not set up"))
    have = {x.get("device"): x for x in listing["devices"]}
    unknown = [x for x in m.devices if x not in have]
    if unknown:
        raise LookupError("not a device of " + m.username + ": " + ", ".join(unknown))
    return {"devices_before": [{k: have[x].get(k) for k in ("device", "last_sync", "status_name")} for x in m.devices],
            "warning": ("A wipe is delivered only when the device connects again while the person can still sign in; lock the person after the "
                        "device acknowledged it. What a device erases is decided by the device (on some phones everything, also personal data). "
                        "An acknowledgement is the device's own statement, not proof of erasure.")}


def exec_wipe(rt, db, m: AccountWipeDevices, plan_row, known: list[str]) -> dict:
    from .. import experimental
    from ..gateway import _run
    experimental.require("remote-wipe")   # switched off after the plan was approved: nothing is sent
    d, node, domain = _gw_node(db, m.deployment)
    res = _run(rt, node, "cfg.gw_wipe", {"mail": f"{m.username}@{domain}", "devices": list(m.devices)})
    audit.append(db, "deployment.account_wipe_requested", actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "username": m.username, "devices": list(m.devices), "requested": res.get("requested", []),
                          "already_pending": res.get("already_pending", []), "plan_id": str(plan_row.id)})
    return {"deployment": d.slug, "username": m.username, "requested": res.get("requested", []), "already_pending": res.get("already_pending", []),
            "devices": res.get("devices", [])}


# ---------------------------------------------------------------- kept mailboxes of deleted people (agent 0.10.15)
RETIRE_NEEDED = "node agent 0.10.16 (catalog pin 0.10.16-ou35); update the deployment's node agent"
# organisation groups (deploy/groups.py, runbook cfg.ldap_group; roadmap P4.2). PLACEHOLDER: the controller sets the real agent version and
# catalog pin at integration (the first agent release that ships cfg.ldap_group). Member changes use cfg.ldap_groups and need no update.
GROUP_NEEDED = "node agent 0.10.17 (catalog pin 0.10.17-ou36); update the deployment's node agent"


class MailboxRetire(BaseModel):
    """directory.mailbox.retire: free the address of a DELETED person by retiring the mailbox delete kept (high risk, admin only). The store is
    moved aside on the groupware VM, never erased; the address can then be given to someone new, whose mailbox starts empty."""
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)

    @field_validator("username")
    @classmethod
    def _protected(cls, v: str) -> str:
        return _not_protected(v)


def kept_mailboxes(rt, db, slug: str) -> dict:
    """READ-ONLY: mailboxes on the groupware VM whose address no person in the directory has any more (deleted people; delete keeps mail)."""
    from ..gateway import _run
    d, node, domain = _gw_node(db, slug, "cfg.gw_mailboxes", "list mailboxes", RETIRE_NEEDED)
    boxes = _run(rt, node, "cfg.gw_mailboxes", {"domain": domain})
    ppl = live_people(rt, db, slug)
    names = {p.get("username") for p in ppl.get("people", [])}
    kept, retired = [], 0
    for b in boxes.get("mailboxes", []):
        local, _, dom = str(b.get("mail", "")).partition("@")
        if b.get("state") == "retired":
            retired += 1
        elif b.get("state") == "shared":
            continue   # a shared mailbox (directory.shared_mailbox.*, P4.2) belongs to nobody by design: it is not a kept one
        elif dom == domain and re.fullmatch(UID, local) and local not in names and local != PROTECTED:
            kept.append({"username": local, "mail": b["mail"], "state": b.get("state")})
    return {"deployment": d.slug, "domain": domain, "kept": kept, "retired": retired,
            "complete": not (boxes.get("truncated") or ppl.get("truncated"))}


def precheck_retire(db, rt, m: MailboxRetire) -> dict:
    """Plan time: only a kept mailbox (no person has the address now) can be retired; the approvers see which address and what happens."""
    listing = kept_mailboxes(rt, db, m.deployment)
    if not listing["complete"]:
        raise LookupError("the directory or the mailbox list is too long to be read completely here: nothing can be retired safely")
    box = next((k for k in listing["kept"] if k["username"] == m.username), None)
    if box is None:
        raise LookupError(f"{m.username}@{listing['domain']} is not a kept mailbox: either a person in the directory has the address, "
                          "or no mailbox has it")
    return {"mailbox": box["mail"], "warning": ("Nothing is erased: the mailbox content is moved aside on the mail server and kept, but "
                                                "it can no longer be opened from any app. The address can then be given to someone new, "
                                                "whose mailbox starts empty.")}


def exec_retire(rt, db, m: MailboxRetire, plan_row, known: list[str]) -> dict:
    from ..gateway import GatewayError, _run
    # execution time: someone may have been given the address since the plan was approved; the node checks the directory again itself
    if any(p.get("username") == m.username for p in live_people(rt, db, m.deployment).get("people", [])):
        raise GatewayError(f"{m.username} is a person in the directory again: their mailbox is not retired; nothing was changed")
    d, node, domain = _gw_node(db, m.deployment, "cfg.gw_retire", "retire mailboxes", RETIRE_NEEDED)
    res = _run(rt, node, "cfg.gw_retire", {"mail": f"{m.username}@{domain}"})
    audit.append(db, "deployment.mailbox_retired", actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "username": m.username, "retired": bool(res.get("retired")), "kept_as": res.get("kept_as"),
                          "store": res.get("store"), "plan_id": str(plan_row.id)})
    return {"deployment": d.slug, "username": m.username, **{k: res.get(k) for k in ("retired", "kept_as", "store", "note")}}


def people(rt, db, slug: str) -> dict:
    """The deployment's directory, read live through the agent (cfg.ldap_list): people with their role and lock state. No password ever."""
    from ..gateway import _run
    d, plan, node, domain = _target(db, slug)
    res = _run(rt, node, "cfg.ldap_list", {"domain": domain})
    out = []
    for p in res.get("people", []):
        g = set(p.get("groups") or [])
        role = "admin" if configure.ORG_ADMIN_GROUP in g else ("user" if g else "none")
        out.append({"username": p.get("uid"), "email": p.get("mail"), "name": p.get("display_name") or " ".join(x for x in (p.get("given_name"), p.get("surname")) if x),
                    "role": role, "locked": bool(p.get("locked")), "groups": sorted(g), "system": p.get("uid") == "ou-admin"})
    return {"deployment": d.slug, "domain": domain, "people": sorted(out, key=lambda x: x["username"] or ""), "truncated": bool(res.get("truncated"))}
