"""Typed parameters of the CHAT ACCOUNT runbook of deployed chat VMs (owner 2026-12-10: everyone in the organisation can be found and called
in chat, including people who never opened it). Pure functions, stdlib only. Run by the cfg root helper (ou-rb-cfg@<rid>.service,
chatusers.py) like the other cfg runbooks, so the request (it carries the MAS admin client's secret) is spooled 0600.

  cfg.chat_users   chat VM: make sure each named person has a chat account. Matrix Authentication Service's own admin API on this VM's
                   loopback (POST /api/admin/v1/users, which also provisions the account on Synapse); an account that exists is left
                   as it is. The person's first sign-in through the portal then attaches to that account (mas.yaml on_conflict: set).
  cfg.chat_lock    chat VM: lock (and end every chat session of), unlock, or close (deleted person) one person's chat account when the
                   ICS locks, unlocks or deletes them in the directory (PA-12): app sessions outlive the Keycloak sign-in session."""
import re

from .guestspec import _exact, _s
from .proto import Reject

CHAT_RUNBOOKS = ("cfg.chat_users", "cfg.chat_lock")
# enabled on every container VM (cfgspec.IMPLIED: marker runbook -> this one); the helper refuses unless this VM's loopback answers as the
# deployment's own MAS (its discovery document names the expected issuer), so the client secret is never sent to anything else
IMPLIED = {"cfg.chat_users": "podman.deploy_unit", "cfg.chat_lock": "podman.deploy_unit"}

UID_RE = re.compile(r"^[a-z][a-z0-9.-]{0,30}[a-z0-9]$")                     # = lcspec.UID_RE (a directory person)
NAME_RE = re.compile(r"^[^\x00-\x1f\x7f<>\"\\]{1,100}$")                     # a display name: printable, no markup
FQDN_RE = re.compile(r"^(?=.{4,200}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")                       # MAS client ids are ULIDs
PASSWORD_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")                         # ICS-generated (secrets.token_urlsafe)
MAX_PEOPLE = 2000
CHAT_LOCK_MODES = ("lock", "unlock", "close")   # close = the person is deleted: lock, end sessions, deactivate (irreversible)


def check_chat_users(p, cfg):
    _exact(p, ("mas_host", "client_id", "client_secret", "people"))
    if not isinstance(p["client_secret"], str) or not PASSWORD_RE.fullmatch(p["client_secret"]):
        raise Reject("bad_params", "client_secret must be 16-128 characters of [A-Za-z0-9_-]")
    people = p["people"]
    if not isinstance(people, list) or not 1 <= len(people) <= MAX_PEOPLE:
        raise Reject("bad_params", f"people: 1 to {MAX_PEOPLE} entries")
    out, seen = [], set()
    for x in people:
        if not isinstance(x, dict) or set(x) - {"username", "display_name"} or "username" not in x:
            raise Reject("bad_params", "each person is {username, display_name?}")
        u = _s(x["username"], UID_RE, "username")
        if u in seen:
            raise Reject("bad_params", f"duplicate username {u}")
        seen.add(u)
        name = x.get("display_name")
        if name is not None and (not isinstance(name, str) or not NAME_RE.fullmatch(name)):
            raise Reject("bad_params", f"invalid display name for {u}")
        out.append({"username": u, "display_name": name})
    return {"mas_host": _s(p["mas_host"], FQDN_RE, "mas_host"), "client_id": _s(p["client_id"], ULID_RE, "client_id"),
            "client_secret": p["client_secret"], "people": out}


def check_chat_lock(p, cfg):
    _exact(p, ("mas_host", "client_id", "client_secret", "username", "mode"))
    if not isinstance(p["client_secret"], str) or not PASSWORD_RE.fullmatch(p["client_secret"]):
        raise Reject("bad_params", "client_secret must be 16-128 characters of [A-Za-z0-9_-]")
    if p["mode"] not in CHAT_LOCK_MODES:
        raise Reject("bad_params", "mode must be lock, unlock or close")
    return {"mas_host": _s(p["mas_host"], FQDN_RE, "mas_host"), "client_id": _s(p["client_id"], ULID_RE, "client_id"),
            "client_secret": p["client_secret"], "username": _s(p["username"], UID_RE, "username"), "mode": p["mode"]}


CHECKS = {"cfg.chat_users": check_chat_users, "cfg.chat_lock": check_chat_lock}
