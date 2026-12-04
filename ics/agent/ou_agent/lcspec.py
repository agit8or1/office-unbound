"""Typed parameters of the DEPROVISIONING runbooks (roadmap P1.8, agent 0.10.12): what a lock or delete of a person also ends on the other
services, and the separate, approval-gated ActiveSync remote wipe. Run by the cfg root helper (ou-rb-cfg@<rid>.service, lchelper.py), so the
request is spooled 0600 like every cfg runbook (cfg.kc_logout carries the Keycloak admin password). Pure functions, stdlib only.

  cfg.kc_logout    identity VM: end every Keycloak session of one person (online and offline/refresh tokens: logout + every consent revoked)
                   -> what OpenCloud (Files), the portal, webmail SSO, chat and the desktop app hold through the sign-in service
  cfg.oc_revoke    files VM: delete every OpenCloud app token of one person (only when the deployment enables app tokens at all)
  cfg.gw_sessions  groupware VM: close the person's open IMAP sessions (gromox-event USER-KICK, patch 0002) and end their hanging
                   ActiveSync Ping/Sync requests (grommunio-sync's own ping-tracking signal)
  cfg.gw_devices   groupware VM, read only: the person's ActiveSync devices with their remote-wipe state and history
  cfg.gw_wipe      groupware VM: request an ActiveSync remote wipe for NAMED devices of one person (never all, never implicitly)
  cfg.gw_mailboxes groupware VM, read only: the domain's mailboxes with their gromox address state (agent 0.10.15)
  cfg.gw_retire    groupware VM: retire the KEPT mailbox of a deleted person so the address can be given to someone new: refused while a
                   directory entry has the address; the store is moved aside (kept, never erased) and its row renamed (agent 0.10.15)"""
import re

from .guestspec import _exact, _s
from .proto import Reject

LC_RUNBOOKS = ("cfg.kc_logout", "cfg.oc_revoke", "cfg.gw_sessions", "cfg.gw_devices", "cfg.gw_wipe", "cfg.gw_mailboxes", "cfg.gw_retire")
# where each one is enabled (cfgspec.IMPLIED: marker runbook -> this one), so VMs created before 0.10.12 get them with the agent update:
# the identity VM (directory account runbooks), every container VM (the helper refuses when no OpenCloud runs there), the groupware VM
IMPLIED = {"cfg.kc_logout": "cfg.ldap_list", "cfg.oc_revoke": "podman.deploy_unit", "cfg.gw_sessions": "cfg.gromox",
           "cfg.gw_devices": "cfg.gromox", "cfg.gw_wipe": "cfg.gromox", "cfg.gw_mailboxes": "cfg.gromox", "cfg.gw_retire": "cfg.gromox"}

UID_RE = re.compile(r"^[a-z][a-z0-9.-]{0,30}[a-z0-9]$")            # = cfgspec.LDAPNAME_RE (a directory person)
REALM_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
FQDN_RE = re.compile(r"^(?=.{4,200}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
PASSWORD_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
DEVICE_RE = re.compile(r"^[A-Za-z0-9]{1,64}$")                     # ActiveSync DeviceId as grommunio-sync stores it (= ou-wipe-api DEV_RE)
MAX_WIPE_DEVICES = 20


def _mail(v):
    if not isinstance(v, str) or v.count("@") != 1:
        raise Reject("bad_params", "invalid mail")
    local, dom = v.split("@")
    _s(local, UID_RE, "mail local part")
    _s(dom, FQDN_RE, "mail domain")
    return v


def check_kc_logout(p, cfg):
    _exact(p, ("realm", "username", "admin_password"))
    if not isinstance(p["admin_password"], str) or not PASSWORD_RE.fullmatch(p["admin_password"]):
        raise Reject("bad_params", "admin_password must be 16-128 characters of [A-Za-z0-9_-]")
    return {"realm": _s(p["realm"], REALM_RE, "realm"), "username": _s(p["username"], UID_RE, "username"), "admin_password": p["admin_password"]}


def check_oc_revoke(p, cfg):
    _exact(p, ("uid",))
    return {"uid": _s(p["uid"], UID_RE, "uid")}


def check_gw_mail(p, cfg):
    _exact(p, ("mail",))
    return {"mail": _mail(p["mail"])}


def check_gw_wipe(p, cfg):
    _exact(p, ("mail", "devices"))
    d = p["devices"]
    if not isinstance(d, list) or not 1 <= len(d) <= MAX_WIPE_DEVICES:
        raise Reject("bad_params", f"devices: 1 to {MAX_WIPE_DEVICES} device ids")
    devs = [_s(x, DEVICE_RE, "device id") for x in d]
    if len(set(devs)) != len(devs):
        raise Reject("bad_params", "duplicate device id")
    return {"mail": _mail(p["mail"]), "devices": devs}


def check_gw_mailboxes(p, cfg):
    _exact(p, ("domain",))
    return {"domain": _s(p["domain"], FQDN_RE, "domain")}


CHECKS = {"cfg.kc_logout": check_kc_logout, "cfg.oc_revoke": check_oc_revoke, "cfg.gw_sessions": check_gw_mail,
          "cfg.gw_devices": check_gw_mail, "cfg.gw_wipe": check_gw_wipe, "cfg.gw_mailboxes": check_gw_mailboxes, "cfg.gw_retire": check_gw_mail}


def check_eas_wipe(w):
    """cfg.gromox `eas_wipe` (feature "eas_wipe"): the local wipe contract grommunio-sync calls (ou-wipe-api) - its URL token and its own
    database account's password, both made by the ICS."""
    _exact(w, ("token", "db_password"))
    for k in ("token", "db_password"):
        if not isinstance(w[k], str) or not PASSWORD_RE.fullmatch(w[k]) or (k == "token" and len(w[k]) < 32):
            raise Reject("bad_params", f"eas_wipe.{k} must be {'32' if k == 'token' else '16'}-128 characters of [A-Za-z0-9_-]")
    return {"token": w["token"], "db_password": w["db_password"]}
