"""Node-side executor of the MAILBOX ADMINISTRATION runbooks of deployed VMs (gwmbxspec.py, roadmap P4.2), dispatched by cfghelper (root,
ou-rb-cfg@<rid>.service) after the request was validated again.

Privilege separation: the mail runbooks do NOT run as root. The root helper starts the lab-proven mailbox helper (mbxhelper.py, the code the
ou-rb-gromox-mbx@ unit runs on lab nodes) as `runuser -u gromox -g gromox -G gromoxcf -- python3 -m ou_agent.mbxhelper --stdin`: the gromox
user owns the stores and reads the SQL credentials through group gromoxcf, exactly as that unit's User=/SupplementaryGroups= do. The helper
re-validates the request with mbxspec and accepts only the deployment's own, active gromox domain. Root does only what needs root:

  * the postfix alias lookup (virtual_alias_maps -> /etc/postfix/mysql-valias.cf, 0640 root:postfix), without which postfix refuses mail to
    an alternative address at RCPT time (docs/status/mailbox-admin-results.md); cfg.gromox writes it too, cfg.gw_aliases adds it on VMs
    configured before
  * cfg.gw_lists: the group mail addresses as one postfix lookup table (texthash:/etc/postfix/ou-lists, 0644 root, no secrets in it), added
    to virtual_alias_maps after gromox's own aliases; postfix expands a group address to its members at RCPT time
  * cfg.gw_shared_delete's last step: the store moves aside exactly like directory.mailbox.retire (lchelper.gw_retire: nothing erased)
  * cfg.oc_quota (files VM): reads ou.env of the OpenCloud volume (as ou-svc, like cfg.oc_revoke) and talks HTTP on the loopback only

cfg.oc_quota signs in to the deployment's Keycloak as the deployment administrator (ou-admin, the one account that keeps OpenCloud's Admin
role, which alone may change a PERSONAL drive's quota: Drives.ReadWriteQuota.Personal) with the public PKCE client OpenCloudDesktop and its
loopback redirect (never contacted), the same flow the demo seeder uses (ics/demo/clients.oidc_token). TLS is verified against the system
trust store, where cfg.tls put the deployment CA; a redirect to any other host is refused. The token is used only on 127.0.0.1 (OpenCloud's
proxy, Host header = the files name) for three Graph calls: list users (uid -> id), list personal drives, PATCH one drive's quota.total; the
Keycloak session is ended afterwards. Nothing here edits a product's data store behind its back."""
import base64
import hashlib
import os
import http.client
import http.cookiejar
import json
import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from . import lchelper
from .proto import Reject

GROMOX_USER, GROMOX_GROUP, GROMOX_CF = "gromox", "gromox", "gromoxcf"
AGENT_PATH = "/opt/ou-agent"
VMBOX_CF = "/etc/postfix/mysql-vmbox.cf"            # written by cfg.gromox (the gromox SQL account for postfix)
VALIAS_CF = "/etc/postfix/mysql-valias.cf"
VALIAS_QUERY = "query=SELECT mainname FROM aliases WHERE aliasname='%s'"
OC_CLIENT, LOOPBACK = "OpenCloudDesktop", "http://127.0.0.1"   # realm template: public client, PKCE S256, loopback redirect
MAX_USERS_LISTED = 5000
LISTS_MAP = "/etc/postfix/ou-lists"


def _h():
    from . import cfghelper   # lazy: cfghelper imports this module
    return cfghelper


# ---------------------------------------------------------------- the mailbox helper as the gromox user
def as_gromox(x, action, params, domain):
    """Run one mbxhelper runbook as the gromox user; its refusal is passed on as a refusal, its failure as a failure (type name only)."""
    h = _h()
    argv = [h.BIN["runuser"], "-u", GROMOX_USER, "-g", GROMOX_GROUP, "-G", GROMOX_CF, "--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LANG=C",
            f"PYTHONPATH={AGENT_PATH}", "PYTHONDONTWRITEBYTECODE=1", h.BIN["python3"], "-m", "ou_agent.mbxhelper", "--stdin"]
    r = x.run(argv, input=json.dumps({"action": action, "params": params, "domain": domain}), timeout=120, check=False)
    try:
        out = json.loads(r.stdout or "")
    except ValueError:
        out = None
    if not isinstance(out, dict):
        raise h.Failed(f"the mailbox helper (as {GROMOX_USER}) gave no answer (rc {r.returncode}): {x.scrub(r.stderr)}")
    if isinstance(out.get("rejected"), dict):
        raise Reject(str(out["rejected"].get("code") or "rejected")[:40], str(out["rejected"].get("message") or "")[:300])
    if out.get("error"):
        raise h.Failed(f"the mailbox helper failed: {str(out['error'])[:80]}")
    if not isinstance(out.get("result"), dict):
        raise h.Failed("the mailbox helper gave no result")
    return out["result"]


def alias_map(x):
    """Postfix resolves alternative addresses through gromox's aliases table. Returns True when the map or its postfix setting changed."""
    h = _h()
    base = h.read(VMBOX_CF)
    if base is None:
        raise h.Failed("the postfix mailbox map of cfg.gromox is missing on this VM: update the deployment first; nothing changed")
    conn = [ln for ln in base.splitlines() if ln.partition("=")[0].strip() in ("user", "password", "dbname", "hosts")]
    body = "# generated by ou-agent (cfg.gromox / cfg.gw_aliases): alternative addresses (gromox aliases)\n" + "\n".join(conn) + "\n" + VALIAS_QUERY + "\n"
    changed = h.read(VALIAS_CF) != body
    if changed:
        h.atomic_write(VALIAS_CF, body, 0o640, 0, h._gid("postfix"))
    want = "mysql:" + VALIAS_CF
    cur = x.run([h.BIN["postconf"], "-h", "virtual_alias_maps"], check=False).stdout.strip()
    if want not in [v.strip() for v in cur.replace(",", " ").split()]:
        x.run([h.BIN["postconf"], "-e", "virtual_alias_maps=" + (want if cur in ("", "$virtual_maps") else f"{cur}, {want}")], what="postconf (aliases)")
        changed = True
    return changed


def _ensure_map(x, want):
    """Append `want` to virtual_alias_maps when missing (keeps whatever is there, gromox's alias lookup first). True when changed."""
    h = _h()
    cur = x.run([h.BIN["postconf"], "-h", "virtual_alias_maps"], check=False).stdout.strip()
    if want in [v.strip() for v in cur.replace(",", " ").split()]:
        return False
    x.run([h.BIN["postconf"], "-e", "virtual_alias_maps=" + (want if cur in ("", "$virtual_maps") else f"{cur}, {want}")], what="postconf (lists)")
    return True


SENDERS_MAP = "/etc/postfix/ou-lists-senders"
SENDERS_CLASS = "ou_group_internal"
# who may write to an organisation-only group address: the VM itself (gromox hands over mail from webmail, MAPI and ActiveSync through
# 127.0.0.1:25, mynetworks) and people signed in on submission (587/465 already permit SASL senders there); anyone else gets 554 at RCPT
SENDERS_RULE = "permit_mynetworks, permit_sasl_authenticated, reject"
SENDERS_CHECK = "check_recipient_access texthash:" + SENDERS_MAP
# the same check as a restriction class, so it fits in a master.cf "-o" value (no spaces): the submission services (587/465) set their own
# smtpd_recipient_restrictions (permit_sasl_authenticated,reject; cfghelper.SUBMISSION), which never reach main.cf's list, so a members-only
# address would take mail from ANY signed-in person there. The class goes first in those overrides (agent 0.10.21).
SENDERS_GATE = "ou_group_senders"
SUBMISSION_SERVICES = ("submission/inet", "smtps/inet")


def _write_lists(p) -> bool:
    h = _h()
    dom = p["domain"]
    rows = [f"{local}@{dom}\t" + ", ".join(f"{m}@{dom}" for m in members) for local, members in p["lists"].items()]
    body = "# generated by ou-agent (cfg.gw_lists): group mail addresses; the ICS rewrites the whole table, do not edit\n" + "".join(r + "\n" for r in rows)
    changed = h.read(LISTS_MAP) != body
    if changed:
        h.atomic_write(LISTS_MAP, body, 0o644)
    return changed


def _need_mail_server():
    h = _h()
    if h.read(VMBOX_CF) is None:
        raise h.Failed("this VM is not configured as the mail server (cfg.gromox); nothing changed")


def _ensure_word(x, key: str, item: str, sep: str = ", ") -> bool:
    """Append `item` to the postfix list setting `key` when it is not there yet (an item may be several words). True when changed."""
    h = _h()
    cur = x.run([h.BIN["postconf"], "-h", key], check=False).stdout.strip()
    parts = [v.strip() for v in cur.split(",") if v.strip()]
    if item in parts:
        return False
    x.run([h.BIN["postconf"], "-e", f"{key}=" + sep.join([*parts, item])], what=f"postconf ({key})")
    return True


def _ensure_setting(x, key: str, value: str) -> bool:
    h = _h()
    if x.run([h.BIN["postconf"], "-h", key], check=False).stdout.strip() == value:
        return False
    x.run([h.BIN["postconf"], "-e", f"{key}={value}"], what=f"postconf ({key})")
    return True


def gw_lists(p, x):
    """Write the complete table of group addresses (checked by gwmbxspec.check_gw_lists: own domain only, never empty). Postfix rereads a
    texthash table only on reload, so it is reloaded when the table or its setting changed. An empty set leaves an empty table in place."""
    h = _h()
    _need_mail_server()
    changed = _write_lists(p)
    changed = _ensure_map(x, "texthash:" + LISTS_MAP) or changed
    if changed:
        x.run([h.BIN["systemctl"], "reload", "postfix"], what="systemctl reload postfix")
    dom = p["domain"]
    return {"lists": {f"{k}@{dom}": len(v) for k, v in p["lists"].items()}, "changed": changed}


def gw_group_mail(p, x):
    """cfg.gw_lists plus who may write to each address: `internal` names the organisation-only ones (the rest accept mail from anyone)."""
    return gw_group_senders({**p, "members": []}, x)


MEMBERS_DIR = "/etc/postfix/ou-lists-members"
MEMBERS_PREFIX = "ou_gm_"


def members_class(local: str) -> str:
    """The postfix restriction class of one members-only group address: a parameter name, so a hash rather than the local part. Pure."""
    return MEMBERS_PREFIX + hashlib.sha256(local.encode()).hexdigest()[:16]


def _members_rule(local: str) -> str:
    # the sender must be a member (the member's row selects ou_group_internal: from the VM itself or signed in on submission), else reject
    return f"check_sender_access texthash:{MEMBERS_DIR}/{members_class(local)}, reject"


def gw_group_senders(p, x):
    """The group table plus who may write to each address: `internal` -> organisation-only (ou_group_internal), `members` -> one restriction
    class per address that first requires the envelope sender to be one of the group's members and then applies ou_group_internal to it,
    so a member's address from outside (not signed in, not the VM) is still refused. Everything is written before postfix is told to read
    it, classes of addresses no longer members-only are removed, the result is checked by `postfix check`, then postfix reloads once."""
    h = _h()
    _need_mail_server()
    dom = p["domain"]
    changed = _write_lists(p)
    want = {members_class(local): local for local in p["members"]}
    os.makedirs(MEMBERS_DIR, mode=0o755, exist_ok=True)
    for cls, local in want.items():
        body = (f"# generated by ou-agent (cfg.gw_group_senders): who may write to {local}@{dom}; the ICS rewrites it, do not edit\n"
                + "".join(f"{m}@{dom}\t{SENDERS_CLASS}\n" for m in p["lists"][local]))
        path = os.path.join(MEMBERS_DIR, cls)
        if h.read(path) != body:
            h.atomic_write(path, body, 0o644)
            changed = True
    body = ("# generated by ou-agent (cfg.gw_group_mail): who may write to the group addresses; the ICS rewrites the whole table, do not edit\n"
            + "".join(f"{local}@{dom}\t{SENDERS_CLASS}\n" for local in p["internal"])
            + "".join(f"{local}@{dom}\t{cls}\n" for cls, local in sorted(want.items())))
    if h.read(SENDERS_MAP) != body:
        h.atomic_write(SENDERS_MAP, body, 0o644)
        changed = True
    changed = _ensure_map(x, "texthash:" + LISTS_MAP) or changed
    changed = _ensure_word(x, "smtpd_restriction_classes", SENDERS_CLASS) or changed
    changed = _ensure_setting(x, SENDERS_CLASS, SENDERS_RULE) or changed
    for cls, local in sorted(want.items()):
        changed = _ensure_setting(x, cls, _members_rule(local)) or changed
        changed = _ensure_word(x, "smtpd_restriction_classes", cls) or changed
    changed = _drop_member_classes(x, set(want)) or changed
    changed = _ensure_word(x, "smtpd_recipient_restrictions", SENDERS_CHECK) or changed
    changed = submission_gate(x) or changed
    if changed:
        x.run([h.BIN["postfix"], "check"], what="postfix check")
        x.run([h.BIN["systemctl"], "reload", "postfix"], what="systemctl reload postfix")
    return {"lists": {f"{k}@{dom}": len(v) for k, v in p["lists"].items()}, "internal": [f"{k}@{dom}" for k in p["internal"]],
            "members": [f"{k}@{dom}" for k in p["members"]], "changed": changed}


def submission_gate(x) -> bool:
    """Make the submission services (587/465) apply the group senders check too: the class SENDERS_GATE (= SENDERS_CHECK) is defined and
    put FIRST in each service's own smtpd_recipient_restrictions override. A service without an override uses main.cf's list, which has
    SENDERS_CHECK already; a service that does not exist is left alone. Called by gw_group_senders and again by cfg.gromox after it rewrites
    the service lines (cfghelper), only once the senders table exists. True when anything changed (the caller checks and reloads)."""
    h = _h()
    changed = _ensure_setting(x, SENDERS_GATE, SENDERS_CHECK)
    changed = _ensure_word(x, "smtpd_restriction_classes", SENDERS_GATE) or changed
    for svc in SUBMISSION_SERVICES:
        key = f"{svc}/smtpd_recipient_restrictions"
        r = x.run([h.BIN["postconf"], "-P", "-h", key], check=False)
        if r.returncode != 0:   # never leave 587/465 open to every signed-in person without saying so
            raise h.Failed(f"could not read the {svc} service settings (postconf -P); the group senders check is not on submission")
        cur = r.stdout.strip().split(" = ", 1)[-1].strip()
        parts = [v.strip() for v in cur.split(",") if v.strip()]
        if not parts or parts[0] == SENDERS_GATE:
            continue
        x.run([h.BIN["postconf"], "-P", f"{key}=" + ",".join([SENDERS_GATE, *(v for v in parts if v != SENDERS_GATE)])],
              what=f"postconf -P ({svc})")
        changed = True
    return changed


# send as a shared mailbox from a mail app (587/465): postfix allows a sender address only to the logins its sender login map names. gromox's
# own map (cfghelper, mysql-sender-login.cf) names a shared mailbox's own entry only, so a person granted "send as" (gromox sendas.txt, used
# by webmail, MAPI and ActiveSync) was refused there with 553 "not owned by user". This table, looked up FIRST, names each shared mailbox
# with the people who may send as it (agent 0.10.22); it is rebuilt from the mail server's own state after every send-as change.
SENDAS_MAP = "/etc/postfix/ou-sender-logins"
SENDER_LOGIN_MAPS = f"texthash:{SENDAS_MAP},mysql:/etc/postfix/mysql-sender-login.cf"   # no spaces: it is a master.cf "-o" value
SENDAS_HEAD = "# generated by ou-agent (cfg.gw_shared_access): who may send as each shared mailbox; rebuilt from the mail server, do not edit\n"


def ensure_sendas_file() -> bool:
    """The table must exist before a service names it (a missing texthash table makes postfix defer every submission). True when written."""
    h = _h()
    if h.read(SENDAS_MAP) is None:
        h.atomic_write(SENDAS_MAP, SENDAS_HEAD, 0o644)
        return True
    return False


def sendas_body(state: dict, domain: str) -> str:
    """The table from gromox.domain_state: one row per shared mailbox of `domain` that someone may send as. Pure."""
    rows = []
    for b in sorted(state.get("mailboxes") or [], key=lambda b: str(b.get("mail"))):
        mail = str(b.get("mail") or "").lower()
        who = sorted({str(m).lower() for m in ((b.get("members") or {}).get("send_as") or []) if str(m).lower().endswith("@" + domain)})
        if b.get("state") == "shared" and mail.endswith("@" + domain) and who:
            rows.append(f"{mail}\t" + ", ".join([mail, *who]))
    return SENDAS_HEAD + "".join(r + "\n" for r in rows)


def sendas_services(x) -> bool:
    """Make 587/465 look up SENDAS_MAP first (cfg.gromox writes it so from 0.10.22; older service lines are changed here). True when changed."""
    h = _h()
    changed = False
    for svc in SUBMISSION_SERVICES:
        key = f"{svc}/smtpd_sender_login_maps"
        r = x.run([h.BIN["postconf"], "-P", "-h", key], check=False)
        if r.returncode != 0:
            raise h.Failed(f"could not read the {svc} service settings (postconf -P); send as is not available from mail apps")
        cur = r.stdout.strip().split(" = ", 1)[-1].strip()
        if not cur or cur == SENDER_LOGIN_MAPS:   # no service line of its own (main.cf applies, no sender check there) or already done
            continue
        x.run([h.BIN["postconf"], "-P", f"{key}={SENDER_LOGIN_MAPS}"], what=f"postconf -P ({svc})")
        changed = True
    return changed


def sendas_sync(x, domain: str) -> dict:
    """Rebuild SENDAS_MAP from the mail server's state, make sure 587/465 use it, check and reload postfix when anything changed."""
    h = _h()
    _need_mail_server()
    body = sendas_body(as_gromox(x, "gromox.domain_state", {}, domain), domain)
    changed = h.read(SENDAS_MAP) != body
    if changed:
        h.atomic_write(SENDAS_MAP, body, 0o644)
    changed = sendas_services(x) or changed
    if changed:
        x.run([h.BIN["postfix"], "check"], what="postfix check")
        x.run([h.BIN["systemctl"], "reload", "postfix"], what="systemctl reload postfix")
    return {"send_as_rows": body.count("\n") - 1, "changed": changed}


def _drop_member_classes(x, keep: set) -> bool:
    """Remove the restriction classes (and their sender tables) of addresses that are no longer members-only. The sender table no longer
    names them (written before), so nothing refers to a class when it goes. True when anything was removed."""
    h = _h()
    cur = x.run([h.BIN["postconf"], "-h", "smtpd_restriction_classes"], check=False).stdout.strip()
    parts = [v.strip() for v in cur.split(",") if v.strip()]
    gone = [v for v in parts if v.startswith(MEMBERS_PREFIX) and v not in keep]
    if gone:
        x.run([h.BIN["postconf"], "-e", "smtpd_restriction_classes=" + ", ".join(v for v in parts if v not in gone)],
              what="postconf (smtpd_restriction_classes)")
        x.run([h.BIN["postconf"], "-X", *gone], what="postconf -X (old member classes)")
    files = [f for f in (os.listdir(MEMBERS_DIR) if os.path.isdir(MEMBERS_DIR) else [])
             if f.startswith(MEMBERS_PREFIX) and f not in keep]
    for f in files:
        os.unlink(os.path.join(MEMBERS_DIR, f))
    return bool(gone or files)


# ---------------------------------------------------------------- groupware VM runbooks
def gw_mbx_state(p, x):
    return as_gromox(x, "gromox.domain_state", {}, p["domain"])


def gw_aliases(p, x):
    h = _h()
    reload = alias_map(x)   # the lookup first: an alias stored without it would be refused by postfix
    if reload:
        x.run([h.BIN["systemctl"], "reload", "postfix"], what="systemctl reload postfix")
    res = as_gromox(x, "gromox.set_aliases", {"user": p["user"], "aliases": p["aliases"]}, p["domain"])
    if sorted(res.get("aliases", [])) != sorted(p["aliases"]):
        raise h.Failed("the mail server did not store the aliases as requested")
    return {**res, "postfix_map_updated": reload}


def gw_shared_create(p, x):
    h = _h()
    mail = f"{p['name']}@{p['domain']}"
    bind, base = lchelper._ldap_bind()
    if h._ldap_people(x, bind, base, mail) is not None:   # the node's own read-only bind: a person (perhaps without a mailbox yet) has it
        raise h.Failed(f"{mail} belongs to a person in the directory: a shared mailbox needs an address of its own; nothing changed")
    res = as_gromox(x, "gromox.shared_create", {"name": p["name"], "display_name": p["display_name"]}, p["domain"])
    if res.get("mail") != mail or res.get("address_status") != 4:
        raise h.Failed("the mail server did not create the shared mailbox as requested")
    return res


def gw_shared_delete(p, x):
    """Every right and alias goes first (as gromox), then the store is retired like a kept mailbox (as root): nothing is erased. A second run
    after a failed retire continues where the first stopped (suspended, no sign-in identity)."""
    h = _h()
    mail = f"{p['name']}@{p['domain']}"
    st = as_gromox(x, "gromox.shared_state", {"name": p["name"]}, p["domain"])
    if not st.get("exists"):
        return {"mail": mail, "deleted": False, "note": "no mailbox has this address: nothing to delete"}
    if st.get("address_status") == 4:
        as_gromox(x, "gromox.shared_delete", {"name": p["name"]}, p["domain"])
    elif not (st.get("address_status") == 1 and st.get("has_login") is False):
        raise h.Failed(f"{mail} is not a shared mailbox: nothing changed")
    ret = lchelper.gw_retire({"mail": mail}, x)
    sub = sendas_sync(x, p["domain"]) if (h.read(SENDAS_MAP) or SENDAS_HEAD) != SENDAS_HEAD else None   # its send-as row goes too
    return {"mail": mail, "deleted": True, "rights_removed": True, **{k: ret.get(k) for k in ("retired", "kept_as", "store", "note")},
            **({"submission": sub} if sub else {})}


def gw_shared_access(p, x):
    h = _h()
    res = as_gromox(x, "gromox.shared_access", {k: p[k] for k in ("name", "user", "kind", "grant")}, p["domain"])
    who = f"{p['user']}@{p['domain']}"
    if (who in [m.lower() for m in (res.get("members") or {}).get(p["kind"], [])]) != p["grant"]:
        raise h.Failed("the mail server did not apply the change")
    if p["kind"] == "send_as":   # mail apps send through 587/465: postfix must know the right too
        res = {**res, "submission": sendas_sync(x, p["domain"])}
    return res


def gw_quota(p, x):
    h = _h()
    want = {k: p[k] for k in ("send_kb", "receive_kb", "storage_kb")}
    res = as_gromox(x, "gromox.set_quota", {"user": p["user"], **want}, p["domain"])
    if any(res.get(k) != v for k, v in want.items()):
        raise h.Failed("the mail server did not store the size limits as requested")
    return res


# ---------------------------------------------------------------- files VM: personal drive quota
class _Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"action": a.get("action") or "", "id": a.get("id") or "", "inputs": {}}
            self.forms.append(self._cur)
        elif tag == "input" and self._cur is not None and a.get("name") and (a.get("type") or "text").lower() in ("hidden", "text", "password"):
            self._cur["inputs"].setdefault(a["name"], a.get("value") or "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Follows redirects on the sign-in host only; the loopback redirect (the authorization code) is captured, never requested."""
    def __init__(self, host):
        self.host, self.location = host, None

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if newurl.startswith(LOOPBACK):
            self.location = newurl
            return None
        u = urllib.parse.urlsplit(newurl)
        if u.scheme != "https" or u.hostname != self.host:
            raise _h().Failed("the sign-in service redirected to another host: refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def signin(p):
    """(access token, refresh token, issuer) of the deployment administrator, through authorization code + PKCE."""
    h = _h()
    issuer = f"https://{p['auth_host']}/realms/{p['realm']}"
    red = _Redirects(p["auth_host"])
    ctx = ssl.create_default_context()   # system trust incl. the deployment CA (cfg.tls); verification is never turned off
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx),
                                     urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), red)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    q = {"client_id": OC_CLIENT, "response_type": "code", "redirect_uri": LOOPBACK, "scope": "openid profile email", "state": state,
         "code_challenge": challenge, "code_challenge_method": "S256"}

    def go(url, data=None):
        red.location = None
        try:
            with op.open(urllib.request.Request(url, data=urllib.parse.urlencode(data).encode() if data is not None else None), timeout=30) as r:
                return r.status, r.read(1 << 20).decode("utf-8", "replace"), r.geturl()
        except urllib.error.HTTPError as e:
            if red.location:
                return 302, "", red.location
            raise h.Failed(f"the sign-in service answered HTTP {e.code}") from None
        except (urllib.error.URLError, OSError) as e:
            raise h.Failed(f"the sign-in service ({p['auth_host']}) is not reachable from this VM: {type(e).__name__}") from None

    st, page, url = go(f"{issuer}/protocol/openid-connect/auth?{urllib.parse.urlencode(q)}")
    if st != 302:
        f = _Forms()
        f.feed(page)
        form = next((x for x in f.forms if x["id"] == "kc-form-login" or "password" in x["inputs"]), None)
        if form is None or not form["action"]:
            raise h.Failed("the sign-in page has no login form")
        action = urllib.parse.urljoin(url, form["action"])
        if urllib.parse.urlsplit(action).hostname != p["auth_host"]:
            raise h.Failed("the login form posts to another host: refused")
        data = {k: v for k, v in form["inputs"].items() if k not in ("username", "password")}
        st, _page, url = go(action, {**data, "username": p["username"], "password": p["admin_password"], "credentialId": data.get("credentialId", "")})
    got = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query) if st == 302 else {}
    if got.get("state", [""])[0] != state or "code" not in got:
        raise h.Failed(f"the sign-in of {p['username']} was refused (wrong password, locked, or an action is required)")
    st, body, _ = go(f"{issuer}/protocol/openid-connect/token", {"grant_type": "authorization_code", "code": got["code"][0], "redirect_uri": LOOPBACK,
                                                                "client_id": OC_CLIENT, "code_verifier": verifier})
    try:
        tok = json.loads(body)
        return tok["access_token"], tok.get("refresh_token"), (lambda: go(f"{issuer}/protocol/openid-connect/logout",
                                                                         {"client_id": OC_CLIENT, "refresh_token": tok.get("refresh_token") or ""}))
    except (ValueError, KeyError, TypeError):
        raise h.Failed("the sign-in service returned no token") from None


def _graph_http(method, path, token, host, port, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)   # loopback only: the token never leaves the VM
    try:
        hd = {"Authorization": "Bearer " + token, "Host": host, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hd["Content-Type"] = "application/json"
        c.request(method, path, body=data, headers=hd)
        r = c.getresponse()
        return r.status, r.read(4 << 20)
    finally:
        c.close()


def _json(st, body, what):
    if st != 200:
        raise _h().Failed(f"OpenCloud answered HTTP {st} to {what}")
    try:
        j = json.loads(body or b"{}")
    except ValueError:
        raise _h().Failed(f"OpenCloud returned no JSON for {what}") from None
    if not isinstance(j, dict):
        raise _h().Failed(f"unexpected OpenCloud answer for {what}")
    return j


def _drives(call):
    out = {}
    j = _json(*call("GET", "/graph/v1.0/drives?" + urllib.parse.urlencode({"$filter": "driveType eq 'personal'"})), "the drive list")
    for d in j.get("value", []) if isinstance(j.get("value"), list) else []:
        if not isinstance(d, dict):
            continue
        owner = (((d.get("owner") or {}).get("user")) or {}).get("id")
        q = d.get("quota") or {}
        if isinstance(owner, str) and isinstance(d.get("id"), str):
            out[owner] = {"drive_id": d["id"], "total": int(q.get("total") or 0), "used": int(q.get("used") or 0)}
    return out


def oc_quota(p, x, call=None, sign=None):
    h = _h()
    if call is None:
        if h.as_svc(x, [h.BIN["podman"], "container", "exists", lchelper.OC_CONTAINER], check=False).returncode != 0:
            raise h.Failed("OpenCloud does not run on this VM")
        env = lchelper._oc_env(x)
        hp = env.get("PROXY_HTTP_ADDR", "127.0.0.1:9200").rpartition(":")
        port = int(hp[2]) if hp[2].isdigit() else 9200
    token, refresh, logout = (sign or signin)(p)
    for s in (token, refresh):
        if s:
            x.secrets.insert(0, s)       # scrubbed from anything that leaves the helper
    call = call or (lambda m, path, body=None: _graph_http(m, path, token, p["files_host"], port, body))
    try:
        j = _json(*call("GET", "/graph/v1.0/users?" + urllib.parse.urlencode({"$select": "id,onPremisesSamAccountName"})), "the user list")
        uid_of = {u["id"]: u["onPremisesSamAccountName"] for u in (j.get("value") or [])[:MAX_USERS_LISTED]
                  if isinstance(u, dict) and isinstance(u.get("id"), str) and isinstance(u.get("onPremisesSamAccountName"), str)}
        drives = _drives(call)
        done = None
        if p["set"] is not None:
            uid, total = p["set"]["uid"], p["set"]["quota_bytes"]
            oid = next((i for i, n in uid_of.items() if n == uid), None)
            if oid is None:
                raise h.Failed(f"OpenCloud does not know {uid} (locked, or not in the directory): nothing changed")
            d = drives.get(oid)
            if d is None:
                raise h.Failed(f"{uid} has no personal drive yet (it is created at their first sign-in to Files): nothing changed")
            st, _ = call("PATCH", "/graph/v1.0/drives/" + urllib.parse.quote(d["drive_id"], safe=""), {"quota": {"total": total}})
            if st != 200:
                raise h.Failed(f"OpenCloud refused the new size limit (HTTP {st})")
            drives = _drives(call)
            if (drives.get(oid) or {}).get("total") != total:
                raise h.Failed("OpenCloud did not store the size limit as requested")
            done = {"uid": uid, "quota_bytes": total}
    finally:
        try:
            logout()
        except Exception:  # noqa: BLE001  - ending the session is best effort; the token expires on its own
            pass
    return {"drives": sorted(({"uid": uid_of[o], "total": d["total"], "used": d["used"]} for o, d in drives.items() if o in uid_of),
                             key=lambda v: v["uid"]), "set": done}


DISPATCH = {"cfg.gw_mbx_state": gw_mbx_state, "cfg.gw_aliases": gw_aliases, "cfg.gw_shared_create": gw_shared_create,
            "cfg.gw_shared_delete": gw_shared_delete, "cfg.gw_shared_access": gw_shared_access, "cfg.gw_quota": gw_quota, "cfg.oc_quota": oc_quota,
            "cfg.gw_lists": gw_lists, "cfg.gw_group_mail": gw_group_mail,
            "cfg.gw_group_senders": gw_group_senders}
