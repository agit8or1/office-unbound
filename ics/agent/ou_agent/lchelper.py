"""Node-side executor of the DEPROVISIONING runbooks (lcspec.py), dispatched by cfghelper (root, ou-rb-cfg@<rid>.service) after the request was
validated again. Every call uses the products' own interfaces; nothing here edits a product's data store behind its back:

  kc_logout    Keycloak admin REST API on 127.0.0.1:8080 (the same admin-cli path as cfg.keycloak_realm): POST users/{id}/logout (ends every
               session and sets the user's not-before, so refresh tokens issued earlier are refused) + DELETE users/{id}/consents/{client}
               for every client (revokes offline tokens); then counts again and fails when a session survived.
  oc_revoke    OpenCloud's auth-app service: its CLI can only `create`; list/delete exist only as the user's own API (GET/DELETE /auth-app/tokens).
               As in the lab-proven helper (docs/status/lifecycle-gaps-results.md section 1) a 300 s temporary token is minted with the CLI
               (machine-auth impersonation, the CLI's own mechanism), every other token is deleted, the list is read again and the temporary token
               is deleted last. The deployed OpenCloud does NOT run the auth-app service (catalog templates/files/opencloud.env sets neither
               OC_ADD_RUN_SERVICES=auth-app nor PROXY_ENABLE_APP_AUTH=true): then no app token can exist and the result says so.
  gw_sessions  IMAP: gromox-event `USER-KICK <mail> *` (patch 0002 in every Office Unbound gromox build): gromox-imap closes the sessions the
               person authenticated before the kick and logs it; no log line = not acknowledged = reported, never claimed.
               ActiveSync: grommunio-sync's own inter-process signal. Every running Ping/Sync-with-wait request registers itself in the redis hash
               `grommunio-sync:pingtracking` (key "<device>|-|<login>", value {"pid:<n>": <start>}); a request ends itself (OBSOLETE_CONNECTION)
               at its next check when a NEWER entry exists (PingTracking::DoForcePingTimeout). One newer entry per running request of the person
               ends them within PING_INTERVAL (30 s) or, when less than 60 s are left anyway, at their own end. Requests started later are
               unaffected (re-enable works). Every other EAS command authenticates per request and is refused once the account is locked.
  gw_devices   read only: grommunio-sync's device list (redis `grommunio-sync:userdevices`) + Gromox `user_devices`/`user_device_history`.
  gw_wipe      the admin-api wipe contract grommunio-sync reads (`user_devices.status = 2` + history row, provisioning-cache entry dropped so the
               device must Provision and gets RemoteWipe), for NAMED devices only; refused unless the node serves that contract
               (cfg.gromox eas_wipe: ou-wipe-api + PROVISIONING on).
  gw_mailboxes read only: the domain's rows of Gromox's own user table (address and state), no content.
  gw_retire    a deleted person's mailbox is kept (directory.account.delete never erases mail) and holds the address: a new person with the
               same user name is refused ("linked to another directory entry"). Retiring frees the address WITHOUT erasing anything:
               refused while the directory (read here with the node's own read-only bind from ldap_adaptor.cfg) still has an entry with
               the address; the row is set to deleted first (no delivery, no login), midb (X-UNLD) and exmdb (gromox-mbop unload) drop
               their cached store, the store directory moves to /var/lib/gromox/retired/ and the row is renamed <local>+retired-<time>@<domain>
               (a name no directory person can have). A later mailbox for the address starts empty."""
import json
import os
import socket
import time
import urllib.parse

from .proto import Reject

OC_CONTAINER = "ou-files-opencloud"           # guestspec.unit_base("files", "opencloud")
OC_CONFIG_VOLUME = "ou-files-config"
OC_ENTRYPOINT = "/usr/local/bin/ou-opencloud-entrypoint"   # loads ou.env, then runs `opencloud <args>` (blueprints/build/oci/idfiles/opencloud)
OC_TEMP_TTL = 300
EVENT_SOCK = "/run/gromox/event.sock"
REDIS_CLI = "/usr/bin/redis-cli"
JOURNALCTL = "/usr/bin/journalctl"
PING_HASH, DEVICES_HASH, PROVCACHE_HASH = "grommunio-sync:pingtracking", "grommunio-sync:userdevices", "grommunio-sync:provisioningcache"
END_MARK = "pid:ou-ics-end"
SYNC_CONFIG = "/etc/grommunio-sync/config.php"
WIPE_UNIT = "ou-wipe-api"
STATUS_NAMES = {0: "none", 1: "ok", 2: "wipe_pending", 4: "wipe_delivered", 8: "wiped_acknowledged", 16: "account_wipe_pending",
                32: "account_wipe_delivered", 64: "account_wiped_acknowledged"}
MAX_DEVICES_LISTED = 50
GX_USERS_DIR = "/var/lib/gromox/user"           # = cfghelper.GX_USERS
RETIRED_DIR = "/var/lib/gromox/retired"
MIDB_ADDR = ("::1", 5555)                      # gromox midb's default midb_listen (cfg.gromox does not change it)
LDAP_CFG = "/etc/gromox/ldap_adaptor.cfg"      # written by cfg.gromox: the node's read-only directory bind
MBOP = "/usr/sbin/gromox-mbop"
ADDRESS_STATE = {0: "active", 1: "suspended", 2: "out_of_date", 3: "deleted", 4: "shared", 5: "contact"}
MAX_MAILBOXES_LISTED = 2000


def _h():
    from . import cfghelper   # lazy: cfghelper imports this module
    return cfghelper


def failed_types():
    """cfghelper runs as __main__ (`python3 -m ou_agent.cfghelper`), so the cfghelper this module imports is a second copy with its own
    Failed class: the helper's main() catches both (an uncaught one would be reported by type name only)."""
    return (_h().Failed,)


# ---------------------------------------------------------------- cfg.kc_logout (identity VM)
def kc_logout(p, x):
    h = _h()
    h._kc_ready(deadline=60)
    tok = h._kc("POST", "/realms/master/protocol/openid-connect/token",
                form={"grant_type": "password", "client_id": "admin-cli", "username": h.KC_ADMIN_USER, "password": p["admin_password"]})["access_token"]
    base = f"/admin/realms/{p['realm']}"

    def lookup():
        found = [u for u in (h._kc("GET", f"{base}/users?" + urllib.parse.urlencode({"username": p["username"], "exact": "true"}), tok) or [])
                 if isinstance(u, dict) and str(u.get("username", "")).lower() == p["username"]]
        return urllib.parse.quote(str(found[0]["id"]), safe="") if found else None

    uid = lookup()
    out = {"username": p["username"], "found": uid is not None, "sessions_ended": 0, "consents_revoked": [], "remaining_sessions": 0}
    if uid is None:
        return out   # never signed in through Keycloak, or already gone with the directory entry: nothing to end
    # A user federated from the directory can vanish between the search and the next call: Keycloak drops its local copy when the directory
    # entry it was linked to no longer matches (a username deleted and created again; found live 2026-12-04) and answers 404. Look again: gone
    # means no user and so no session (Keycloak removes a user's sessions with it); a new id is used as such. Never assumed after one look.
    for _ in range(3):
        sessions = h._kc("GET", f"{base}/users/{uid}/sessions", tok, ok=(200, 404))
        if sessions is not None:
            break
        uid = lookup()
        if uid is None:
            out.update(found=False, note="the Keycloak user was removed when its directory link no longer matched: it holds no session")
            return out
    else:
        raise h.Failed(f"keycloak answered 404 for the sessions of {p['username']} three times")
    out["sessions_ended"] = len(sessions)
    h._kc("POST", f"{base}/users/{uid}/logout", tok)
    for cons in h._kc("GET", f"{base}/users/{uid}/consents", tok) or []:
        cid = cons.get("clientId") if isinstance(cons, dict) else None
        if isinstance(cid, str) and cid:
            h._kc("DELETE", f"{base}/users/{uid}/consents/{urllib.parse.quote(cid, safe='')}", tok, ok=(200, 204, 404))
            out["consents_revoked"].append(cid)
    out["remaining_sessions"] = len(h._kc("GET", f"{base}/users/{uid}/sessions", tok) or [])
    left = h._kc("GET", f"{base}/users/{uid}/consents", tok) or []
    if out["remaining_sessions"] or left:
        raise h.Failed(f"keycloak still holds {out['remaining_sessions']} session(s) and {len(left)} consent(s) of {p['username']}")
    return out


# ---------------------------------------------------------------- cfg.oc_revoke (files VM)
def _oc_env(x):
    """The deployment's OpenCloud settings (ou.env in the config volume, written by cfg.volume_files; KEY=VALUE, no secret)."""
    h = _h()
    r = h.as_svc(x, [h.BIN["podman"], "volume", "inspect", "--format", "{{.Mountpoint}}", OC_CONFIG_VOLUME], check=False)
    path = os.path.join(r.stdout.strip(), "ou.env") if r.returncode == 0 and r.stdout.strip().startswith("/") else None
    text = h.read(path) if path else None
    if text is None:
        raise h.Failed("the OpenCloud configuration (ou.env) was not found on this VM")
    env = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep and not line.startswith("#"):
            env[k.strip()] = v.strip()
    return env


def _oc_http(method, path, uid, token, host_header, port):
    import base64
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)   # loopback only: the temporary token never leaves the VM
    try:
        auth = base64.b64encode(f"{uid}:{token}".encode()).decode()
        c.request(method, path, headers={"Authorization": "Basic " + auth, "Host": host_header, "Accept": "application/json"})
        r = c.getresponse()
        return r.status, r.read(1 << 20)
    finally:
        c.close()


def oc_revoke(p, x, http=None):
    h = _h()
    uid = p["uid"]
    if h.as_svc(x, [h.BIN["podman"], "container", "exists", OC_CONTAINER], check=False).returncode != 0:
        raise h.Failed("OpenCloud does not run on this VM")
    env = _oc_env(x)
    services = {s.strip() for k in ("OC_ADD_RUN_SERVICES", "OC_RUN_SERVICES") for s in env.get(k, "").split(",") if s.strip()}
    out = {"uid": uid, "app_tokens_enabled": "auth-app" in services, "resolved": None, "listed": 0, "revoked": 0, "remaining": 0}
    if "auth-app" not in services:
        out["note"] = "this deployment does not run OpenCloud's app-token service: no app token can exist"
        return out
    if env.get("PROXY_ENABLE_APP_AUTH", "").lower() != "true":
        # the service runs but the proxy accepts no app token: they are unusable, and the user's own list/delete API is unreachable as well
        raise h.Failed("OpenCloud app tokens are issued here but the proxy does not accept them (PROXY_ENABLE_APP_AUTH): cannot list or revoke")
    hp = env.get("PROXY_HTTP_ADDR", "127.0.0.1:9200").rpartition(":")
    port = int(hp[2]) if hp[2].isdigit() else 9200
    hosth = urllib.parse.urlparse(env.get("OC_URL", "")).netloc or "localhost"
    r = h.as_svc(x, [h.BIN["podman"], "exec", OC_CONTAINER, OC_ENTRYPOINT, "auth-app", "create", "--user-name", uid, "--expiration", f"{OC_TEMP_TTL}s"],
                 check=False, timeout=60)
    tmp = None
    for line in r.stdout.splitlines():
        if line.strip().startswith("token:"):
            tmp = line.split("token:", 1)[1].strip()
    if tmp:
        x.secrets.insert(0, tmp)       # scrubbed from anything that leaves the helper
    if r.returncode != 0 or not tmp:
        # a locked or deleted person cannot be resolved by OpenCloud (its LDAP filter excludes them): their tokens are refused while locked
        out["resolved"] = False
        out["note"] = "OpenCloud cannot resolve this person (locked or not in the directory): nothing was revoked; tokens are refused while the person is locked"
        return out
    out["resolved"] = True
    call = http or (lambda m, path: _oc_http(m, path, uid, tmp, hosth, port))

    def listing():
        st, body = call("GET", "/auth-app/tokens")
        if st != 200:
            raise h.Failed(f"OpenCloud app-token list answered HTTP {st}")
        items = json.loads(body or b"[]")
        if not isinstance(items, list) or not all(isinstance(t, dict) and isinstance(t.get("token"), str) for t in items):
            raise h.Failed("unexpected OpenCloud app-token list")
        return items

    def expiry(t):
        from datetime import datetime
        try:
            return datetime.fromisoformat(str(t.get("expiration_date", "")).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0

    before = listing()
    out["listed"] = len(before)
    now = time.time()
    mine = min(before, key=lambda t: abs(expiry(t) - (now + OC_TEMP_TTL))) if before else None   # the temporary token: deleted last
    for t in before:
        if t is mine:
            continue
        st, _ = call("DELETE", "/auth-app/tokens?" + urllib.parse.urlencode({"token": t["token"]}))
        if st != 200:
            raise h.Failed(f"OpenCloud app-token delete answered HTTP {st}")
        out["revoked"] += 1
    out["remaining"] = len(listing()) - (1 if mine else 0)
    if mine is not None:
        call("DELETE", "/auth-app/tokens?" + urllib.parse.urlencode({"token": mine["token"]}))
    st, _ = call("GET", "/auth-app/tokens")
    out["temp_token_dead"] = st == 401
    if out["remaining"] or not out["temp_token_dead"]:
        raise h.Failed(f"OpenCloud app tokens not fully revoked: {out['remaining']} left, temporary token dead: {out['temp_token_dead']}")
    return out


# ---------------------------------------------------------------- cfg.gw_sessions (groupware VM)
def _redis(x, *args, check=True):
    return x.run([REDIS_CLI, "--raw", *args], timeout=15, check=check, what="redis-cli")


def _user_keys(x, mail):
    """pingtracking fields of this person's running requests: "<device>|-|<login>" with login = the address or its local part."""
    who = {mail.lower(), mail.split("@")[0].lower()}
    out = []
    for f in _redis(x, "HKEYS", PING_HASH).stdout.splitlines():
        dev, sep, login = f.partition("|-|")
        if sep and login.lower() in who and dev:
            out.append(f)
    return out


def imap_kick(mail, x, sock_path=EVENT_SOCK, ack_timeout=4.0):
    """(sent, acknowledged). The event bus answers TRUE for any listener set, so only gromox-imap's own log line proves it acted."""
    since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 1))
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(sock_path)
        f = s.makefile("rw", newline="")
        if f.readline().strip() != "OK":
            raise _h().Failed("gromox-event: unexpected greeting")
        for line in ("ID ou-ics", f"USER-KICK {mail} *"):
            f.write(line + "\r\n")
            f.flush()
            if f.readline().strip() != "TRUE":
                raise _h().Failed(f"gromox-event refused {line.split()[0]}")
        f.write("QUIT\r\n")
        f.flush()
    except OSError as e:
        raise _h().Failed(f"gromox-event is not reachable ({type(e).__name__})") from None
    finally:
        s.close()
    want = f"USER-KICK received for {mail}".lower()
    t0 = time.time()
    while True:
        log = x.run([JOURNALCTL, "-u", "gromox-imap.service", "--since", since, "--no-pager", "-q", "-o", "cat"], check=False, timeout=15).stdout
        if any(want in ln.lower() for ln in log.splitlines()):
            return True, True
        if time.time() - t0 >= ack_timeout:
            return True, False
        time.sleep(0.25)


def eas_end(mail, x, now=None):
    """Adds one newer ping-tracking entry to each running ActiveSync Ping/Sync request of the person (see the module docstring)."""
    now = time.time() if now is None else now
    n = 0
    for f in _user_keys(x, mail):
        raw = _redis(x, "HGET", PING_HASH, f).stdout.strip()
        try:
            cur = json.loads(raw) if raw else {}
        except ValueError:
            continue
        if not isinstance(cur, dict) or not any(k != END_MARK for k in cur):
            continue                      # no running request on this device (only an old mark of ours)
        cur[END_MARK] = round(now + 1, 4)
        _redis(x, "HSET", PING_HASH, f, json.dumps(cur, separators=(",", ":")))
        n += 1
    return n


def gw_sessions(p, x):
    mail = p["mail"]
    sent, ack = imap_kick(mail, x)
    out = {"mail": mail, "imap": {"kick_sent": sent, "acknowledged": ack}, "activesync": {"requests_signalled": eas_end(mail, x)}}
    if not ack:
        raise _h().Failed("no gromox-imap acknowledged USER-KICK (not running, or a build without patch 0002): open IMAP sessions may remain")
    return out


# ---------------------------------------------------------------- cfg.gw_devices / cfg.gw_wipe (groupware VM)
def _known(x, mail):
    raw = _redis(x, "HGET", DEVICES_HASH, mail, check=False).stdout.strip()
    try:
        j = json.loads(raw) if raw else {}
    except ValueError:
        j = {}
    from .lcspec import DEVICE_RE
    return {d: int(t) for d, t in j.items() if isinstance(d, str) and DEVICE_RE.fullmatch(d) and isinstance(t, (int, float))} if isinstance(j, dict) else {}


def _rows(x, sql):
    out = _h()._sql(x, sql, "email", what="device state")
    return [ln.split("\t") for ln in out.splitlines() if ln.strip()]


def _user_id(x, mail):
    r = _rows(x, f"SELECT id FROM users WHERE username = {_h()._q(mail)};")
    return int(r[0][0]) if r and r[0][0].isdigit() else None


def _state(x, mail, uid):
    known = _known(x, mail)
    have = {}
    if uid is not None:
        for i, d, s in _rows(x, f"SELECT id, device_id, status FROM user_devices WHERE user_id = {uid};"):
            have[d] = (int(i), int(s))
    out = []
    for d in sorted(set(known) | set(have))[:MAX_DEVICES_LISTED]:
        did, st = have.get(d, (None, 0))
        hist = []
        if did is not None:
            hist = [{"time": int(t), "remote_ip": ip, "status": int(s), "name": STATUS_NAMES.get(int(s), s)}
                    for t, ip, s in _rows(x, "SELECT UNIX_TIMESTAMP(time), remote_ip, status FROM user_device_history "
                                             f"WHERE user_device_id = {did} ORDER BY id DESC LIMIT 6;")]
        out.append({"device": d, "last_sync": known.get(d), "status": st, "status_name": STATUS_NAMES.get(st, str(st)), "history": hist})
    return out


def wipe_ready(x):
    """(ready, reason): grommunio-sync asks the local wipe contract and provisioning is on (cfg.gromox eas_wipe)."""
    h = _h()
    t = h.read(SYNC_CONFIG) or ""
    import re
    if not re.search(r"define\('PROVISIONING',\s*true\);", t):
        return False, "ActiveSync provisioning is off on this groupware node, so a device can never be told to wipe"
    if not re.search(r"define\('ADMIN_API_WIPE_ENDPOINT',\s*'http://\[::1\]:8080/[A-Za-z0-9_-]{32,128}/api/v1/service/wipe/'\);", t):
        return False, "grommunio-sync is not connected to the local wipe service"
    if x.run([h.BIN["systemctl"], "is-active", WIPE_UNIT], check=False).stdout.strip() != "active":
        return False, "the local wipe service (ou-wipe-api) is not running"
    return True, None


def gw_devices(p, x):
    ready, why = wipe_ready(x)
    mail = p["mail"]
    return {"mail": mail, "devices": _state(x, mail, _user_id(x, mail)), "wipe_available": ready, **({"wipe_unavailable_reason": why} if why else {})}


def gw_wipe(p, x):
    h = _h()
    mail = p["mail"]
    ready, why = wipe_ready(x)
    if not ready:
        raise h.Failed("remote wipe is not set up on this groupware node: " + why + " (update the deployment: groupware configuration 5)")
    uid = _user_id(x, mail)
    if uid is None:
        raise h.Failed(f"{mail} has no mailbox on this node")
    known = _known(x, mail)
    have = {d: (int(i), int(s)) for i, d, s in _rows(x, f"SELECT id, device_id, status FROM user_devices WHERE user_id = {uid};")}
    unknown = [d for d in p["devices"] if d not in known and d not in have]
    if unknown:   # nothing is changed when one named device is not this person's
        raise Reject("bad_params", "not a device of this person: " + ", ".join(unknown))
    requested, kept = [], []
    sql = []
    for d in p["devices"]:
        if d in have and have[d][1] in (2, 4):
            kept.append(d)                # already requested / delivered: the history keeps the first request
            continue
        if d in have:
            sql.append(f"UPDATE user_devices SET status = 2 WHERE id = {have[d][0]};")
            sql.append(f"INSERT INTO user_device_history (user_device_id, remote_ip, status) VALUES ({have[d][0]}, 'ou-ics', 2);")
        else:
            sql.append(f"INSERT INTO user_devices (user_id, device_id, status) VALUES ({uid}, {h._q(d)}, 2);")
            sql.append("INSERT INTO user_device_history (user_device_id, remote_ip, status) VALUES (LAST_INSERT_ID(), 'ou-ics', 2);")
        requested.append(d)
    if sql:
        h._sql(x, "START TRANSACTION;\n" + "\n".join(sql) + "\nCOMMIT;\n", "email", what="wipe request")
    for d in requested:   # the device must Provision at its next command (HTTP 449 / status 142) and is answered RemoteWipe
        for login in (mail, mail.split("@")[0]):
            _redis(x, "HDEL", PROVCACHE_HASH, f"{d}|-|{login}", check=False)
    return {"mail": mail, "requested": requested, "already_pending": kept, "devices": _state(x, mail, uid)}


# ---------------------------------------------------------------- cfg.gw_mailboxes / cfg.gw_retire (groupware VM)
def gw_mailboxes(p, x):
    h = _h()
    dom = p["domain"]
    out = h._sql(x, "SELECT u.username, u.address_status FROM users u JOIN domains d ON d.id = u.domain_id "
                    f"WHERE d.domainname = {h._q(dom)} ORDER BY u.username LIMIT {MAX_MAILBOXES_LISTED + 1};", "email", what="mailbox list")
    boxes = []
    for ln in out.splitlines():
        name, _, st = ln.partition("\t")
        if not name.endswith("@" + dom) or not st.strip().isdigit():
            continue
        state = "retired" if "+retired-" in name else ADDRESS_STATE.get(int(st) & 0x0F, "other")
        boxes.append({"mail": name, "state": state})
    return {"domain": dom, "mailboxes": boxes[:MAX_MAILBOXES_LISTED], "truncated": len(boxes) > MAX_MAILBOXES_LISTED}


def _ldap_bind():
    """The node's own read-only directory bind (cfg.gromox wrote it for gromox's authentication): no secret travels with the request."""
    h = _h()
    kv = {}
    for ln in (h.read(LDAP_CFG) or "").splitlines():
        k, sep, v = ln.partition("=")
        if sep and not k.startswith("#"):
            kv[k.strip()] = v.strip()
    url, base, pw = kv.get("ldap_host", ""), kv.get("ldap_search_base", ""), kv.get("ldap_bind_pass", "")
    if not (url.startswith("ldaps://") and base.startswith("ou=people,") and pw):
        raise h.Failed("this node's directory settings (cfg.gromox ldap_adaptor.cfg) are missing or not LDAPS: nothing changed")
    return {"ldap_host": url[len("ldaps://"):], "bind_password": pw}, base[len("ou=people,"):]


def midb_unload(md, addr=None, timeout=5.0):
    """midb X-UNLD <store-dir>: 'unloaded' / 'not_loaded' / 'not_running'; a store in use (an IMAP/POP3 session holds it) fails."""
    try:
        s = socket.create_connection(addr or MIDB_ADDR, timeout=timeout)
    except OSError:
        return "not_running"   # nothing cached: midb opens stores only while it runs
    try:
        f = s.makefile("rb")
        hello = f.readline(256).decode("ascii", "replace").strip()   # midb greets every connection with "OK" (0.10.15 read it as the answer)
        if hello != "OK":
            raise _h().Failed(f"midb did not greet as expected: {hello[:60]!r}")
        s.sendall(f"X-UNLD {md}\r\n".encode())
        ans = f.readline(256).decode("ascii", "replace").strip()
    finally:
        s.close()
    if ans.startswith("TRUE"):
        return "unloaded"
    if ans == "FALSE 11":
        return "not_loaded"
    if ans == "FALSE 12":
        raise _h().Failed("the mailbox's IMAP index is in use (an open IMAP or POP3 session): try again in a few minutes")
    raise _h().Failed(f"midb refused to unload the mailbox: {ans[:60]!r}")


def gw_retire(p, x, now=None):
    h = _h()
    mail = p["mail"]
    local, dom = mail.split("@")
    bind, base = _ldap_bind()
    if h._ldap_people(x, bind, base, mail) is not None:
        raise h.Failed(f"{mail} still belongs to a person in the directory: only the mailbox of a deleted person can be retired; nothing changed")
    rows = [ln.split("\t") for ln in h._sql(x, f"SELECT id, maildir FROM users WHERE username = {h._q(mail)};", "email",
                                            what="mailbox row").splitlines() if ln.strip()]
    if not rows:
        return {"mail": mail, "retired": False, "note": "no mailbox has this address: it is free already"}
    uid, md = rows[0][0], rows[0][1] if len(rows[0]) > 1 else ""
    if not uid.isdigit() or os.path.realpath(md) != os.path.join(GX_USERS_DIR, mail) or not os.path.isdir(md):
        raise h.Failed(f"the mailbox of {mail} is not where cfg.gromox puts it ({GX_USERS_DIR}/{mail}): nothing changed")
    stamp = time.strftime("%Y%m%d%H%M%S", time.gmtime(now))
    kept_as = f"{local}+retired-{stamp}@{dom}"
    dest = os.path.join(RETIRED_DIR, f"{mail}-{stamp}")
    if os.path.lexists(dest):
        raise h.Failed("a retired copy with this time stamp exists already: try again in a second")
    # 1. no delivery and no sign-in for the address from now on (gromox: AF_USER_DELETED)
    h._sql(x, f"UPDATE users SET address_status = 3 WHERE id = {int(uid)};", "email", what="mailbox state")
    # 2. the cached stores: midb (IMAP index) and exmdb (the store itself), so nothing keeps the old files open under the old path
    midb = midb_unload(md)
    x.run([MBOP, "-d", md, "unload"], timeout=60, what="gromox-mbop unload")
    # 3. the store moves aside (same file system), 4. the row gets a name no directory person can have
    os.makedirs(RETIRED_DIR, mode=0o700, exist_ok=True)
    os.chmod(RETIRED_DIR, 0o700)
    os.rename(md, dest)
    try:
        h._sql(x, f"UPDATE users SET username = {h._q(kept_as)}, maildir = {h._q(dest)} WHERE id = {int(uid)};", "email", what="mailbox rename")
    except Exception:
        os.rename(dest, md)   # the row still names the old place: put the store back (it stays deleted-state, nothing lost)
        raise
    return {"mail": mail, "retired": True, "kept_as": kept_as, "store": dest, "midb": midb,
            "note": "nothing was erased: the store is kept under " + RETIRED_DIR + "; a new mailbox for the address starts empty"}


DISPATCH = {"cfg.kc_logout": kc_logout, "cfg.oc_revoke": oc_revoke, "cfg.gw_sessions": gw_sessions, "cfg.gw_devices": gw_devices, "cfg.gw_wipe": gw_wipe,
            "cfg.gw_mailboxes": gw_mailboxes, "cfg.gw_retire": gw_retire}
