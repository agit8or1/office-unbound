#!/usr/bin/env python3
"""Office Unbound PBX provisioner: the directory -> Asterisk PJSIP endpoints, dialplan and voicemail (telephony deployed by the ICS, P6.3).

Who gets a phone: every person of the organisation (member of the directory group named in the config, `mail-users`) that is not locked
(`pwdAccountLockedTime` absent). Built-in accounts (`ou-*`) never do. Extensions are allocated HERE, not read from the directory: the
directory's `telephoneNumber` is a field people edit themselves (portal profile), so it must not decide who rings where. An allocated
extension stays with the person while they exist and is freed when they leave or are locked; it is never handed to someone else while held.

  ou-pbx sync      re-read the directory, rewrite <ast_dir>/{pjsip_ou,extensions_ou,voicemail_ou}.conf, reload only what changed; credentials
                   of people who left, were locked or expired are dropped and their registrations and live calls ended.
  ou-pbx list      no secrets.

Credentials: only md5_cred = MD5(user:realm:password) is stored (Asterisk `auth_type=md5`); the clear password is returned to the caller once
and never written to disk or logs. Web credentials expire (`expires`): sync() drops them. Voicemail PINs are random and never shown; a person
reaches their own voicemail from their own (authenticated) phone with *97.

Fail-static: if the directory is unreachable or the answer looks wrong, sync raises and leaves the running configuration untouched.
Config: JSON at $OU_PBX_CONF (written by the ICS, configure.telephony_runbooks). The directory bind password: $OU_LDAP_BIND_PASSWORD
(a podman secret)."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time

CONF = os.environ.get("OU_PBX_CONF", "/var/lib/ou-pbx/site/ou-pbx.json")
EXT_FIRST, EXT_LAST = 1001, 8999
EXT_RE = re.compile(r"^[1-8][0-9]{3}$")
UID_RE = re.compile(r"^[a-z][a-z0-9._-]{0,62}$")
DEV_RE = re.compile(r"^[a-z]{2,10}$")
DEVICE_KINDS = ("web",)                       # beta: the browser phone only (desk/native phones need SIP over TLS on the PBX: not offered yet)
EMERGENCY = ("112", "911", "999", "110", "933", "000", "119")
_NAME_BAD = re.compile(r"[^\w .'\-]", re.U)

_cfg = None


def cfg():
    global _cfg
    if _cfg is None:
        with open(CONF) as f:
            _cfg = json.load(f)
    return _cfg


def log(msg):
    print("[ou-pbx] " + msg, file=sys.stderr, flush=True)


def safe_name(name, uid):
    """Display name for caller id and voicemail.conf: letters, digits, space . ' - only (`,` `;` `|` `=` `"` newlines would shift
    voicemail.conf fields or comment out the rest of a line)."""
    n = _NAME_BAD.sub("", str(name or ""))[:60].strip()
    return n or uid


# ---------------------------------------------------------------- directory
def ldap_people():
    """{uid: {uid, mail, name, locked}} of the organisation's people. Raises on any directory error (fail-static)."""
    import ldap3
    c = cfg()["ldap"]
    tls = ldap3.Tls(ca_certs_file=c["ca"], validate=ssl.CERT_REQUIRED)
    srv = ldap3.Server(c["host"], port=int(c.get("port", 636)), use_ssl=True, tls=tls, connect_timeout=5)
    pw = os.environ.get("OU_LDAP_BIND_PASSWORD", "")
    if not pw:
        raise RuntimeError("no directory bind password (OU_LDAP_BIND_PASSWORD)")
    conn = ldap3.Connection(srv, c["bind_dn"], pw, auto_bind=True, receive_timeout=10)
    try:
        flt = "(&(objectClass=inetOrgPerson)(memberOf=%s))" % ldap3.utils.conv.escape_filter_chars(c["group_dn"])
        conn.search(c["people_dn"], flt, attributes=["uid", "mail", "displayName", "cn", "pwdAccountLockedTime"])
        if conn.result.get("result") != 0:
            raise RuntimeError("directory search failed: %s" % conn.result.get("description"))
        out = {}
        for e in conn.entries:
            uid = str(e.uid.value or "")
            if not UID_RE.match(uid) or uid.startswith("ou-"):
                continue
            name = str(e.displayName.value or e.cn.value or uid)
            out[uid] = {"uid": uid, "mail": str(e.mail.value or ""), "name": safe_name(name, uid), "locked": bool(e.pwdAccountLockedTime.values)}
        return out
    finally:
        conn.unbind()


# ---------------------------------------------------------------- state
def _state_path():
    return os.path.join(cfg()["state_dir"], "devices.json")


class Lock:
    def __enter__(self):
        os.makedirs(cfg()["state_dir"], exist_ok=True)
        self.f = open(os.path.join(cfg()["state_dir"], "lock"), "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)

    def __exit__(self, *a):
        self.f.close()


def load_state():
    try:
        with open(_state_path()) as f:
            st = json.load(f)
    except FileNotFoundError:
        st = {}
    for k in ("devices", "vm_pin", "ext"):
        st.setdefault(k, {})
    return st


def _atomic(path, data, mode):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def save_state(st):
    _atomic(_state_path(), json.dumps(st, indent=1, sort_keys=True), 0o600)


def md5_cred(user, realm, password):
    return hashlib.md5(("%s:%s:%s" % (user, realm, password)).encode()).hexdigest()   # noqa: S324 (SIP digest: what SIP offers)


def allocate(people, st):
    """Extensions: keep every existing one of a person still present and unlocked, free the rest, give newcomers the lowest free number
    (in uid order, so the result does not depend on directory order)."""
    active = {u for u, p in people.items() if not p["locked"]}
    st["ext"] = {u: e for u, e in st["ext"].items() if u in active and EXT_RE.match(e)}
    used = set(st["ext"].values())
    free = (str(n) for n in range(EXT_FIRST, EXT_LAST + 1) if str(n) not in used)
    for u in sorted(active - set(st["ext"])):
        n = next(free, None)
        if n is None:
            log("no free extension for %s" % u)
            break
        st["ext"][u] = n
    return st["ext"]


# ---------------------------------------------------------------- rendering
def render(people, st):
    c = cfg()
    realm = c["realm"]
    pj, dp, vm, endpoints = [], [], [], []
    dp.append("; GENERATED by ou-pbx sync - do not edit. Source: the directory (members of the organisation).\n[ou-internal]")
    dp.append("; internal-only: no outside line exists in this context. Emergency numbers are trapped (see ou-emergency).")
    dp.append("exten => 600,1,NoOp(echo test)\n same => n,Answer()\n same => n,Echo()\n same => n,Hangup()")
    dp.append("exten => *97,1,Answer()\n same => n,VoiceMailMain(${CALLERID(num)}@ou,s)\n same => n,Hangup()")
    for n in EMERGENCY:
        dp.append("exten => %s,1,Goto(ou-emergency,s,1)" % n)
    vm.append("; GENERATED by ou-pbx sync\n[general]\nformat=wav49\nattach=no\nmaxsecs=120\nminsecs=3\nmaxsilence=2\nsilencethreshold=128\n"
              "maxmsg=50\n\n[ou]")
    for uid in sorted(st["ext"]):
        p, ext = people[uid], st["ext"][uid]
        names = []
        for dev, rec in sorted(st["devices"].get(uid, {}).items()):
            if rec.get("expires") and rec["expires"] <= time.time():
                continue
            ep = "%s.%s" % (uid, dev)
            names.append(ep)
            endpoints.append(ep)
            cid = '"%s" <%s>' % (p["name"], ext)
            pj.append("[%s]\ntype=auth\nauth_type=md5\nusername=%s\nmd5_cred=%s\nrealm=%s\n" % (ep, ep, rec["md5"], realm))
            pj.append("[%s]\ntype=aor\nmax_contacts=1\nremove_existing=yes\nminimum_expiration=60\nmaximum_expiration=3600\ndefault_expiration=600\n" % ep)
            pj.append("[%s]\ntype=endpoint\ncontext=ou-internal\ndisallow=all\nallow=opus,ulaw,alaw\naors=%s\nauth=%s\ncallerid=%s\ndirect_media=no\n"
                      "rtp_symmetric=yes\nforce_rport=yes\nrewrite_contact=yes\ntrust_id_inbound=no\nsend_pai=no\ndevice_state_busy_at=1\n"
                      "webrtc=yes\ndtls_auto_generate_cert=yes\ntransport=transport-ws\n" % (ep, ep, ep, cid))
        dial = "&".join("PJSIP/" + n for n in names)
        pin = st["vm_pin"].setdefault(uid, "%06d" % secrets.randbelow(10**6))
        if dial:
            dp.append("exten => %s,1,NoOp(call to %s)\n same => n,Dial(%s,25,Tt)\n same => n,VoiceMail(%s@ou,u)\n same => n,Hangup()" % (ext, uid, dial, ext))
        else:
            dp.append("exten => %s,1,NoOp(call to %s: no phone signed in)\n same => n,Answer()\n same => n,VoiceMail(%s@ou,u)\n same => n,Hangup()" % (ext, uid, ext))
        vm.append("%s => %s,%s,,,attach=no" % (ext, pin, p["name"]))
    dp.append("\n[ou-emergency]\n; EMERGENCY CALLING IS NOT AVAILABLE ON THIS SYSTEM (no outside line). Tell the caller; never ring silently.\n"
              "exten => s,1,NoOp(EMERGENCY NUMBER DIALLED from ${CALLERID(all)} - NOT CONNECTED)\n"
              " same => n,Log(WARNING,EMERGENCY number dialled by ${CALLERID(all)}: not connected)\n"
              " same => n,Answer()\n same => n,Playback(ss-noservice)\n same => n,Playback(ss-noservice)\n same => n,Hangup()")
    return "\n".join(pj) + "\n", "\n".join(dp) + "\n", "\n".join(vm) + "\n", endpoints


def write_if_changed(path, data, mode=0o640):
    try:
        with open(path) as f:
            if f.read() == data:
                return False
    except FileNotFoundError:
        pass
    _atomic(path, data, mode)
    return True


# ---------------------------------------------------------------- Asterisk control (the control socket in the shared ctl volume)
def ast(*cmd):
    r = subprocess.run(["/usr/sbin/asterisk", "-C", "/etc/asterisk/asterisk.conf", "-rx", " ".join(cmd)], capture_output=True, text=True, timeout=20)
    return r.stdout


def _contacts_of(prefix):
    out = []
    for line in ast("database show registrar/contact").splitlines():
        m = re.match(r"^/registrar/contact/(\S+?)\s*:", line)
        if m:
            aor = m.group(1).split(";")[0]
            if aor == prefix or aor.startswith(prefix + "."):
                out.append(m.group(1))
    return out


def _channels_of(prefix):
    out = []
    for line in ast("core show channels concise").splitlines():
        m = re.match(r"^PJSIP/(.+)-[0-9a-f]{8}$", line.split("!")[0])
        if m and (m.group(1) == prefix or m.group(1).startswith(prefix + ".")):
            out.append(line.split("!")[0])
    return out


def kick(endpoint):
    """Delete registered contacts and hang up live channels of an endpoint (or of every endpoint of a person: pass the uid)."""
    contacts, channels = _contacts_of(endpoint), _channels_of(endpoint)
    for k in contacts:
        ast("database del registrar/contact %s" % k)
    for ch in channels:
        ast("channel request hangup", ch)
    return len(contacts), len(channels)


# ---------------------------------------------------------------- operations
def sync(people=None):
    c = cfg()
    with Lock():
        people = people if people is not None else ldap_people()
        st = load_state()
        now = time.time()
        for uid in list(st["devices"]):
            if uid not in people or people[uid]["locked"]:
                log("deprovision %s (%s)" % (uid, "locked" if uid in people else "left the organisation"))
                del st["devices"][uid]
                st["vm_pin"].pop(uid, None)
                continue
            for dev in [d for d, r in st["devices"][uid].items() if r.get("expires") and r["expires"] <= now]:
                del st["devices"][uid][dev]
            if not st["devices"][uid]:
                del st["devices"][uid]
        allocate(people, st)
        pj, dp, vm, endpoints = render(people, st)
        ep_path = os.path.join(c["state_dir"], "endpoints.json")
        try:
            with open(ep_path) as f:
                old = set(json.load(f))
        except FileNotFoundError:
            old = set()
        ch = [write_if_changed(os.path.join(c["ast_dir"], "pjsip_ou.conf"), pj),
              write_if_changed(os.path.join(c["ast_dir"], "extensions_ou.conf"), dp),
              write_if_changed(os.path.join(c["ast_dir"], "voicemail_ou.conf"), vm)]
        save_state(st)
        _atomic(ep_path, json.dumps(endpoints), 0o600)
        if ch[0]:
            ast("module reload res_pjsip.so")
        if ch[1]:
            ast("dialplan reload")
        if ch[2]:
            ast("voicemail reload")
        kicked = {ep: kick(ep) for ep in sorted(old - set(endpoints))}
        return {"changed": ch, "endpoints": len(endpoints), "removed": sorted(old - set(endpoints)), "kicked": len(kicked)}


def extension_of(uid, people=None):
    people = people if people is not None else ldap_people()
    p = people.get(uid)
    if not p or p["locked"]:
        return None
    st = load_state()
    if uid not in st["ext"]:
        sync(people)
        st = load_state()
    return st["ext"].get(uid)


def directory(people=None):
    """[{name, extension}] of everyone with an extension (no addresses, no ids): the phone page's list of colleagues."""
    people = people if people is not None else ldap_people()
    st = load_state()
    return sorted(({"name": people[u]["name"], "extension": e} for u, e in st["ext"].items() if u in people and not people[u]["locked"]),
                  key=lambda x: x["name"].lower())


def issue(uid, dev, ttl=None):
    """Create or rotate a credential and return the clear password ONCE. ttl (seconds): it expires then; a rotation ends the registration
    made with the previous one."""
    if not (UID_RE.match(uid) and DEV_RE.match(dev)) or dev not in DEVICE_KINDS:
        raise ValueError("bad user/device")
    c = cfg()
    people = ldap_people()
    p = people.get(uid)
    if not p or p["locked"]:
        raise PermissionError("no active extension")
    with Lock():
        st = load_state()
        rotated = dev in st["devices"].get(uid, {})
        pw = secrets.token_hex(16)
        ep = "%s.%s" % (uid, dev)
        rec = {"md5": md5_cred(ep, c["realm"], pw), "created": int(time.time())}
        if ttl:
            rec["expires"] = int(time.time()) + int(ttl)
        st["devices"].setdefault(uid, {})[dev] = rec
        save_state(st)
    sync(people)
    if rotated:
        kick(ep)
    ext = load_state()["ext"].get(uid)
    return {"username": ep, "password": pw, "extension": ext, "display_name": p["name"], "realm": c["realm"], "domain": c["domain"], "wss": c["wss_url"]}


def revoke(uid, dev=None):
    with Lock():
        st = load_state()
        if dev:
            st["devices"].get(uid, {}).pop(dev, None)
        else:
            st["devices"].pop(uid, None)
        save_state(st)
    r = sync()
    kick(uid if not dev else "%s.%s" % (uid, dev))
    return r


def main():
    ap = argparse.ArgumentParser(prog="ou-pbx")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("sync")
    sp.add_parser("list")
    ns = ap.parse_args()
    if ns.cmd == "sync":
        print(json.dumps(sync()))
    elif ns.cmd == "list":
        st = load_state()
        print(json.dumps({"extensions": len(st["ext"]), "devices": {u: sorted(d) for u, d in st["devices"].items()}}))


if __name__ == "__main__":
    main()
