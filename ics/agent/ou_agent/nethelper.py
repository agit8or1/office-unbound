"""Root side of the re-addressing runbooks (netspec.py). Two entry points:

  * net_readdress / net_confirm: dispatched by cfghelper (started by the fixed template unit ou-rb-cfg@<rid>.service, root) after the request was
    validated again with netspec;
  * `python3 -m ou_agent.nethelper apply|revert <id>`: started ONLY by the two transient units net_readdress itself schedules
    (ou-net-apply-<id>, ou-net-revert-<id>). They take nothing but the change id and act on the root-owned state file, which holds the already
    validated target; the target is re-validated again before anything is written.

  * `python3 -m ou_agent.nethelper recover`: started ONLY at boot by ou-net-recover.service (root, before systemd-networkd). The two timers are
    transient units: a reboot inside the confirm window loses them, which would leave the new address in place with a pending record nobody
    reverts (security review 9, L3). Every change still pending at boot was never confirmed, so it is reverted (and the ICS's confirm then
    fails with "no such pending change", which moves the VM back).

Confirm-or-revert: the change is applied `apply_delay_seconds` after the runbook answered (the answer still leaves over the old address) and the
revert timer fires `revert_seconds` after that unless net.readdress.confirm stopped it. Every step takes one exclusive lock, so a confirm can not
race the revert: whichever takes the lock first wins, the other sees the pending record gone."""
import fcntl
import json
import os
import subprocess
import sys
import time

from . import netspec as n
from .proto import Reject

STATE_DIR = "/var/lib/ou-agent-net"
NETD_DIR = "/etc/systemd/network"
CLOUD_DIR = "/etc/cloud/cloud.cfg.d"
SYS_NET = "/sys/class/net"
PYTHONPATH = "/opt/ou-agent"
BIN = {"systemd-run": "/usr/bin/systemd-run", "systemctl": "/usr/bin/systemctl", "networkctl": "/usr/bin/networkctl", "python3": "/usr/bin/python3"}
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"}


class Failed(Exception):
    pass


def _run(argv, what, check=True):
    r = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=60, env=ENV, cwd="/")
    if check and r.returncode != 0:
        raise Failed(f"{what} failed (rc {r.returncode}): {(r.stderr or r.stdout).strip()[-300:]}")
    return r


def _atomic(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = f"{path}.ou-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None


def _remove(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


class _Lock:
    def __enter__(self):
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        os.chmod(STATE_DIR, 0o700)
        self.fd = os.open(os.path.join(STATE_DIR, "lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def _state():
    raw = _read(os.path.join(STATE_DIR, "state.json"))
    return json.loads(raw) if raw else {}


def _save(st):
    _atomic(os.path.join(STATE_DIR, "state.json"), json.dumps(st, sort_keys=True), 0o600)


def iface_for_mac(mac):
    """The kernel's interface name for exactly one MAC (sysfs; no command). Refuses zero or several matches."""
    found = []
    for name in sorted(os.listdir(SYS_NET)):
        addr = (_read(os.path.join(SYS_NET, name, "address")) or "").strip().lower()
        if addr == mac:
            found.append(name)
    if len(found) != 1:
        raise Failed(f"{len(found)} interfaces carry the MAC {mac}; exactly one is required")
    if not n.IFNAME_RE.fullmatch(found[0]):
        raise Failed("the interface name is not usable")
    return found[0]


def _schedule(kind, cid, seconds):
    _run([BIN["systemd-run"], "--quiet", "--collect", f"--on-active={int(seconds)}", f"--unit=ou-net-{kind}-{cid}",
          f"--setenv=PYTHONPATH={PYTHONPATH}", BIN["python3"], "-m", "ou_agent.nethelper", kind, cid], f"schedule {kind}")


def _cancel(kind, cid):
    _run([BIN["systemctl"], "stop", f"ou-net-{kind}-{cid}.timer"], f"cancel {kind}", check=False)


def _activate(iface):
    _run([BIN["networkctl"], "reload"], "networkctl reload")
    _run([BIN["networkctl"], "reconfigure", iface], "networkctl reconfigure")


def _write_target(p):
    path = os.path.join(NETD_DIR, n.NETWORK_FILE)
    body = n.render_network(p)
    if body is None:
        _remove(path)
    else:
        _atomic(path, body, 0o644)


def net_readdress(p, x=None):
    """Stage (not apply) the validated target. Idempotent: the same target while it is pending returns the same id; the same target already in
    place and confirmed returns status `unchanged` (a confirm for that id then succeeds without doing anything)."""
    cid = n.change_id(p)
    iface = iface_for_mac(p["mac"])
    with _Lock():
        st = _state()
        pend = st.get("pending")
        if pend:
            if pend["id"] == cid:
                return {"id": cid, "status": "pending", "interface": iface, "applied": bool(pend.get("applied"))}
            raise Failed(f"another address change ({pend['id']}) is pending; it is reverted at {time.strftime('%H:%M:%SZ', time.gmtime(pend['revert_at']))}")
        current = _read(os.path.join(NETD_DIR, n.NETWORK_FILE))
        if current == n.render_network(p) and st.get("confirmed") == cid:
            return {"id": cid, "status": "unchanged", "interface": iface, "applied": True}
        now = int(time.time())
        delay, revert = p["apply_delay_seconds"], p["revert_seconds"]
        st["pending"] = {"id": cid, "params": p, "interface": iface, "previous": current, "applied": False,
                         "apply_at": now + delay, "revert_at": now + delay + revert}
        _save(st)
        try:
            _schedule("revert", cid, delay + revert)     # the safety net first: if scheduling the apply fails nothing was changed
            _schedule("apply", cid, delay)
        except Failed:
            _cancel("revert", cid)
            st.pop("pending", None)
            _save(st)
            raise
    return {"id": cid, "status": "staged", "interface": iface, "applied": False, "apply_in_seconds": delay, "revert_in_seconds": delay + revert,
            "address": n.target_address(p)}


def net_confirm(p, x=None):
    cid = p["id"]
    with _Lock():
        st = _state()
        pend = st.get("pending")
        if not pend or pend["id"] != cid:
            if st.get("confirmed") == cid:
                return {"id": cid, "status": "confirmed", "already": True}
            raise Failed("no such pending change (it was reverted or never staged)")
        if not pend.get("applied"):
            raise Failed("the change is not applied yet")
        _cancel("revert", cid)
        if pend["params"]["mode"] == "static":
            _atomic(os.path.join(CLOUD_DIR, n.CLOUD_CFG), n.CLOUD_CFG_TEXT, 0o644)
        else:
            _remove(os.path.join(CLOUD_DIR, n.CLOUD_CFG))
        st.pop("pending")
        st["confirmed"] = cid
        st["history"] = (st.get("history", []) + [{"id": cid, "result": "confirmed", "at": int(time.time())}])[-10:]
        _save(st)
    return {"id": cid, "status": "confirmed", "already": False}


def apply(cid):
    with _Lock():
        st = _state()
        pend = st.get("pending")
        if not pend or pend["id"] != cid or pend.get("applied"):
            return 0
        p = n.check_readdress(pend["params"])      # never trust the state file blindly
        if n.change_id(p) != cid:
            return 1
        _write_target(p)
        pend["applied"] = True
        _save(st)
        iface = pend["interface"]
    _activate(iface)
    return 0


def revert(cid):
    with _Lock():
        st = _state()
        pend = st.get("pending")
        if not pend or pend["id"] != cid:
            return 0
        path = os.path.join(NETD_DIR, n.NETWORK_FILE)
        if pend.get("applied"):
            if pend.get("previous") is None:
                _remove(path)
            else:
                _atomic(path, pend["previous"], 0o644)
        _cancel("apply", cid)
        st.pop("pending")
        st["history"] = (st.get("history", []) + [{"id": cid, "result": "reverted", "at": int(time.time())}])[-10:]
        _save(st)
        iface, applied = pend["interface"], pend.get("applied")
    if applied:
        _activate(iface)
    return 0


def recover():
    """Boot: revert whatever change is still pending (its transient apply/revert timers did not survive the reboot; it was never confirmed,
    whether or not its revert_at has passed). Runs before systemd-networkd, so the restored file is what the network comes up with; when
    networkd is already running (a manual start), the interface is reconfigured too."""
    with _Lock():
        st = _state()
        pend = st.get("pending")
        if not pend:
            return 0
        path = os.path.join(NETD_DIR, n.NETWORK_FILE)
        if pend.get("applied"):
            if pend.get("previous") is None:
                _remove(path)
            else:
                _atomic(path, pend["previous"], 0o644)
        st.pop("pending")
        st["history"] = (st.get("history", []) + [{"id": pend.get("id"), "result": "reverted_at_boot", "at": int(time.time()),
                                                   "overdue": int(time.time()) >= int(pend.get("revert_at") or 0)}])[-10:]
        _save(st)
        iface, applied = pend.get("interface"), pend.get("applied")
    if applied and iface and _run([BIN["systemctl"], "is-active", "--quiet", "systemd-networkd.service"], "networkd state", check=False).returncode == 0:
        _activate(iface)
    return 0


def main(argv):
    if argv == ["recover"]:
        try:
            return recover()
        except (Failed, OSError, ValueError) as e:
            print(f"nethelper recover: {type(e).__name__}: {str(e)[:300]}", file=sys.stderr)
            return 1
    if len(argv) != 2 or argv[0] not in ("apply", "revert") or not n.ID_RE.fullmatch(argv[1]):
        print("usage: nethelper apply|revert <id> | recover", file=sys.stderr)
        return 2
    try:
        return (apply if argv[0] == "apply" else revert)(argv[1])
    except (Failed, Reject, OSError, ValueError) as e:
        print(f"nethelper {argv[0]}: {type(e).__name__}: {str(e)[:300]}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
