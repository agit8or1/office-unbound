#!/usr/bin/env python3
"""ou-pbx-helper: the only process that writes the PBX configuration and talks to Asterisk's control socket (security review 4, M11).

The web-facing phone app (another container, another user) has no access to the configuration, the state, the control socket or the directory
password. It can only ask this helper, over a unix socket, for fixed operations about exactly one validated person:
  {"op": "me",        "uid": U}            -> {"extension": "1001" | null}
  {"op": "directory", "uid": U}            -> {"people": [{"name", "extension"}]}   (U must have an extension)
  {"op": "issue",     "uid": U, "ttl": N}  -> the web credential, expires in clamp(N, 60, 3600) s; a rotation ends the previous registration
  {"op": "revoke",    "uid": U}            -> removes the web credential and ends its registration
One JSON line in, one JSON line out. The peer must be the phone app's user id (SO_PEERCRED, $OU_HELPER_PEER_UID); issue is rate-limited per person.

The helper also re-reads the directory every $OU_SYNC_INTERVAL seconds (default 30): a person who is locked or leaves the organisation loses
their extension, credentials, registrations and live calls within that interval, without any call from the ICS."""
import json
import os
import signal
import socket
import socketserver
import struct
import sys
import threading
import time

sys.path.insert(0, os.environ.get("OU_PBX_LIB", "/opt/ou-pbx"))
import ou_pbx  # noqa: E402

SOCK = os.environ.get("OU_HELPER_SOCKET", "/var/lib/ou-pbx/sock/helper.sock")
PEER_UID = int(os.environ.get("OU_HELPER_PEER_UID", "10050"))
SYNC_INTERVAL = max(10, int(os.environ.get("OU_SYNC_INTERVAL", "30")))
MAX_TTL, MIN_TTL = 3600, 60
MIN_ISSUE_INTERVAL = float(os.environ.get("OU_HELPER_MIN_ISSUE_INTERVAL", "5"))
_last_issue: dict = {}
_lock = threading.Lock()


def handle(req: dict) -> dict:
    op, uid = req.get("op"), req.get("uid", "")
    if not (isinstance(uid, str) and ou_pbx.UID_RE.match(uid)) or uid.startswith("ou-"):
        return {"error": "bad request"}
    if op == "me":
        return {"extension": ou_pbx.extension_of(uid)}
    if op == "directory":
        people = ou_pbx.ldap_people()
        if not ou_pbx.extension_of(uid, people):
            return {"error": "no active extension"}
        return {"people": ou_pbx.directory(people)}
    if op == "issue":
        try:
            ttl = max(MIN_TTL, min(MAX_TTL, int(req.get("ttl", MAX_TTL))))
        except (TypeError, ValueError):
            return {"error": "bad request"}
        with _lock:
            now = time.monotonic()
            if now - _last_issue.get(uid, -1e9) < MIN_ISSUE_INTERVAL:
                return {"error": "rate limited"}
            _last_issue[uid] = now
            if len(_last_issue) > 5000:
                for k in [k for k, v in _last_issue.items() if now - v > 60]:
                    _last_issue.pop(k, None)
        try:
            return ou_pbx.issue(uid, "web", ttl)
        except PermissionError:
            return {"error": "no active extension"}
    if op == "revoke":
        ou_pbx.revoke(uid, "web")
        return {"ok": True}
    return {"error": "bad request"}


class H(socketserver.StreamRequestHandler):
    timeout = 20

    def handle(self):
        _pid, uid, _gid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        if uid != PEER_UID:
            self.wfile.write(b'{"error": "forbidden"}\n')
            return
        try:
            req = json.loads(self.rfile.readline(4096) or b"{}")
            res = handle(req) if isinstance(req, dict) else {"error": "bad request"}
        except Exception as e:  # noqa: BLE001  (never leak internals or secrets to the caller)
            ou_pbx.log("helper error: %s" % type(e).__name__)
            res = {"error": "failed"}
        self.wfile.write(json.dumps(res).encode() + b"\n")


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def sync_loop(stop: threading.Event):
    """Periodic reconcile with the directory. A failure (directory down) keeps the running configuration (fail-static) and is retried."""
    while not stop.is_set():
        try:
            r = ou_pbx.sync()
            if r["removed"] or any(r["changed"]):
                ou_pbx.log("sync: %d endpoints, removed %s" % (r["endpoints"], ",".join(r["removed"]) or "none"))
        except Exception as e:  # noqa: BLE001
            ou_pbx.log("sync failed (%s); the running configuration is kept" % type(e).__name__)
        stop.wait(SYNC_INTERVAL)


def main():
    os.makedirs(os.path.dirname(SOCK), exist_ok=True)
    try:
        os.unlink(SOCK)
    except FileNotFoundError:
        pass
    old = os.umask(0o111)            # the socket is connectable by the phone app's user; SO_PEERCRED decides who is served
    srv = Server(SOCK, H)
    os.umask(old)
    stop = threading.Event()
    # PID 1 of its container: without a handler SIGTERM is ignored and every stop waits for podman's SIGKILL (lab rehearsal, 2026-11-30)
    signal.signal(signal.SIGTERM, lambda *_: (stop.set(), threading.Thread(target=srv.shutdown, daemon=True).start()))
    threading.Thread(target=sync_loop, args=(stop,), daemon=True).start()
    ou_pbx.log("helper listening on %s (peer uid %d, sync every %d s)" % (SOCK, PEER_UID, SYNC_INTERVAL))
    srv.serve_forever()
    srv.server_close()


if __name__ == "__main__":
    main()
