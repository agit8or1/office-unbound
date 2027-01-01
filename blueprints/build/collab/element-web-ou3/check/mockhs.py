#!/usr/bin/env python3
"""Minimal fake Matrix homeserver for a local Element sign-in check (no real data; loopback only).
One user @alice:localhost, password login, one UNENCRYPTED room, no cross-signing keys, e2ee default off in well-known."""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
BASE = f"http://127.0.0.1:{PORT}"
USER = "@alice:localhost"
ROOM = "!plain:localhost"
LOG = open(sys.argv[2], "a")
synced = {"n": 0}


def room_state():
    ts = int(time.time() * 1000)

    def ev(t, sk, c, i):
        return {"type": t, "state_key": sk, "content": c, "sender": USER, "event_id": f"$e{i}", "origin_server_ts": ts}
    return [ev("m.room.create", "", {"creator": USER, "room_version": "10"}, 1),
            ev("m.room.member", USER, {"membership": "join", "displayname": "Alice"}, 2),
            ev("m.room.power_levels", "", {"users": {USER: 100}}, 3),
            ev("m.room.join_rules", "", {"join_rule": "invite"}, 4),
            ev("m.room.name", "", {"name": "Plain room"}, 5)] + (
            [ev("m.room.encryption", "", {"algorithm": "m.megolm.v1.aes-sha2"}, 6)] if len(sys.argv) > 3 and sys.argv[3] == "enc" else [])


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(200, {})

    def route(self, method):
        p = self.path.split("?")[0]
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)                                          # request bodies are not needed by this fake
        LOG.write(f"{method} {p}\n")
        LOG.flush()
        if p == "/.well-known/matrix/client":
            return self._send(200, {"m.homeserver": {"base_url": BASE}, "io.element.e2ee": {"default": False}})
        if p == "/_matrix/client/versions":
            return self._send(200, {"versions": ["v1.1", "v1.5", "v1.11", "v1.12"], "unstable_features": {}})
        if p.endswith("/login") and method == "GET":
            return self._send(200, {"flows": [{"type": "m.login.password"}]})
        if p.endswith("/login") and method == "POST":
            return self._send(200, {"user_id": USER, "access_token": "tok", "device_id": "DEV1", "home_server": "localhost"})
        if p.endswith("/register"):
            return self._send(403, {"errcode": "M_FORBIDDEN", "error": "no guests"})
        if p.endswith("/account/whoami"):
            return self._send(200, {"user_id": USER, "device_id": "DEV1"})
        if p.endswith("/capabilities"):
            return self._send(200, {"capabilities": {}})
        if "/pushrules" in p:
            return self._send(200, {"global": {"override": [], "content": [], "room": [], "sender": [], "underride": []}})
        if p.endswith("/filter") and method == "POST":
            return self._send(200, {"filter_id": "1"})
        if "/filter/" in p:
            return self._send(200, {})
        if p.endswith("/sync"):
            synced["n"] += 1
            if synced["n"] > 1:
                time.sleep(2)
                return self._send(200, {"next_batch": f"s{synced['n']}", "rooms": {}})
            return self._send(200, {"next_batch": "s1", "account_data": {"events": []}, "rooms": {"join": {ROOM: {
                "state": {"events": room_state()}, "timeline": {"events": [], "limited": False}, "ephemeral": {"events": []},
                "account_data": {"events": []}, "summary": {"m.joined_member_count": 1}, "unread_notifications": {}}}}})
        if p.endswith("/keys/query"):
            return self._send(200, {"device_keys": {USER: {}}, "master_keys": {}, "self_signing_keys": {}, "user_signing_keys": {}, "failures": {}})
        if p.endswith("/keys/upload"):
            return self._send(200, {"one_time_key_counts": {"signed_curve25519": 50}})
        if "/room_keys/version" in p:
            return self._send(404, {"errcode": "M_NOT_FOUND", "error": "No backup"})
        if "/account_data/" in p and method == "GET":
            return self._send(404, {"errcode": "M_NOT_FOUND", "error": "not found"})
        if "/profile/" in p:
            return self._send(200, {"displayname": "Alice"})
        if p.endswith("/devices"):
            return self._send(200, {"devices": [{"device_id": "DEV1"}]})
        if "/keys/changes" in p:
            return self._send(200, {"changed": [], "left": []})
        if "/thirdparty/protocols" in p:
            return self._send(200, {})
        if "/voip/turnServer" in p:
            return self._send(200, {})
        if method == "GET":
            return self._send(404, {"errcode": "M_UNRECOGNIZED", "error": "unknown"})
        return self._send(200, {})

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def do_DELETE(self):
        self.route("DELETE")


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
