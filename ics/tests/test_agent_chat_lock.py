"""cfg.chat_lock (agent 0.10.30, PA-12): a lock of a person also locks their chat account at the chat sign-in service (MAS) and finishes every
chat session, because a chat app's session outlives the Keycloak session that started it. Closed schema, registration, and the root helper
against an in-memory MAS (both listeners, as templates/chat/mas.yaml configures them)."""
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent import chatusers, firstboot  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

from ics.guest import agentcall  # noqa: E402

CID, SECRET, HOST = "01JF0000000000000000CHATAD", "S" * 43, "mas.acme.example"
UID = "01JF0000000000000000000ABC"


def _sid(i):
    return "01JF" + f"{i:022d}"


def _p(**kw):
    return {"mas_host": HOST, "client_id": CID, "client_secret": SECRET, "username": "jane.doe", "mode": "lock", **kw}


class FakeMAS:
    def __init__(self, compat=3, oauth=150, sticky=0, user_id=UID, issuer=f"https://{HOST}/", locked=False, closed=False):
        self.issuer, self.user_id, self.locked, self.closed, self.calls = issuer, user_id, locked, closed, []
        self.sessions = {"compat-sessions": {_sid(i) for i in range(compat)}, "oauth2-sessions": {_sid(1000 + i) for i in range(oauth)}}
        self.sticky = {_sid(1000 + i) for i in range(sticky)}   # sessions that refuse to finish (to prove the re-read catches it)
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body=None):
                raw = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _admin(self):
                return self.server is fake.admin_srv and self.headers.get("Authorization") == "Bearer tok"

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                fake.calls.append(("GET", u.path))
                if u.path == "/.well-known/openid-configuration" and self.server is fake.srv:
                    return self._send(200, {"issuer": fake.issuer})
                if not self._admin():
                    return self._send(404, {})
                if u.path.startswith("/api/admin/v1/users/by-username/"):
                    if u.path.rsplit("/", 1)[1] != "jane.doe":
                        return self._send(404, {"errors": [{"title": "not found"}]})
                    return self._send(200, {"data": {"id": fake.user_id, "attributes": {
                        "username": "jane.doe", "locked_at": "2026-12-11T00:00:00Z" if fake.locked else None,
                        "deactivated_at": "2026-12-11T00:00:00Z" if fake.closed else None}}})
                kind = u.path.rsplit("/", 1)[1]
                if kind in fake.sessions:
                    q = dict(urllib.parse.parse_qsl(u.query))
                    assert q["filter[user]"] == fake.user_id and q["filter[status]"] == "active"
                    ids = sorted(fake.sessions[kind])
                    if "page[after]" in q:
                        ids = [i for i in ids if i > q["page[after]"]]
                    return self._send(200, {"data": [{"id": i} for i in ids[:int(q["page[first]"])]]})
                self._send(404, {})

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                fake.calls.append(("POST", self.path))
                if self.path == "/oauth2/token" and self.server is fake.srv:
                    return self._send(200, {"access_token": "tok", "token_type": "Bearer"})
                if not self._admin():
                    return self._send(404, {})
                if self.path in (f"/api/admin/v1/users/{fake.user_id}/lock", f"/api/admin/v1/users/{fake.user_id}/unlock"):
                    fake.locked = self.path.endswith("/lock")
                    return self._send(200, {"data": {"id": fake.user_id}})
                if self.path == f"/api/admin/v1/users/{fake.user_id}/deactivate":
                    fake.closed = fake.locked = True
                    return self._send(200, {"data": {"id": fake.user_id}})
                parts = self.path.split("/")
                if len(parts) == 7 and parts[4] in fake.sessions and parts[6] == "finish":
                    sid = parts[-2]
                    if sid not in fake.sticky:
                        fake.sessions[parts[4]].discard(sid)
                    return self._send(200, {})
                self._send(404, {})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.admin_srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        for srv in (self.srv, self.admin_srv):
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    def shutdown(self):
        self.srv.shutdown()
        self.admin_srv.shutdown()


def _use(monkeypatch, f):
    monkeypatch.setattr(chatusers, "MAS_BASE", f"http://127.0.0.1:{f.srv.server_address[1]}")
    monkeypatch.setattr(chatusers, "MAS_ADMIN_BASE", f"http://127.0.0.1:{f.admin_srv.server_address[1]}")


@pytest.fixture
def mas(monkeypatch):
    f = FakeMAS()
    _use(monkeypatch, f)
    yield f
    f.shutdown()


def test_registered_everywhere_and_enabled_on_container_vms():
    r = "cfg.chat_lock"
    assert r in c.CFG_RUNBOOKS and r in c.CHECKS and r in h.DISPATCH and r in agentcall.GUEST_RUNBOOKS and r in firstboot.RUNBOOKS
    assert c.IMPLIED[r] == "podman.deploy_unit"


def test_closed_schema():
    assert c.CHECKS["cfg.chat_lock"](_p(), {"enabled": True}) == _p()
    for bad in [_p(extra=1), {k: v for k, v in _p().items() if k != "mode"}, _p(mode="delete"), _p(mode=True), _p(username="Jane"),
                _p(username="../x"), _p(client_secret="short"), _p(client_id="not-a-ulid"), _p(mas_host="127.0.0.1")]:
        with pytest.raises(Reject):
            c.CHECKS["cfg.chat_lock"](bad, {"enabled": True})


def test_lock_finishes_every_session_across_pages(mas):
    out = chatusers.chat_lock(_p(), {})
    assert out == {"username": "jane.doe", "user_known": True, "mode": "lock", "sessions_ended": 153, "remaining_sessions": 0}
    assert mas.locked and not mas.closed and not mas.sessions["compat-sessions"] and not mas.sessions["oauth2-sessions"]
    posts = [p for m, p in mas.calls if m == "POST"]
    assert posts.index(f"/api/admin/v1/users/{UID}/lock") < posts.index(f"/api/admin/v1/compat-sessions/{_sid(0)}/finish")


def test_a_session_that_stays_active_fails_the_step(monkeypatch):
    f = FakeMAS(sticky=1)
    _use(monkeypatch, f)
    try:
        with pytest.raises(h.Failed, match="1 session"):
            chatusers.chat_lock(_p(), {})
        assert f.locked
    finally:
        f.shutdown()


def test_unknown_person_and_unlock(mas):
    assert chatusers.chat_lock(_p(username="nobody"), {}) == {"username": "nobody", "user_known": False, "mode": "lock",
                                                               "sessions_ended": 0, "remaining_sessions": 0}
    mas.locked = True
    out = chatusers.chat_lock(_p(mode="unlock"), {})
    assert out["was_locked"] is True and not mas.locked
    assert not any(p.endswith("/finish") for m, p in mas.calls if m == "POST")


def test_unlock_leaves_an_unlocked_account_alone_and_refuses_a_closed_one(monkeypatch):
    f = FakeMAS()
    _use(monkeypatch, f)
    try:
        assert chatusers.chat_lock(_p(mode="unlock"), {})["was_locked"] is False
        assert not any(m == "POST" and p.endswith("/unlock") for m, p in f.calls)
        f.closed = f.locked = True
        with pytest.raises(h.Failed, match="closed"):
            chatusers.chat_lock(_p(mode="unlock"), {})
        assert f.locked and not any(m == "POST" and p.endswith("/unlock") for m, p in f.calls)
    finally:
        f.shutdown()


def test_close_ends_sessions_then_deactivates(mas):
    out = chatusers.chat_lock(_p(mode="close"), {})
    assert out["sessions_ended"] == 153 and mas.closed
    posts = [p for m, p in mas.calls if m == "POST"]
    assert posts.index(f"/api/admin/v1/users/{UID}/lock") < posts.index(f"/api/admin/v1/oauth2-sessions/{_sid(1000)}/finish") \
        < posts.index(f"/api/admin/v1/users/{UID}/deactivate")
    assert chatusers.chat_lock(_p(mode="close"), {})["sessions_ended"] == 0          # again: nothing left, no second deactivate
    assert posts.count(f"/api/admin/v1/users/{UID}/deactivate") == 1 == [p for m, p in mas.calls if m == "POST"].count(f"/api/admin/v1/users/{UID}/deactivate")


def test_a_session_id_that_is_not_a_ulid_is_never_used(monkeypatch):
    f = FakeMAS(compat=0, oauth=0)
    f.sessions["compat-sessions"] = {"../../users/x"}
    _use(monkeypatch, f)
    try:
        with pytest.raises(h.Failed, match="invalid session id"):
            chatusers.chat_lock(_p(), {})
        assert not any(p.endswith("/finish") for m, p in f.calls if m == "POST")
    finally:
        f.shutdown()


def test_another_service_on_the_port_gets_nothing(monkeypatch):
    f = FakeMAS(issuer="https://auth.acme.example/realms/x/")
    _use(monkeypatch, f)
    try:
        with pytest.raises(h.Failed, match="nothing was sent"):
            chatusers.chat_lock(_p(), {})
        assert [p for _, p in f.calls] == ["/.well-known/openid-configuration"]
    finally:
        f.shutdown()


def test_an_id_that_is_not_a_ulid_never_reaches_a_url(monkeypatch):
    f = FakeMAS(user_id="../../users")
    _use(monkeypatch, f)
    try:
        with pytest.raises(h.Failed, match="no valid user id"):
            chatusers.chat_lock(_p(), {})
        assert not any(m == "POST" and "/users/" in p for m, p in f.calls)
    finally:
        f.shutdown()
