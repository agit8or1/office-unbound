"""cfg.chat_users (agent 0.10.28; ou_agent chatspec.py / chatusers.py): chat accounts made in advance on the chat VM so coworkers can find and
call someone who never opened chat (owner 2026-12-10). Closed schema, registration, and the root helper against an in-memory MAS."""
import base64
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent import chatspec, chatusers, firstboot  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

from ics.guest import agentcall  # noqa: E402

CID, SECRET, HOST = "01JF0000000000000000CHATAD", "S" * 43, "mas.acme.example"


def _p(**kw):
    return {"mas_host": HOST, "client_id": CID, "client_secret": SECRET,
            "people": [{"username": "jane.doe", "display_name": "Jane Doe"}, {"username": "bob", "display_name": None}], **kw}


def test_registered_everywhere_and_enabled_on_container_vms():
    r = "cfg.chat_users"
    assert r in c.CFG_RUNBOOKS and r in c.CHECKS and r in h.DISPATCH and r in agentcall.GUEST_RUNBOOKS and r in firstboot.RUNBOOKS
    assert r in c.with_implied({"podman.deploy_unit": {"enabled": True}}) and r not in c.with_implied({"cfg.gromox": {"enabled": True}})


def test_schema_takes_people_and_refuses_anything_else():
    assert c.CHECKS["cfg.chat_users"](_p(), {"enabled": True}) == _p()
    bad = [dict(_p(), extra=1), _p(client_id="not-a-ulid"), _p(client_secret="short"), _p(mas_host="127.0.0.1:8080"), _p(people=[]),
           _p(people=[{"username": "Jane"}]), _p(people=[{"username": "jane", "display_name": "<b>x</b>"}]),
           _p(people=[{"username": "jane"}, {"username": "jane"}]), _p(people=[{"username": "jane", "role": "admin"}]),
           _p(people=[{"username": "a.b", "display_name": "line\nbreak"}]),
           _p(people=[{"username": f"u{i}"} for i in range(chatspec.MAX_PEOPLE + 1)])]
    for p in bad:
        with pytest.raises(Reject):
            c.CHECKS["cfg.chat_users"](p, {"enabled": True})


class FakeMAS:
    """MAS's two listeners as templates/chat/mas.yaml configures them: the public one (discovery, token endpoint; it has NO admin API and answers
    /api/admin/ with an HTML 404, which is what broke 0.13.59 on the demo) and the admin listener (the two admin API calls cfg.chat_users uses)."""

    def __init__(self, issuer=f"https://{HOST}/", existing=("bob",)):
        self.issuer, self.users, self.calls, self.token_auth = issuer, set(existing), [], []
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

            def _html404(self):
                raw = b"<html><body>Not found</body></html>"
                self.send_response(404)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _admin(self):
                return self.server is fake.admin_srv

            def do_GET(self):
                fake.calls.append(("GET", self.path))
                if self.path.startswith("/api/admin/") and not self._admin():
                    return self._html404()
                if self.path == "/.well-known/openid-configuration" and not self._admin():
                    return self._send(200, {"issuer": fake.issuer})
                if self.path.startswith("/api/admin/v1/users/by-username/"):
                    if self.headers.get("Authorization") != "Bearer tok":
                        return self._send(401, {})
                    u = self.path.rsplit("/", 1)[1]
                    return self._send(200, {"data": {"attributes": {"username": u}}}) if u in fake.users else self._send(404, {"errors": [{"title": "not found"}]})
                self._send(404, {})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                fake.calls.append(("POST", self.path))
                if self.path.startswith("/api/admin/") and not self._admin():
                    return self._html404()
                if self.path == "/oauth2/token" and not self._admin():
                    fake.token_auth.append((self.headers.get("Authorization"), body.decode()))
                    return self._send(200, {"access_token": "tok", "token_type": "Bearer"})
                if self.path == "/api/admin/v1/users":
                    req = json.loads(body)
                    fake.calls.append(("CREATE", req))
                    if req["username"] == "taken":
                        return self._send(409, {"errors": [{"title": "User already exists"}]})
                    fake.users.add(req["username"])
                    return self._send(201, {"data": {"attributes": {"username": req["username"]}}})
                self._send(404, {})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.admin_srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        for srv in (self.srv, self.admin_srv):
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.srv.server_address[1]}"

    @property
    def admin_base(self):
        return f"http://127.0.0.1:{self.admin_srv.server_address[1]}"

    def shutdown(self):
        self.srv.shutdown()
        self.admin_srv.shutdown()


@pytest.fixture
def mas(monkeypatch):
    f = FakeMAS()
    monkeypatch.setattr(chatusers, "MAS_BASE", f.base)
    monkeypatch.setattr(chatusers, "MAS_ADMIN_BASE", f.admin_base)
    yield f
    f.shutdown()


def test_missing_people_are_created_existing_ones_left_alone(mas):
    out = chatusers.chat_users(_p(), {})
    assert out == {"created": ["jane.doe"], "existing": 1, "failed": []}
    assert ("CREATE", {"username": "jane.doe", "displayname": "Jane Doe"}) in mas.calls
    assert not any(k == "CREATE" and v["username"] == "bob" for k, v in mas.calls)
    auth, form = mas.token_auth[0]
    assert auth == "Basic " + base64.b64encode(f"{CID}:{SECRET}".encode()).decode()
    assert "grant_type=client_credentials" in form and "scope=urn%3Amas%3Aadmin" in form
    assert chatusers.chat_users(_p(), {}) == {"created": [], "existing": 2, "failed": []}   # a second run changes nothing


def test_another_service_on_the_port_never_gets_the_secret(monkeypatch):
    """Keycloak listens on 127.0.0.1:8080 on the identity VM: the issuer check comes before anything carries the client secret."""
    f = FakeMAS(issuer="https://auth.acme.example/realms/ou")
    monkeypatch.setattr(chatusers, "MAS_BASE", f.base)
    monkeypatch.setattr(chatusers, "MAS_ADMIN_BASE", f.admin_base)
    try:
        with pytest.raises(h.Failed, match="not this deployment's chat sign-in service"):
            chatusers.chat_users(_p(), {})
        assert f.calls == [("GET", "/.well-known/openid-configuration")] and f.token_auth == []
    finally:
        f.shutdown()


def test_a_refused_account_fails_the_run_and_names_it(mas):
    with pytest.raises(h.Failed, match=r"taken \(1 created, 0 existed\)"):
        chatusers.chat_users(_p(people=[{"username": "taken", "display_name": None}, {"username": "amy", "display_name": None}]), {})
    assert "amy" in mas.users


def test_nothing_on_the_port_is_a_plain_failure(monkeypatch):
    monkeypatch.setattr(chatusers, "MAS_BASE", "http://127.0.0.1:9")   # discard port: nothing listens
    with pytest.raises(h.Failed, match="chat sign-in service GET /.well-known/openid-configuration"):
        chatusers.chat_users(_p(), {})


def test_the_admin_api_is_only_on_its_own_listener(monkeypatch):
    """0.13.59 sent the admin calls to the public listener, which has no admin API: MAS's HTML 404 failed the run ('not JSON'). The admin
    calls go to MAS_ADMIN_BASE (127.0.0.1:8081, mas.yaml listener 'admin'); the token still comes from the public listener."""
    assert chatusers.MAS_BASE == "http://127.0.0.1:8080" and chatusers.MAS_ADMIN_BASE == "http://127.0.0.1:8081"
    f = FakeMAS()
    monkeypatch.setattr(chatusers, "MAS_BASE", f.base)
    monkeypatch.setattr(chatusers, "MAS_ADMIN_BASE", f.base)    # what 0.13.59 effectively did
    try:
        with pytest.raises(h.Failed, match="not JSON"):
            chatusers.chat_users(_p(), {})
    finally:
        f.shutdown()


def test_the_mas_template_serves_the_admin_api_on_loopback_8081_only():
    import pathlib
    import yaml
    t = pathlib.Path(__file__).resolve().parents[2] / "blueprints/catalog/templates/chat/mas.yaml"
    cfg = yaml.safe_load(t.read_text().replace("@SIGNING_KEY@", "        x"))
    ls = {x["name"]: x for x in cfg["http"]["listeners"]}
    assert ls["admin"]["binds"] == [{"address": "127.0.0.1:8081"}] and ls["admin"]["resources"] == [{"name": "adminapi"}]
    assert {"name": "adminapi"} not in ls["web"]["resources"]                 # never on the listener the chat front proxies
    front = (t.parent / "front.conf").read_text()
    assert "8081" not in front and "location /api/admin/ { return 403; }" in front
