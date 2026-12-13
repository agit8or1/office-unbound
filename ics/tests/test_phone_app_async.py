"""Softphone app (blueprints/build/oci/pbx/app/phone_app.py and its lab copy): the async back-channel logout must not block the event
loop (2026-12-12 maintenance audit: blocking httpx.get inside `async def backchannel_logout`). The JWT library is replaced by a stub
(PyJWT is in the phone image, not in the ICS test environment); the HTTP client, the event loop and the helper threads are real."""
import asyncio
import importlib.util
import sys
import threading
import time
import types
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
COPIES = [ROOT / "blueprints/build/oci/pbx/app/phone_app.py", ROOT / "blueprints/lab/spike-pbx/phone/phone_app.py"]
ISS = "https://auth.example/realms/acme"
LOGOUT = "http://schemas.openid.net/event/backchannel-logout"


class PyJWTError(Exception):
    pass


def fake_jwt():
    m = types.ModuleType("jwt")
    m.PyJWTError = PyJWTError

    def header(tok):
        if not tok.startswith("tok-"):
            raise PyJWTError("malformed")
        return {"kid": tok.split("-")[1]}
    m.get_unverified_header = header

    class PyJWK:
        def __init__(self, k):
            self.key = "key-" + k["kid"]
    m.PyJWK = PyJWK

    def decode(tok, key, **kw):
        assert key == "key-" + tok.split("-")[1] and kw["issuer"] == ISS
        return {"sub": tok.split("-")[2], "events": {LOGOUT: {}}}
    m.decode = decode
    return m


@pytest.fixture(params=COPIES, ids=["image", "lab"])
def phone(request, tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "jwt", fake_jwt())
    for k, v in {"KC_ISSUER": ISS, "PUBLIC_BASE": "https://phone.example", "WSS_URL": "wss://pbx.example:8089/ws",
                 "STATIC_DIR": str(tmp_path), "CLIENT_SECRET_FILE": str(tmp_path / "secret")}.items():
        monkeypatch.setenv(k, v)
    (tmp_path / "secret").write_text("x")
    spec = importlib.util.spec_from_file_location(f"phone_app_{request.param.parent.name}", request.param)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def upstream(mod, delay=0.0, fail=None):
    """Keycloak stand-in on the async client: discovery + JWKS, optional delay (async sleep) or exception."""
    calls = []

    async def handle(req):
        calls.append(req.url.path)
        if delay:
            await asyncio.sleep(delay)
        if fail:
            raise fail("upstream", request=req)
        if req.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json={"jwks_uri": ISS + "/certs"})
        return httpx.Response(200, json={"keys": [{"kid": "k1", "use": "sig"}]})
    mod._ahttp = httpx.AsyncClient(transport=httpx.MockTransport(handle), timeout=mod.HTTP_TIMEOUT)
    return calls


def client(mod):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=mod.app), base_url="https://phone.example")


def post_logout(c, tok):
    return c.post("/backchannel-logout", content="logout_token=" + tok, headers={"content-type": "application/x-www-form-urlencoded"})


def test_a_slow_identity_provider_does_not_stall_other_requests(phone):
    upstream(phone, delay=0.6)

    async def run():
        async with client(phone) as c:
            t0 = time.monotonic()
            slow = asyncio.create_task(post_logout(c, "tok-k1-alice"))
            await asyncio.sleep(0.05)
            h = await c.get("/healthz")
            t_health = time.monotonic() - t0
            r = await slow
            return h.status_code, t_health, r.status_code, time.monotonic() - t0
    hs, th, ls, tl = asyncio.run(run())
    assert hs == 200 and th < 0.4          # answered while the logout still waited on the identity provider
    assert ls == 200 and tl >= 0.6


def test_identity_provider_timeout_refuses_and_changes_nothing(phone):
    upstream(phone, fail=httpx.ReadTimeout)
    phone.SESSIONS["s1"] = {"sub": "alice", "uid": "alice", "exp": time.time() + 60}

    async def run():
        async with client(phone) as c:
            return (await post_logout(c, "tok-k1-alice")).status_code
    assert asyncio.run(run()) == 400 and "s1" in phone.SESSIONS       # fail closed: nothing ended on an unverifiable token


def test_logout_ends_the_sessions_and_revokes_concurrently_off_the_loop(phone, monkeypatch):
    upstream(phone)
    for i, uid in enumerate(("alice", "alice.desk")):
        phone.SESSIONS[f"s{i}"] = {"sub": "alice", "uid": uid, "exp": time.time() + 60}
    phone.SESSIONS["other"] = {"sub": "bob", "uid": "bob", "exp": time.time() + 60}
    revoked, loop_thread = [], []

    def slow_helper(op, uid, **kw):          # the real helper is a blocking unix socket (25 s timeout)
        loop_thread.append(threading.current_thread() is threading.main_thread())
        time.sleep(0.3)
        revoked.append((op, uid))
        return {}
    monkeypatch.setattr(phone, "helper", slow_helper)

    async def run():
        async with client(phone) as c:
            t0 = time.monotonic()
            task = asyncio.create_task(post_logout(c, "tok-k1-alice"))
            await asyncio.sleep(0.1)
            h = await c.get("/healthz")
            th = time.monotonic() - t0
            r = await task
            return r.status_code, h.status_code, th, time.monotonic() - t0
    rs, hs, th, total = asyncio.run(run())
    assert rs == 200 and sorted(revoked) == [("revoke", "alice"), ("revoke", "alice.desk")]
    assert set(phone.SESSIONS) == {"other"}
    assert hs == 200 and th < 0.3 and total < 0.55 and not any(loop_thread)   # parallel, in worker threads


def test_signing_keys_are_cached_and_an_unknown_kid_cannot_flood_the_provider(phone):
    calls = upstream(phone)

    async def run():
        async with client(phone) as c:
            codes = [(await post_logout(c, "tok-k1-alice")).status_code for _ in range(3)]
            codes += [(await post_logout(c, f"tok-k9-x{i}")).status_code for i in range(5)]   # unknown kid
            return codes
    codes = asyncio.run(run())
    assert codes == [200, 200, 200, 400, 400, 400, 400, 400]
    assert calls.count("/realms/acme/certs") == 1 and calls.count("/realms/acme/.well-known/openid-configuration") == 1


def test_a_malformed_token_is_refused_without_any_network_call(phone):
    calls = upstream(phone)

    async def run():
        async with client(phone) as c:
            return (await post_logout(c, "garbage")).status_code, (await c.post("/backchannel-logout", content="x" * 20000)).status_code
    assert asyncio.run(run()) == (400, 413) and calls == []


def test_sign_in_fails_closed_when_the_provider_times_out(phone):
    def boom(req):
        raise httpx.ConnectTimeout("down", request=req)
    phone._http = httpx.Client(transport=httpx.MockTransport(boom), timeout=phone.HTTP_TIMEOUT)
    phone._disc.update({"token_endpoint": ISS + "/token", "userinfo_endpoint": ISS + "/userinfo"})
    phone.PENDING["st"] = {"verifier": "v", "exp": time.time() + 60}

    async def run():
        async with client(phone) as c:
            return await c.get("/callback", params={"code": "c", "state": "st"})
    r = asyncio.run(run())
    assert r.status_code == 502 and not phone.SESSIONS and "set-cookie" not in r.headers


def test_both_copies_share_one_timeout_and_pooled_clients():
    for p in COPIES:
        src = p.read_text()
        assert "HTTP_TIMEOUT = 10" in src and "httpx.get(" not in src and "httpx.post(" not in src
        assert "await asyncio.gather(*(asyncio.to_thread(revoke_web_credential, uid)" in src
