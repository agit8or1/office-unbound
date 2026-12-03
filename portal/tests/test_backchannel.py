"""Back-channel logout (OpenID Connect Back-Channel Logout 1.0): the sign-in service POSTs a signed logout token to /backchannel-logout when a
person's session ends there; the portal validates it (signature against the realm's key set, iss, aud, events, sub/sid, no nonce, fresh iat,
jti once) and ends the matching portal sessions at once. Also: the portal's own sign-out ends the sign-in service's session (RP-initiated)."""
import time
import uuid
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.test_portal import ISS, KEY, env, finish, login  # noqa: F401  (env is a fixture)

EVENT = "http://schemas.openid.net/event/backchannel-logout"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def logout_token(key=KEY, kid="k1", drop=(), **over):
    now = int(time.time())
    c = {"iss": ISS, "aud": "ou-portal", "iat": now, "exp": now + 300, "jti": str(uuid.uuid4()), "sub": "u1", "sid": "sess-1",
         "events": {EVENT: {}}, "typ": "Logout"}
    c.update(over)
    for k in drop:
        c.pop(k, None)
    return jwt.encode(c, key, algorithm="RS256", headers={"kid": kid})


def post(c, token):
    return c.post("/backchannel-logout", content=f"logout_token={token}", headers=FORM)


def signed_in(env):
    c, m, app = env
    _, q = login(c, m)
    finish(c, q)
    assert c.get("/account").status_code == 200
    return c, m, app


def test_a_valid_logout_token_ends_that_sign_in_sessions_portal_session_at_once(env):
    c, m, app = signed_in(env)
    st = app.state.store
    me = next(iter(st.sessions.values()))
    kw = dict(id_token="IT", access_token="AT", refresh_token="RT", access_exp=time.time() + 300)
    other_device = st.create(claims={**me.claims, "sid": "sess-2"}, **kw)          # same person, another sign-in session
    someone = st.create(claims={**me.claims, "sub": "u2", "sid": "sess-9"}, **kw)
    r = post(c, logout_token())
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert me.sid not in st.sessions and other_device.sid in st.sessions and someone.sid in st.sessions
    assert c.get("/account").status_code == 303                                       # this browser is signed out, server-side


def test_a_token_naming_only_the_person_ends_all_their_portal_sessions(env):
    c, m, app = signed_in(env)
    st = app.state.store
    me = next(iter(st.sessions.values()))
    kw = dict(id_token="IT", access_token="AT", refresh_token="RT", access_exp=time.time() + 300)
    other_device = st.create(claims={**me.claims, "sid": "sess-2"}, **kw)
    someone = st.create(claims={**me.claims, "sub": "u2"}, **kw)
    assert post(c, logout_token(drop=("sid",))).status_code == 200
    assert set(st.sessions) == {someone.sid} and other_device.sid not in st.sessions


def test_sid_and_sub_must_both_match_when_both_are_named(env):
    c, m, app = signed_in(env)
    assert post(c, logout_token(sub="u2")).status_code == 200                     # valid token, but for another person's sid
    assert len(app.state.store.sessions) == 1


OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.mark.parametrize("token", [
    pytest.param(lambda: logout_token(key=OTHER), id="wrong-signature"),
    pytest.param(lambda: logout_token(kid="k-unknown", key=OTHER), id="unknown-key"),
    pytest.param(lambda: logout_token(aud="ou-webmail"), id="wrong-aud"),
    pytest.param(lambda: logout_token(iss="https://evil.test/realms/r"), id="wrong-iss"),
    pytest.param(lambda: logout_token(drop=("events",)), id="no-events"),
    pytest.param(lambda: logout_token(events={"http://schemas.openid.net/event/other": {}}), id="other-event"),
    pytest.param(lambda: logout_token(events={EVENT: "yes"}), id="event-not-object"),
    pytest.param(lambda: logout_token(nonce="n-1"), id="nonce-present"),
    pytest.param(lambda: logout_token(drop=("sub", "sid")), id="no-sub-no-sid"),
    pytest.param(lambda: logout_token(iat=int(time.time()) - 600, exp=int(time.time()) + 300), id="stale-iat"),
    pytest.param(lambda: logout_token(iat=int(time.time()) + 600, exp=int(time.time()) + 900), id="future-iat"),
    pytest.param(lambda: logout_token(drop=("iat",)), id="no-iat"),
    pytest.param(lambda: logout_token(drop=("jti",)), id="no-jti"),
    pytest.param(lambda: logout_token(exp=int(time.time()) - 120), id="expired"),
    pytest.param(lambda: jwt.encode({"iss": ISS, "aud": "ou-portal", "iat": int(time.time()), "jti": "x", "sub": "u1", "events": {EVENT: {}}},
                                    "secret-key-of-at-least-thirty-two-bytes!!", algorithm="HS256", headers={"kid": "k1"}), id="hmac"),
    pytest.param(lambda: "not-a-jwt", id="garbage"),
    pytest.param(lambda: "", id="empty"),
])
def test_invalid_logout_tokens_are_refused_and_end_nothing(env, token):
    c, m, app = signed_in(env)
    r = post(c, token())
    assert r.status_code == 400 and r.json() == {"error": "invalid_request"}
    assert len(app.state.store.sessions) == 1 and c.get("/account").status_code == 200


def test_a_replayed_logout_token_is_refused(env):
    c, m, app = signed_in(env)
    tok = logout_token(sub="u2", sid="sess-9")              # ends nothing of ours: the replay must be refused on its own merit
    assert post(c, tok).status_code == 200
    assert post(c, tok).status_code == 400
    assert post(c, logout_token(sub="u2", sid="sess-9")).status_code == 200   # a new jti is fine


def test_the_endpoint_takes_only_a_small_form_post(env):
    c, m, app = signed_in(env)
    assert c.post("/backchannel-logout", json={"logout_token": logout_token()}).status_code == 400
    assert c.post("/backchannel-logout", content="logout_token=" + "a" * 20000, headers=FORM).status_code == 400
    assert c.get("/backchannel-logout").status_code == 405
    assert len(app.state.store.sessions) == 1


def test_made_up_key_ids_do_not_make_the_portal_fetch_the_key_set_each_time(env):
    c, m, app = signed_in(env)
    before = sum(1 for _, u, _ in m.calls if u == ISS + "/certs")
    for i in range(5):
        assert post(c, logout_token(kid=f"made-up-{i}", key=OTHER)).status_code == 400
    assert sum(1 for _, u, _ in m.calls if u == ISS + "/certs") == before


def test_the_jti_memory_is_bounded(env):
    c, m, app = env
    st = app.state.store
    st.JTI_MAX = 3
    for i in range(5):
        assert not st.logout_seen(f"j{i}", time.time() + 100 + i)
    assert len(st.logout_jtis) == 3 and "j4" in st.logout_jtis


def test_portal_sign_out_ends_the_sign_in_service_session_too(env):
    """RP-initiated logout: the portal sends the browser to the realm's end-session endpoint with its ID token as the hint and its own
    client id and front page as the return address."""
    c, m, app = signed_in(env)
    import re
    csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)
    r = c.post("/logout", data={"csrf": csrf})
    loc = urlparse(r.headers["location"])
    q = parse_qs(loc.query)
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == ISS + "/protocol/openid-connect/logout"
    assert q["client_id"] == ["ou-portal"] and q["post_logout_redirect_uri"] == ["https://portal.test/"] and q["id_token_hint"][0].count(".") == 2
    assert not app.state.store.sessions


def test_a_chunked_oversized_body_and_a_repeated_token_field_are_refused(env):
    c, m, app = signed_in(env)

    def gen():
        for _ in range(40):
            yield b"a" * 1000
    assert c.post("/backchannel-logout", content=gen(), headers=FORM).status_code == 400
    tok = logout_token()
    assert c.post("/backchannel-logout", content=f"logout_token={tok}&logout_token={tok}", headers=FORM).status_code == 400
    assert len(app.state.store.sessions) == 1
