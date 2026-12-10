"""Video meetings: the portal issues the Jitsi join token after its own sign-in (app/meet.py, /meet, /meet/<room>)."""
import dataclasses
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_portal as T  # noqa: E402
from app import meet  # noqa: E402
from app.config import _meet_url  # noqa: E402
from app.main import create_app  # noqa: E402

KEY = "ab" * 32
MEET = "https://meet.example.test/"


@pytest.fixture()
def signed_in():
    m = T.Mock()
    app = create_app(dataclasses.replace(T.CFG, meet_url=MEET, meet_secret=KEY), transport=httpx.MockTransport(m.handler))
    with TestClient(app, base_url=T.BASE) as c:
        c.follow_redirects = False
        _, q = T.login(c, m)
        T.finish(c, q)
        yield c


def test_room_names_and_links():
    assert meet.room_name("Team-Weekly") == "team-weekly"
    assert meet.room_name("https://meet.example.test/team-weekly?x=1#y") == "team-weekly"
    assert meet.room_name("https://meet.example.test/team-weekly/") == "team-weekly"
    for bad in ("", "ab", "-bad", "bad-", "a b c d", "x" * 65, "ünïcode", "a/../b", None, "room;drop"):
        assert meet.room_name(bad) is None, bad
    r = meet.new_room()
    assert meet.room_name(r) == r and len(r) == 14 and r != meet.new_room()


def test_the_token_is_for_one_room_two_minutes_and_carries_the_person():
    t = meet.join_token(KEY, "meet.example.test", "team-weekly", {"sub": "u1", "name": "Lab Bob", "email": "bob@example.test"}, now=1000)
    c = jwt.decode(t, KEY, algorithms=["HS256"], audience="ou-meet", options={"verify_exp": False})
    assert c["iss"] == "ou-meet" and c["sub"] == "meet.example.test" and c["room"] == "team-weekly" and c["exp"] - c["iat"] == 120
    assert c["context"]["user"] == {"id": "u1", "name": "Lab Bob", "email": "bob@example.test", "moderator": True}
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(t, "cd" * 32, algorithms=["HS256"], audience="ou-meet", options={"verify_exp": False})
    with pytest.raises(ValueError):
        meet.join_token(KEY, "meet.example.test", "../admin", {})


def test_joining_needs_the_portal_sign_in_and_redirects_with_a_fresh_token(signed_in):
    c = signed_in
    r = c.get("/meet/team-weekly")
    assert r.status_code == 303 and r.headers["referrer-policy"] == "no-referrer" and "no-store" in r.headers["cache-control"]
    loc = urlparse(r.headers["location"])
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == MEET + "team-weekly"
    tok = jwt.decode(parse_qs(loc.query)["jwt"][0], KEY, algorithms=["HS256"], audience="ou-meet")
    assert tok["room"] == "team-weekly" and tok["context"]["user"]["email"] == "bob@example.test"
    assert c.get("/meet/Bad%20Room").status_code == 404


def test_a_voice_call_from_chat_joins_with_the_camera_off(signed_in):
    """templates/chat/calls.js links a voice call as /meet/<room>?audio=1; a video call has no parameter."""
    c = signed_in
    c.follow_redirects = False
    loc = urlparse(c.get("/meet/abcd-efgh-jkmn", params={"audio": "1"}).headers["location"])
    assert loc.fragment == "config.startWithVideoMuted=true" and f"{loc.scheme}://{loc.netloc}{loc.path}" == MEET + "abcd-efgh-jkmn"
    assert urlparse(c.get("/meet/abcd-efgh-jkmn").headers["location"]).fragment == ""
    assert urlparse(c.get("/meet/abcd-efgh-jkmn", params={"audio": "yes"}).headers["location"]).fragment == ""


def test_signed_out_people_sign_in_first_and_come_back():
    m = T.Mock()
    app = create_app(dataclasses.replace(T.CFG, meet_url=MEET, meet_secret=KEY), transport=httpx.MockTransport(m.handler))
    with TestClient(app, base_url=T.BASE) as c:
        c.follow_redirects = False
        r = c.get("/meet/team-weekly")
        assert r.status_code == 303 and r.headers["location"] == "/login?next=%2Fmeet%2Fteam-weekly"


def test_the_meet_page_starts_and_joins_and_the_rail_shows_meet(signed_in):
    c = signed_in
    h = c.get("/meet").text
    assert 'data-meet="new"' in h and 'action="/meet"' in h and 'data-app="meet"' in h
    new = h.split('data-meet="new"', 1)[0].rsplit('href="/meet/', 1)[1].split('"', 1)[0]
    assert meet.room_name(new) == new
    r = c.get("/meet", params={"room": "https://meet.example.test/Team-Weekly"})
    assert r.status_code == 303 and r.headers["location"] == "/meet/team-weekly"
    h = c.get("/meet", params={"room": "not a room"}).text
    assert 'aria-invalid="true"' in h and 'role="alert"' in h
    assert 'data-app="meet"' in c.get("/").text


def test_without_meetings_there_is_no_meet_page_and_no_rail_item():
    m = T.Mock()
    app = create_app(T.CFG, transport=httpx.MockTransport(m.handler))
    with TestClient(app, base_url=T.BASE) as c:
        c.follow_redirects = False
        _, q = T.login(c, m)
        T.finish(c, q)
        assert c.get("/meet").status_code == 404 and c.get("/meet/team-weekly").status_code == 404
        assert 'data-app="meet"' not in c.get("/").text


def test_meet_url_setting():
    assert _meet_url("https://meet.acme.example") == "https://meet.acme.example/"
    for bad in (None, "", "http://meet.acme.example", "https://meet.acme.example/?x", "javascript:alert(1)"):
        assert _meet_url(bad) == ""
