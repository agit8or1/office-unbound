"""Video meetings deployed by the ICS (Jitsi: Prosody, Jicofo, videobridge and the web front behind the meetings VM's TLS proxy; join
tokens issued by the portal): the configuration the engine writes, generated from a real plan, without a node."""
import os
import re
import sys

import secrets

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

from ics.deploy import configure  # noqa: E402
from ics.deploy.plan import generate_plan  # noqa: E402
from tests.test_deploy_plan import cap, inp, pinned  # noqa: E402

DOMAIN = "meet.example"
LAYOUT = [{"name": "id", "components": ["identity", "edge", "portal"]},
          {"name": "files", "components": ["files", "office", "chat"]},
          {"name": "mail", "components": ["groupware"]},
          {"name": "meet", "components": ["meetings"]}]


@pytest.fixture()
def ctx(monkeypatch):
    store = {}

    def fake_secret(rt, dep, name, make=None):
        if name not in store:
            store[name] = (make or (lambda: secrets.token_urlsafe(32)))()   # the production default (a hex default hid job c2fdb23d)
        return store[name]
    monkeypatch.setattr(configure, "secret", fake_secret)
    monkeypatch.setattr(configure, "_tls", lambda ctx, vm, *a: {"runbook": "cfg.tls", "params": {}})
    p = generate_plan(inp(profile="custom", users=20, domain=DOMAIN, custom_layout=LAYOUT), cap(4), pinned())
    assert p["errors"] == [], p["errors"]
    addr = {v["name"]: f"10.0.0.{i + 10}" for i, v in enumerate(p["vms"])}
    agent = type("A", (), {"address": staticmethod(lambda vm: addr[vm])})()
    x = type("C", (), {"plan": p, "rt": None, "deployment_id": "dep-1", "slug": "dep", "env": type("E", (), {"agent": agent})()})()
    x.store = store
    return x


def _vm(p, comp):
    return next(v["name"] for v in p["vms"] if comp in (v.get("components") or []))


def _files(rbs, volume):
    rb = next(r for r in rbs if r["runbook"] == "cfg.volume_files" and r["params"]["volume"] == volume)
    return {f["path"]: f for f in rb["params"]["files"]}


def test_meetings_are_planned_with_their_four_parts_and_the_media_port(ctx):
    vm = _vm(ctx.plan, "meetings")
    names = sorted(x["name"][len(vm) + 1:] for x in ctx.plan["containers"] if x["vm"] == vm)
    assert names == ["jicofo", "jitsi-web", "jvb", "prosody"]
    assert any(r["name"] == f"meet.{DOMAIN}" for r in ctx.plan["dns"])


def test_jitsi_is_configured_loopback_only_with_token_sign_in_and_guests(ctx):
    vm = _vm(ctx.plan, "meetings")
    rbs = configure.meetings_runbooks(ctx, vm)
    meet = f"meet.{DOMAIN}"
    secret = ctx.store["meet-jwt-secret"]
    pc = _files(rbs, "prosody")["prosody.cfg.lua"]
    assert pc["mode"] == 0o600
    p = pc["content"]
    assert 'interfaces = { "127.0.0.1" }' in p and 'http_interfaces = { "127.0.0.1" }' in p and "s2s_ports = { }" in p
    assert "daemonize = false" in p and "allow_registration = false" in p
    assert f'VirtualHost "{meet}"\n    authentication = "token"' in p and f'app_secret = "{secret}"' in p and "allow_empty_token = false" in p
    assert f'VirtualHost "guest.{meet}"\n    authentication = "jitsi-anonymous"' in p
    assert f'Component "conference.{meet}" "muc"' in p and '"token_verification"' in p
    assert "@" + "MEET_HOST@" not in p and "@JWT" not in p
    acc = _files(rbs, "pdata")
    assert set(acc) == {"ouauth/accounts/focus.dat", "ouauth/accounts/jvb.dat", "ouauth/roster/focus.dat"}
    roster = acc["ouauth/roster/focus.dat"]["content"]                    # focus.<meet> receives Jicofo's presence (conference requests)
    assert f'["focus.{meet}"] = {{\n\t\t["subscription"] = "from";' in roster and acc["ouauth/roster/focus.dat"]["mode"] == 0o600
    assert acc["ouauth/accounts/focus.dat"]["content"].endswith(f'["password"] = "{ctx.store["meet-focus-password"]}";\n}};\n')
    j = _files(rbs, "jicofo")["jicofo.conf"]["content"]
    assert "type = JWT" in j and f'login-url = "{meet}"' in j and 'hostname = "127.0.0.1"' in j and f'password = "{ctx.store["meet-focus-password"]}"' in j
    assert "health {\n    enabled = true" in j                                 # /about/health for the container check
    v = _files(rbs, "jvb")["jvb.conf"]["content"]
    assert f'PASSWORD = "{ctx.store["meet-jvb-password"]}"' in v and 'domain = "' + meet + ':443"' in v
    assert "private { host = \"127.0.0.1\", port = 8081 }" in v           # not 8080: the web front listens there (one network namespace)
    assert "static-mappings = [  ]" in v                                   # no public address configured: no NAT mapping
    assert "require-valid-address = false" in v                            # ...so a private address is accepted by the health check
    cj = _files(rbs, "web")["config.js"]["content"]
    assert f"domain: '{meet}'" in cj and f"anonymousdomain: 'guest.{meet}'" in cj and f"wss://{meet}/xmpp-websocket" in cj
    assert f"tokenAuthUrl: 'https://portal.{DOMAIN}/meet/{{room}}'" in cj or "tokenAuthUrl: 'https://app." in cj
    assert "disableThirdPartyRequests: true" in cj and "p2p: { enabled: false }" in cj
    sites = [r for r in rbs if r["runbook"] == "cfg.nginx_site"]
    assert [s["params"]["name"] for s in sites] == ["meet"] and sites[0]["params"]["upstream"] == "http://127.0.0.1:8080"


def test_meetings_without_a_portal_are_refused(ctx, monkeypatch):
    monkeypatch.setattr(configure, "portal_url", lambda plan, t: None)
    with pytest.raises(configure.ConfigError, match="portal"):
        configure.meetings_runbooks(ctx, _vm(ctx.plan, "meetings"))


def test_the_portal_gets_the_meeting_settings_only_from_agents_that_pass_them(ctx, monkeypatch):
    vm = _vm(ctx.plan, "portal")
    monkeypatch.setattr(configure, "portal_admin", lambda ctx_, vm_: None)
    monkeypatch.setattr(configure, "portal_agent_features", lambda ctx_, vm_: [])
    params = next(r["params"] for r in configure.portal_runbooks(ctx, vm) if r["runbook"] == "cfg.portal")
    assert "meet" not in params
    monkeypatch.setattr(configure, "portal_agent_features", lambda ctx_, vm_: ["meet"])
    params = next(r["params"] for r in configure.portal_runbooks(ctx, vm) if r["runbook"] == "cfg.portal")
    assert params["meet"] == {"url": f"https://meet.{DOMAIN}/", "secret": ctx.store["meet-jwt-secret"]}
    assert c.check_portal(params, {})["meet"] == params["meet"]                       # what the ICS sends is what the agent accepts
    assert "meet" in c.FEATURES["cfg.portal"]
    red = configure.redact("cfg.portal", params)
    assert ctx.store["meet-jwt-secret"] not in str(red)


@pytest.mark.parametrize("bad", [{"url": "http://meet.example/", "secret": "ab" * 32}, {"url": "https://meet.example/", "secret": "short"},
                                 {"url": "https://meet.example/", "secret": "ab" * 32, "x": 1}, "yes"])
def test_the_agent_refuses_meeting_settings_outside_its_schema(bad):
    with pytest.raises(Reject):
        c.check_portal_meet(bad)


def test_the_videobridge_announces_the_public_address_behind_nat(ctx, monkeypatch):
    class _S:
        public_ipv4 = "203.0.113.7"

    class _DB:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    from ics import netsettings
    monkeypatch.setattr(netsettings, "get", lambda db: _S())
    ctx.rt = type("R", (), {"session": lambda self: _DB()})()
    vm = _vm(ctx.plan, "meetings")
    v = _files(configure.meetings_runbooks(ctx, vm), "jvb")["jvb.conf"]["content"]
    own = ctx.env.agent.address(vm)
    assert re.search(r'static-mappings = \[ \{ local-address = "%s", public-address = "203\.0\.113\.7" \} \]' % re.escape(own), v)
    assert "require-valid-address = true" in v


def test_the_meeting_secret_is_hex_and_an_earlier_base64url_secret_is_still_accepted(ctx):
    """northstar-demo job c2fdb23d (2026-12-01): meet-jwt-secret was made with the default maker (base64url) while the agent accepted only
    hex, so cfg.portal refused it after Prosody had been configured with it. New secrets are hex; the stored form keeps working."""
    assert re.fullmatch(r"[0-9a-f]{64}", configure.meet_secret(ctx, None))
    for ok in (secrets.token_hex(32), secrets.token_urlsafe(32)):
        assert c.check_portal_meet({"url": "https://meet.example/", "secret": ok})["secret"] == ok
    for bad in ("A" * 42, "A" * 44, "ab" * 31, "a+b/" * 11, 'x"' * 22):
        with pytest.raises(Reject):
            c.check_portal_meet({"url": "https://meet.example/", "secret": bad})
