"""Telephony deployed by the ICS (P6.3): one PBX image, four units (Asterisk, the directory helper, the browser phone, its web front) behind the
telephony VM's TLS proxy; people sign in to the phone through Keycloak (client ou-phone). The configuration the engine writes, from a real plan."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent import guestspec as g  # noqa: E402

from ics import experimental  # noqa: E402
from ics.deploy import configure  # noqa: E402
from ics.deploy.plan import generate_plan  # noqa: E402
from tests.test_deploy_plan import cap, inp, pinned  # noqa: E402

DOMAIN = "phone.example"
LAYOUT = [{"name": "id", "components": ["identity", "edge", "portal"]},
          {"name": "files", "components": ["files", "office"]},
          {"name": "mail", "components": ["groupware"]},
          {"name": "pbx", "components": ["telephony"]}]


@pytest.fixture()
def ctx(monkeypatch):
    store = {}

    def fake_secret(rt, dep, name, make=None):
        if name not in store:
            store[name] = (make or (lambda: "cd" * 32))()
        return store[name]
    monkeypatch.setattr(configure, "secret", fake_secret)
    monkeypatch.setattr(configure, "_tls", lambda ctx, vm, *a: {"runbook": "cfg.tls", "params": {}})
    monkeypatch.setattr(configure, "scope_ca", lambda ctx, t: {"cert": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"})
    monkeypatch.setattr(configure, "office_trust", lambda pem, roots=(): pem)
    monkeypatch.setattr(experimental, "enabled", lambda name: name == "telephony")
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
    return rb, {f["path"]: f for f in rb["params"]["files"]}


def test_telephony_is_planned_as_four_units_of_one_image_with_the_media_range(ctx):
    vm = _vm(ctx.plan, "telephony")
    units = {x["name"][len(vm) + 1:]: x for x in ctx.plan["containers"] if x["vm"] == vm}
    assert sorted(units) == ["asterisk", "helper", "phone", "web"]
    assert len({u["digest"] for u in units.values()}) == 1                 # one image
    assert any(r["name"] == f"phone.{DOMAIN}" for r in ctx.plan["dns"])
    assert "phone" in configure.LOCAL_PORT and configure.LOCAL_PORT["phone"] == ("telephony", 8096)


def test_unit_specs_pass_the_agents_closed_schema_and_keep_the_phone_app_unprivileged(ctx):
    vm = _vm(ctx.plan, "telephony")
    cfg = {"registries": ["registry.ou.invalid"]}
    step = next(s for s in ctx.plan["steps"] if s.get("op") == "install" and s["target"] == vm and s["params"].get("component") == "telephony")
    seen = {r["params"]["name"]: g.check_deploy(r["params"], cfg) for r in step["params"]["runbooks"] if r["runbook"] == "podman.deploy_unit"}
    assert sorted(seen) == ["asterisk", "helper", "phone", "web"]
    assert seen["phone"]["user"] == "10050:10050" and seen["asterisk"]["user"] == seen["helper"]["user"] == "10061:10061"
    vols = lambda n: {v["name"]: v for v in seen[n]["volumes"]}  # noqa: E731
    assert set(vols("phone")) == {"sock", "trust"}                         # no PBX state, configuration or control socket
    assert vols("asterisk")["site"]["read_only"] and not vols("helper")["site"]["read_only"]   # only the helper writes the configuration
    assert {s["name"] for s in seen["helper"]["secrets"]} == {"pbx-ldap-bind-password"}
    assert {s["name"] for s in seen["phone"]["secrets"]} == {"phone-client-secret"}
    assert seen["phone"]["env"]["KC_ISSUER"] == f"https://auth.{DOMAIN}/realms/ou" and seen["phone"]["env"]["WSS_URL"] == f"wss://phone.{DOMAIN}/ws"


def test_pbx_configuration_reads_the_directory_read_only_and_serves_websocket_on_loopback(ctx):
    vm = _vm(ctx.plan, "telephony")
    rbs = configure.telephony_runbooks(ctx, vm)
    rb, site = _files(rbs, "site")
    assert rb["params"]["owner"] == configure.PBX_UID
    conf = json.loads(site["ou-pbx.json"]["content"])
    assert conf["ldap"]["bind_dn"] == "cn=svc-bind,ou=system,dc=phone,dc=example"          # the read-only bind account, never a writer
    assert conf["ldap"]["group_dn"] == "cn=mail-users,ou=groups,dc=phone,dc=example" and conf["ldap"]["port"] == 636
    assert conf["wss_url"] == f"wss://phone.{DOMAIN}/ws" and conf["domain"] == f"phone.{DOMAIN}"
    assert "password" not in site["ou-pbx.json"]["content"]                               # the bind password is a podman secret
    assert "bindaddr=127.0.0.1" in site["http_site.conf"]["content"] and "protocol=ws" in site["pjsip_site.conf"]["content"]
    assert "external_media_address" not in site["pjsip_site.conf"]["content"]             # no public IPv4 configured: no NAT mapping
    secrets_ = {r["params"]["name"]: r["params"]["value"] for r in rbs if r["runbook"] == "cfg.podman_secret"}
    assert secrets_ == {"pbx-ldap-bind-password": ctx.store["ldap-bind-password"], "phone-client-secret": ctx.store["phone-client-secret"]}
    for r in rbs:
        if r["runbook"] in c.CHECKS and r["runbook"] != "cfg.tls":                         # (cfg.tls is stubbed in this test)
            c.CHECKS[r["runbook"]](r["params"], {})                                         # every runbook passes the agent's schema


def test_phone_sign_in_client_has_pkce_and_back_channel_logout_and_exists_only_with_telephony(ctx):
    cl = configure.phone_client(f"phone.{DOMAIN}", "s3cret")
    assert cl["clientId"] == "ou-phone" and cl["redirectUris"] == [f"https://phone.{DOMAIN}/callback"]
    assert cl["attributes"]["pkce.code.challenge.method"] == "S256" and not cl["directAccessGrantsEnabled"] and not cl["publicClient"]
    assert cl["attributes"]["backchannel.logout.url"] == f"https://phone.{DOMAIN}/backchannel-logout"
    idvm = _vm(ctx.plan, "identity")
    text = json.dumps(configure.identity_runbooks(ctx, idvm))
    assert "ou-phone" in text                                                       # the realm of a scope with telephony has the client
    ctx.plan["vms"] = [v for v in ctx.plan["vms"] if "telephony" not in (v.get("components") or [])]
    assert "ou-phone" not in json.dumps(configure.identity_runbooks(ctx, idvm))           # and only then

def test_telephony_is_experimental_and_refused_without_the_hosts_opt_in(monkeypatch):
    monkeypatch.setattr(experimental, "enabled", lambda name: False)
    p = generate_plan(inp(profile="custom", users=20, domain=DOMAIN, custom_layout=LAYOUT), cap(4), pinned())
    assert p["errors"] or not any("telephony" in (v.get("components") or []) for v in p["vms"])
