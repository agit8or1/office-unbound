"""Self-service account gaps (roadmap P3.5): "Forgot password?" by e-mail through the deployment's own mail server, and the portal's
back-channel logout. Here: what the ICS renders into the realm (smtpServer and resetPasswordAllowed only with a mail server and an agent that
applies them in place; the portal client's back-channel logout URL), the agent's in-place reconcile of the mail settings, and the sign-in
texts of Keycloak's reset flow (no hint whether an account exists). The portal side is tested in portal/tests/test_backchannel.py."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402

from ics.deploy import brand, configure  # noqa: E402
from ics.deploy.plan import generate_plan  # noqa: E402
from tests.test_deploy_plan import cap, inp, pinned  # noqa: E402

PW = "Abcdefghijklmnop_qrstuv-0123456789"
DOMAIN = "reset.example"
WITH_MAIL = [{"name": "id", "components": ["identity", "edge", "portal"]}, {"name": "files", "components": ["files", "office"]},
             {"name": "mail", "components": ["groupware"]}]
NO_MAIL = WITH_MAIL[:2]


def _ctx(monkeypatch, layout):
    store = {}

    def fake_secret(rt, dep, name, make=None):
        if name not in store:
            store[name] = (make or (lambda: "s3cret-" + name.replace(":", "-")))()
        return store[name]
    monkeypatch.setattr(configure, "secret", fake_secret)
    p = generate_plan(inp(profile="custom", users=20, domain=DOMAIN, custom_layout=layout), cap(3), pinned())
    assert p["errors"] == [], p["errors"]
    addr = {v["name"]: f"10.0.0.{i + 10}" for i, v in enumerate(p["vms"])}
    agent = type("A", (), {"address": staticmethod(lambda vm: addr[vm])})()
    return type("C", (), {"plan": p, "rt": None, "deployment_id": "dep-1", "slug": "dep", "env": type("E", (), {"agent": agent})()})()


def _realm(rbs):
    return json.loads(next(f["content"] for r in rbs if r["runbook"] == "cfg.volume_files" for f in r["params"]["files"]
                           if f["path"].startswith("import/realm")))


def _id_vm(ctx):
    return next(v["name"] for v in ctx.plan["vms"] if "identity" in (v.get("components") or []))


def _with_smtp_feature(monkeypatch, has=True):
    monkeypatch.setattr(configure, "agent_features", lambda ctx, vm, rb: ["smtp"] if has and rb == "cfg.keycloak_realm" else [])
    monkeypatch.setattr(configure, "agent_has", lambda ctx, vm, rb: True)


# ---------------------------------------------------------------- the realm definition
def test_the_realm_sends_mail_through_the_deployments_own_mail_server_and_offers_the_reset(monkeypatch):
    ctx = _ctx(monkeypatch, WITH_MAIL)
    _with_smtp_feature(monkeypatch)
    rbs = configure.identity_runbooks(ctx, _id_vm(ctx))
    realm = _realm(rbs)
    assert realm["resetPasswordAllowed"] is True
    assert realm["smtpServer"] == {"host": f"mail.{DOMAIN}", "port": "25", "from": f"noreply@{DOMAIN}", "fromDisplayName": "Office Unbound",
                                   "starttls": "true", "ssl": "false", "auth": "false"}
    assert "password" not in realm["smtpServer"] and "user" not in realm["smtpServer"]          # no mail credential anywhere
    # the same settings reach an existing realm through the in-place reconcile
    rec = json.loads(next(r for r in rbs if r["runbook"] == "cfg.keycloak_realm")["params"]["realm_json"])
    assert rec["smtpServer"] == realm["smtpServer"] and rec["resetPasswordAllowed"] is True
    # the reset is Keycloak's own flow, rate-limited by its brute-force protection: nothing overrides either
    assert realm["bruteForceProtected"] is True and realm["failureFactor"] >= 1
    assert "resetCredentialsFlow" not in realm and "authenticationFlows" not in realm


def test_without_a_mail_server_there_is_no_reset_link_and_mail_settings_are_cleared(monkeypatch):
    ctx = _ctx(monkeypatch, NO_MAIL)
    _with_smtp_feature(monkeypatch)
    realm = _realm(configure.identity_runbooks(ctx, _id_vm(ctx)))
    assert realm["resetPasswordAllowed"] is False and realm["smtpServer"] == {}


def test_an_agent_without_the_feature_leaves_the_realm_as_before(monkeypatch):
    """An older identity agent would set resetPasswordAllowed in place but not the mail settings: the link would lead nowhere. Unchanged."""
    ctx = _ctx(monkeypatch, WITH_MAIL)
    _with_smtp_feature(monkeypatch, has=False)
    realm = _realm(configure.identity_runbooks(ctx, _id_vm(ctx)))
    assert realm["resetPasswordAllowed"] is False and "smtpServer" not in realm


def test_realm_json_smtp_modes():
    assert "smtpServer" not in json.loads(configure.realm_json(DOMAIN, PW))
    off = json.loads(configure.realm_json(DOMAIN, PW, smtp={}))
    assert off["smtpServer"] == {} and off["resetPasswordAllowed"] is False
    on = json.loads(configure.realm_json(DOMAIN, PW, smtp=configure.realm_smtp(DOMAIN, "mail." + DOMAIN)))
    assert on["smtpServer"]["host"] == "mail." + DOMAIN and on["resetPasswordAllowed"] is True


def test_the_portal_client_registers_its_back_channel_logout_url():
    for mail in ("mail.e2e.example", None):
        portal = next(x for x in configure.sso_clients("portal.e2e.example", mail, PW, PW if mail else None) if x["clientId"] == configure.PORTAL_CLIENT)
        a = portal["attributes"]
        assert a["backchannel.logout.url"] == "https://portal.e2e.example/backchannel-logout"
        assert a["backchannel.logout.session.required"] == "true"          # the logout token carries sid: only that sign-in's portal sessions end
        assert a["post.logout.redirect.uris"] == "https://portal.e2e.example/"   # RP-initiated sign-out returns to the portal


def test_the_backchannel_url_is_in_the_rendered_realm(monkeypatch):
    ctx = _ctx(monkeypatch, WITH_MAIL)
    _with_smtp_feature(monkeypatch)
    realm = _realm(configure.identity_runbooks(ctx, _id_vm(ctx)))
    portal = next(x for x in realm["clients"] if x["clientId"] == configure.PORTAL_CLIENT)
    assert portal["attributes"]["backchannel.logout.url"] == f"https://portal.{DOMAIN}/backchannel-logout"


# ---------------------------------------------------------------- the agent (0.10.12, feature smtp)
def test_the_agent_reports_the_smtp_feature_and_reconciles_the_mail_settings(monkeypatch):
    assert configure.REALM_SMTP_FEATURE in c.FEATURES["cfg.keycloak_realm"] and "smtpServer" in h.KC_REALM_KEYS
    puts = []
    cur = {"realm": "ou", "resetPasswordAllowed": False}

    def kc(method, path, token=None, body=None, form=None, ok=(200, 201, 204)):
        if path.endswith("/token"):
            return {"access_token": "t"}
        if method == "GET" and path == "/admin/realms/ou":
            return dict(cur)
        if method == "PUT" and path == "/admin/realms/ou":
            puts.append(body)
            cur.update(body)
            return None
        if method == "GET":
            return []
        raise AssertionError(f"unexpected {method} {path}")
    monkeypatch.setattr(h, "_kc", kc)
    monkeypatch.setattr(h, "_kc_ready", lambda: None)
    full = json.loads(configure.realm_json(DOMAIN, PW, smtp=configure.realm_smtp(DOMAIN, "mail." + DOMAIN)))
    rj = json.dumps({k: full[k] for k in ("realm", "smtpServer", "resetPasswordAllowed", "bruteForceProtected")})   # the realm settings only
    params = c.CHECKS["cfg.keycloak_realm"]({"realm_json": rj, "admin_password": PW}, {})
    done = h.keycloak_realm(params, None)
    assert {"smtpServer", "resetPasswordAllowed"} <= set(done["realm"])
    assert puts[0]["smtpServer"]["host"] == "mail." + DOMAIN and puts[0]["resetPasswordAllowed"] is True and puts[0]["realm"] == "ou"
    again = h.keycloak_realm(params, None)                                  # idempotent: nothing changes the second time
    assert again["realm"] == [] and len(puts) == 1


# ---------------------------------------------------------------- the sign-in texts (no account enumeration)
def test_the_reset_texts_never_say_whether_an_account_exists():
    msgs = dict(line.split("=", 1) for line in brand.keycloak_login_messages().splitlines() if "=" in line and not line.startswith("#"))
    assert msgs["doForgotPassword"] == "Forgot password?"
    for k in ("emailInstruction", "emailSentMessage"):
        assert "If an account" in msgs[k]
    # Keycloak's "user not found" texts are not overridden into something the reset page would show
    assert not {"invalidUserMessage", "userNotFoundMessage"} & set(msgs)
    files = {f["path"] for f in brand.keycloak_theme("https://portal.x/")}
    assert not any(p.endswith(".ftl") for p in files)                    # Keycloak's own reset pages, unmodified


@pytest.mark.parametrize("key", ["passwordResetSubject", "passwordResetBody", "passwordResetBodyHtml"])
def test_the_reset_message_is_branded(key):
    assert key in brand.keycloak_email_messages()
