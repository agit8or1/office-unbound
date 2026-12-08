"""Groups and branding of an ICS-created deployment (roadmap P4.2): directory.group.create / .update / .delete / .set_members and
directory.branding.set, the read endpoints, the portal-facing branding of a DeploymentCtx and the tenant-context route. The agent is the
in-memory stand-in of test_deploy_accounts (gateway.agentcall.execute); every call it sees is checked against the agent's own schema."""
import base64
import json
import os
import sys

import pytest
from pydantic import ValidationError
from sqlalchemy import text

from ics.deploy import accounts, branding, groups

from . import test_deploy_accounts as base
from .test_tenant_console import ctxw, _plans  # noqa: F401
from .test_review5 import world  # noqa: F401
from .test_tenants_api import tenants  # noqa: F401

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfgspec as c  # noqa: E402

LIST = {"cfg.ldap_list": {"suffix": "dc=acme,dc=example", "truncated": False,
                          "people": [{"uid": "ou-admin", "display_name": "Administrator", "groups": ["org-admin"]},
                                     {"uid": "jane", "display_name": "Jane Doe", "groups": ["Sales", "mail-users"]},
                                     {"uid": "bob", "display_name": "Bob", "groups": ["mail-users"]}],
                          "groups": [{"cn": "Sales", "members": ["jane"], "description": "Sales team"},
                                     {"cn": "mail-users", "members": ["bob", "jane", "ou-admin"]},
                                     {"cn": "org-admin", "members": ["ou-admin"]}]},
        "cfg.ldap_group": {"cn": "x", "created": True, "deleted": True, "updated": True}}


def _env(rt, client, mk_user, login, monkeypatch, caps=True):
    base.rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    base._setup(rt, monkeypatch, calls, LIST)
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: ({k: {"enabled": True} for k in c.CFG_RUNBOOKS} if caps else {"cfg.ldap_list": {}}))
    return adm, ah, apr, aph, calls


def _schema_ok(calls):
    for _node, rb, params in calls:
        assert c.CHECKS[rb](dict(params), {"enabled": True}) == params, rb


def _plan(adm, ah, action, params):
    return adm.post("/api/v1/plans", json={"action": action, "params": params}, headers=ah)


# ---------------------------------------------------------------- models
@pytest.mark.parametrize("name", ["opencloudUser", "OPENCLOUDUSER", "opencloudAdmin", "opencloudSpaceAdmin", "opencloudGuest", "mail-users",
                                  "org-admin", "Org-Admin", "opencloudX", "admins", "ou-staff", "default-roles-ou"])
def test_system_and_reserved_group_names_are_refused_by_every_action(name):
    for model, extra in ((groups.GroupCreate, {}), (groups.GroupDelete, {}), (groups.GroupMembers, {"add": ["jane"]}),
                         (groups.GroupUpdate, {"description": "x"})):
        with pytest.raises(ValidationError):
            model(deployment="prod", name=name, **extra)
    with pytest.raises(ValidationError):
        groups.GroupUpdate(deployment="prod", name="Sales", new_name=name)
    assert groups.is_system(name) and c.reserved_group(name)   # the ICS and the node agree


def test_every_accounts_group_is_protected():
    for g in (*accounts.GROUPS, *accounts.USER_GROUPS, *accounts.NEVER_GROUPS):
        assert groups.is_system(g) and c.reserved_group(g)


@pytest.mark.parametrize("bad", [{"name": "Sa les"}, {"name": "Sales", "description": "two\nlines"}, {"name": "Sales", "add": ["x"]},
                                 {"name": "Sales", "members": ["jane"]}])
def test_bad_shapes_are_refused(bad):
    with pytest.raises(ValidationError):
        groups.GroupCreate(deployment="prod", **bad)
    with pytest.raises(ValidationError):
        groups.GroupMembers(deployment="prod", name="Sales", add=["jane"], remove=["jane"])
    with pytest.raises(ValidationError):
        groups.GroupMembers(deployment="prod", name="Sales")
    with pytest.raises(ValidationError):
        groups.GroupUpdate(deployment="prod", name="Sales")


# ---------------------------------------------------------------- read
def test_groups_are_listed_live_for_admins_with_system_groups_marked(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    op, _ = login(mk_user("op", "operator"))
    assert op.get("/api/v1/deployments/prod/groups").status_code == 403
    assert adm.get("/api/v1/deployments/nope/groups").status_code == 404
    r = adm.get("/api/v1/deployments/prod/groups").json()
    assert r["available"] and r["can_manage"] and r["mail_distribution"] is True
    assert [(g["name"], g["system"]) for g in r["groups"]] == [("Sales", False), ("mail-users", True), ("org-admin", True)]
    assert r["groups"][0] == {"name": "Sales", "description": "Sales team", "members": ["jane"], "system": False, "mail": None,
                                  "mail_senders": None}
    assert {p["username"] for p in r["people"]} == {"ou-admin", "jane", "bob"}
    assert calls == [("node-acme-prod-id", "cfg.ldap_list", {"domain": "acme.example"})]
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {"cfg.ldap_list": {}})   # an agent before cfg.ldap_group
    r = adm.get("/api/v1/deployments/prod/groups").json()
    assert r["can_manage"] is False and accounts.GROUP_NEEDED in r["manage_unavailable_reason"]


# ---------------------------------------------------------------- actions
def test_create_is_normal_risk_checked_live_and_sends_the_closed_runbook(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    op, oh = login(mk_user("op", "operator"))
    p = {"deployment": "prod", "name": "Support", "description": "Help desk"}
    assert _plan(op, oh, "directory.group.create", p).status_code == 403                      # admin only, like the directory actions
    assert _plan(adm, ah, "directory.group.create", {**p, "name": "mail-users"}).status_code == 422
    r = _plan(adm, ah, "directory.group.create", {**p, "name": "sales"})                     # LDAP names compare without case
    assert r.status_code == 409 and "already exists" in r.text
    r = _plan(adm, ah, "directory.group.create", p)
    assert r.status_code in (200, 201) and r.json()["risk"] == "normal", r.text
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.create", p)
    assert job["status"] == "succeeded", job
    sent = [x for x in calls if x[1] == "cfg.ldap_group"]
    assert sent == [("node-acme-prod-id", "cfg.ldap_group", {"domain": "acme.example", "op": "create", "cn": "Support", "description": "Help desk"})]
    _schema_ok(calls)
    with rt.session() as db:
        det = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.group_created'")).scalar()
    assert det["group"] == "Support" and det["deployment"] == "prod"


def test_create_is_refused_when_the_agent_lacks_the_runbook(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch, caps=False)
    r = _plan(adm, ah, "directory.group.create", {"deployment": "prod", "name": "Support"})
    assert r.status_code == 409 and accounts.GROUP_NEEDED in r.text


def test_delete_is_high_risk_and_never_touches_a_system_group(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    assert _plan(adm, ah, "directory.group.delete", {"deployment": "prod", "name": "org-admin"}).status_code == 422
    assert _plan(adm, ah, "directory.group.delete", {"deployment": "prod", "name": "Ghost"}).status_code == 409
    r = _plan(adm, ah, "directory.group.delete", {"deployment": "prod", "name": "Sales"})
    assert r.status_code in (200, 201) and r.json()["risk"] == "high" and "1 member" in r.json()["warning"]
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.delete", {"deployment": "prod", "name": "Sales"}, login(mk_user("third", "approver")))
    assert job["status"] == "succeeded", job
    assert [x[2] for x in calls if x[1] == "cfg.ldap_group"] == [{"domain": "acme.example", "op": "delete", "cn": "Sales"}]
    _schema_ok(calls)


def test_update_renames_and_describes(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    assert _plan(adm, ah, "directory.group.update", {"deployment": "prod", "name": "Sales", "new_name": "mail-users"}).status_code == 422
    assert _plan(adm, ah, "directory.group.update", {"deployment": "prod", "name": "mail-users", "description": "x"}).status_code == 422
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.update", {"deployment": "prod", "name": "Sales", "new_name": "Sales-EU", "description": ""})
    assert job["status"] == "succeeded", job
    assert [x[2] for x in calls if x[1] == "cfg.ldap_group"] == [{"domain": "acme.example", "op": "update", "cn": "Sales", "new_cn": "Sales-EU",
                                                                 "description": ""}]
    _schema_ok(calls)


def test_members_are_changed_per_person_with_the_existing_runbook(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    r = _plan(adm, ah, "directory.group.set_members", {"deployment": "prod", "name": "Sales", "add": ["ghost"]})
    assert r.status_code == 409 and "not a person" in r.text
    assert _plan(adm, ah, "directory.group.set_members", {"deployment": "prod", "name": "mail-users", "add": ["bob"]}).status_code == 422
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_members", {"deployment": "prod", "name": "Sales", "add": ["bob"], "remove": ["jane", "ou-admin"]})
    assert job["status"] == "succeeded", job
    assert job["result"]["added"] == ["bob"] and job["result"]["removed"] == ["jane"]          # ou-admin was not a member: no call
    assert [x[2] for x in calls if x[1] == "cfg.ldap_groups"] == [{"domain": "acme.example", "uid": "bob", "add": ["Sales"], "remove": []},
                                                                  {"domain": "acme.example", "uid": "jane", "add": [], "remove": ["Sales"]}]
    assert not any(x[1] == "cfg.ldap_group" for x in calls)
    _schema_ok(calls)


def test_a_group_that_vanished_after_approval_is_not_changed(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    r = _plan(adm, ah, "directory.group.set_members", {"deployment": "prod", "name": "Sales", "add": ["bob"]})
    assert r.status_code in (200, 201)
    LIST2 = json.loads(json.dumps(LIST))
    LIST2["cfg.ldap_list"]["groups"] = [g for g in LIST2["cfg.ldap_list"]["groups"] if g["cn"] != "Sales"]
    calls.clear()
    monkeypatch.setattr(base.gateway.agentcall, "execute", lambda rt_, node, rb, params, deadline=0: (calls.append((node, rb, params)) or
                                                                                                   {"status": "ok", "result": {"result": LIST2.get(rb, {})}}))
    a = apr.post(f"/api/v1/plans/{r.json()['plan_id']}/approve", headers=aph)
    assert base.worker.run_once(rt)
    job = adm.get(f"/api/v1/jobs/{a.json()['job_id']}").json()
    assert job["status"] == "failed" and "no longer a group" in job["error"]["message"]
    assert not any(x[1] == "cfg.ldap_groups" for x in calls)


# ---------------------------------------------------------------- branding
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
WEBP = b"RIFF\x10\x00\x00\x00WEBPVP8 " + b"\x00" * 16
SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'


def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()


def test_branding_validation():
    assert branding.BrandingSet(deployment="prod", accent="#1F6FEB").accent == "#1f6feb"
    branding.BrandingSet(deployment="prod", logo=b64(PNG))
    branding.BrandingSet(deployment="prod", logo=b64(WEBP))
    branding.BrandingSet(deployment="prod", logo=b64(b"\xff\xd8\xff\xe0" + b"\x00" * 10))
    for bad in ({"accent": "#fff"}, {"accent": "#ffffff"}, {"accent": "red"}, {"accent": "#12345g"}, {"logo": b64(SVG)},
                {"logo": b64(b"GIF89a" + b"\x00" * 10)}, {"logo": "not base64!"}, {"logo": b64(b"\x89PNG\r\n\x1a\n" + b"\x00" * branding.MAX_LOGO)},
                {"logo": b64(PNG), "remove_logo": True}, {"title": "x"}):
        with pytest.raises(ValidationError):
            branding.BrandingSet(deployment="prod", **bad)


def test_branding_is_set_by_an_approved_action_and_served_to_the_deployments_portal(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    assert adm.get("/api/v1/deployments/prod/branding").json() == {"deployment": "prod", "accent": None, "has_logo": False, "logo_type": None,
                                                                   "logo_sha256": None, "logo_bytes": None}
    p = {"deployment": "prod", "accent": "#1f6feb", "logo": b64(PNG)}
    r = _plan(adm, ah, "directory.branding.set", p)
    assert r.status_code in (200, 201) and r.json()["risk"] == "normal", r.text
    assert r.json()["branding"]["logo"] == "replace" and r.json()["branding"]["logo_type"] == "image/png"
    assert adm.get("/api/v1/deployments/prod/branding").json()["accent"] is None             # nothing changes before approval
    job = base._run_plan(adm, ah, apr, aph, "directory.branding.set", p)
    assert job["status"] == "succeeded", job
    b = adm.get("/api/v1/deployments/prod/branding").json()
    assert b["accent"] == "#1f6feb" and b["has_logo"] and b["logo_type"] == "image/png" and b["logo_bytes"] == len(PNG)
    lg = adm.get("/api/v1/deployments/prod/branding/logo")
    assert lg.status_code == 200 and lg.content == PNG and lg.headers["content-type"] == "image/png"
    assert lg.headers["x-content-type-options"] == "nosniff" and "sandbox" in lg.headers["content-security-policy"]
    with rt.session() as db:   # the image is in the encrypted plan part only: plans, audit and job results hold its digest
        dump = json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT details FROM audit_events")).all()])
        dump += json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT p.params, j.result FROM plans p JOIN jobs j ON j.plan_id = p.id")).all()])
        dep_id = db.execute(text("SELECT id FROM deployments WHERE slug = 'prod'")).scalar()
    assert b64(PNG) not in dump and b["logo_sha256"] in dump
    # the deployment's portal (tenant admin API with its own credential, DeploymentCtx) now gets it
    from ics.tenant_admin import deployment as tdep
    ctx = type("C", (), {})()
    with rt.session() as db:
        ctx.db, ctx.d = db, type("D", (), {"id": dep_id})()
        ctx.apps = lambda: {"mail": "mail-users"}
        ctx.domain = "acme.example"
        assert tdep.branding(ctx)["accent"] == "#1f6feb" and tdep.branding(ctx)["has_logo"] is True
        assert tdep.logo(ctx) == (PNG, "image/png")
    # keep the logo, change the colour; then remove the logo
    job = base._run_plan(adm, ah, apr, aph, "directory.branding.set", {"deployment": "prod", "accent": "#0b5394"})
    assert job["status"] == "succeeded" and job["result"]["logo"] == "keep"
    assert adm.get("/api/v1/deployments/prod/branding").json()["has_logo"] is True
    job = base._run_plan(adm, ah, apr, aph, "directory.branding.set", {"deployment": "prod", "remove_logo": True})
    assert job["status"] == "succeeded"
    b = adm.get("/api/v1/deployments/prod/branding").json()
    assert b["accent"] is None and b["has_logo"] is False
    assert adm.get("/api/v1/deployments/prod/branding/logo").status_code == 404
    assert _plan(adm, ah, "directory.branding.set", {"deployment": "nope", "accent": "#1f6feb"}).status_code == 404
    op, oh = login(mk_user("op", "operator"))
    assert _plan(op, oh, "directory.branding.set", {"deployment": "prod", "accent": "#1f6feb"}).status_code == 403


# ---------------------------------------------------------------- tenant context
def test_group_and_branding_changes_in_the_tenant_context_are_attributed_plans(rt, ctxw, monkeypatch):  # noqa: F811
    a = ctxw["ca"]
    monkeypatch.setattr(groups, "_directory", lambda rt_, db, slug: (type("D", (), {"slug": slug, "id": "x"})(), "node-x", "acme.example.com",
                                                                     LIST["cfg.ldap_list"]))
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {"cfg.ldap_group": {}})
    c_, h = ctxw["adm"]
    r = c_.post(f"/api/v1/tenants/{a}/admin/directory", headers=h, json={"action": "directory.group.create", "params": {"deployment": "dep-a", "name": "Support"}})
    assert r.status_code == 202, r.text
    assert r.json()["acting_in_tenant"]["platform_admin"] == "plat-adm" and r.json()["status"] == "pending_approval"
    r = c_.post(f"/api/v1/tenants/{a}/admin/directory", headers=h, json={"action": "directory.branding.set", "params": {"deployment": "dep-a", "accent": "#1f6feb"}})
    assert r.status_code == 202, r.text
    assert c_.post(f"/api/v1/tenants/{a}/admin/directory", headers=h,
                   json={"action": "directory.account.set", "params": {"deployment": "dep-a"}}).status_code == 422   # only the listed actions
    assert c_.post(f"/api/v1/tenants/{a}/admin/directory", headers=h,
                   json={"action": "directory.group.create", "params": {"deployment": "dep-b", "name": "Support"}}).status_code == 404
    with rt.session() as db:
        kinds = [x.kind for x in db.execute(text("SELECT kind FROM tenant_requests ORDER BY created_at")).all()]
    assert kinds == ["group.create", "branding.set"]
    assert [p.action for p in _plans(rt)] == ["directory.group.create", "directory.branding.set"]
    sc, sh = ctxw["sadm"]   # scoped to tenant A only: tenant B answers 404
    assert sc.post(f"/api/v1/tenants/{ctxw['cb']}/admin/directory", headers=sh,
                   json={"action": "directory.group.create", "params": {"deployment": "dep-b", "name": "Support"}}).status_code == 404


# ---------------------------------------------------------------- group mail addresses (directory.group.set_mail)
def _mail_env(rt, client, mk_user, login, monkeypatch):
    from . import test_deploy_mailadmin as mb
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    res = {**LIST, "cfg.gw_mbx_state": json.loads(json.dumps(mb.STATE)), "cfg.gw_lists": {"lists": {}, "changed": True},
           "cfg.gw_group_mail": {"lists": {}, "internal": [], "changed": True},
           "cfg.gw_group_senders": {"lists": {}, "internal": [], "members": [], "changed": True}}
    calls_ = []
    monkeypatch.setattr(base.gateway.agentcall, "execute", lambda rt_, node, rb, params, deadline=0: (calls_.append((node, rb, params)) or
                                                                                                   {"status": "ok", "result": {"result": res.get(rb, {"ok": True})}}))
    monkeypatch.setitem(accounts.HOOKS, "people", lambda rt_, db, slug: {"people": list(mb.PEOPLE)})
    # an agent call after the job's own audit event would deadlock live (the chain lock is held until the job commits): record the order
    from ics import audit as audit_mod
    real_append, real_exec = audit_mod.append, base.gateway.agentcall.execute
    SEQ.clear()

    def append(db, kind, *a, **k):
        if kind.startswith("deployment."):
            SEQ.append(("audit", kind))
        return real_append(db, kind, *a, **k)

    def execute(rt_, node, rb, params, deadline=0):
        SEQ.append(("call", rb))
        return real_exec(rt_, node, rb, params, deadline)
    monkeypatch.setattr(audit_mod, "append", append)
    monkeypatch.setattr(base.gateway.agentcall, "execute", execute)
    return adm, ah, apr, aph, calls_, res


SEQ: list = []


def _no_call_after_audit():
    seen = False
    for kind, _x in SEQ:
        if kind == "audit":
            seen = True
        elif seen:
            raise AssertionError(f"agent call after the job's audit event: {SEQ}")


LIST_RBS = ("cfg.gw_lists", "cfg.gw_group_mail", "cfg.gw_group_senders")


def _lists_sent(calls):
    return [x[2] for x in calls if x[1] in LIST_RBS]


def test_group_mail_model():
    assert groups.GroupMail(deployment="prod", name="Sales", address="sales").address == "sales"
    assert groups.GroupMail(deployment="prod", name="Sales").address is None
    for bad in ({"address": "Sales"}, {"address": "sales@acme.example"}, {"address": "postmaster"}, {"address": "a b"},
                {"name": "mail-users", "address": "all"}, {"address": "x", "forward": "y@evil.example"}):
        with pytest.raises(ValidationError):
            groups.GroupMail(**{"deployment": "prod", "name": "Sales", **bad})
    from ics.actions import CATALOG, ActionType, _EXEC, _PRECHECK
    from ics.tenancy import resolve
    spec = CATALOG[ActionType("directory.group.set_mail")]
    assert spec["admin_only"] is True and spec["risk"] == "normal" and ActionType("directory.group.set_mail") in _EXEC | _PRECHECK
    assert resolve.REFS["directory.group.set_mail"] == [("deployment", "deployment")]
    assert "0.10.18" in groups.LISTS_NEEDED and "0.10.19" in groups.SENDERS_NEEDED
    assert groups.GroupMail(deployment="prod", name="Sales", address="sales").senders == "organisation"   # like a Microsoft 365 group
    assert groups.GroupMail(deployment="prod", name="Sales", address="sales", senders="anyone").senders == "anyone"
    with pytest.raises(ValidationError):
        groups.GroupMail(deployment="prod", name="Sales", address="sales", senders="everyone")


def test_build_lists_keeps_members_with_a_mailbox_and_drops_vanished_groups():
    stored = {"sales": {"cn": "Sales", "local": "sales"}, "gone": {"cn": "Gone", "local": "gone"}, "empty": {"cn": "Empty", "local": "nobody"}}
    lists, empty = groups.build_lists(stored, [{"cn": "Sales", "members": ["jane", "bob", "carl"]}, {"cn": "Empty", "members": ["carl"]}],
                                      {"jane", "bob"})
    assert lists == {"sales": ["bob", "jane"]} and empty == ["nobody"]


def test_set_mail_checks_the_address_stores_it_and_sends_the_whole_set(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _mail_env(rt, client, mk_user, login, monkeypatch)
    P = {"deployment": "prod", "name": "Sales"}
    for addr, why in (("bob", "the address of the person bob"), ("support", "a shared mailbox"), ("j.doe", "an alternative address of jane"),
                      ("old", "kept mailbox")):
        r = _plan(adm, ah, "directory.group.set_mail", {**P, "address": addr})
        assert r.status_code == 409 and why in r.text, (addr, r.text)
    assert _plan(adm, ah, "directory.group.set_mail", P).status_code == 409          # nothing to remove
    r = _plan(adm, ah, "directory.group.set_mail", {**P, "address": "sales"})
    assert r.status_code in (200, 201), r.text
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_mail", {**P, "address": "sales"})
    assert job["status"] == "succeeded", job
    assert job["result"]["mail"] == "sales@acme.example"
    assert _lists_sent(calls) == [{"domain": "acme.example", "lists": {"sales": ["jane"]}, "internal": ["sales"], "members": []}]
    assert [x[1] for x in calls if x[1] in LIST_RBS] == ["cfg.gw_group_senders"]
    _schema_ok([x for x in calls if x[1] in LIST_RBS])
    lst = adm.get("/api/v1/deployments/prod/groups").json()
    g = next(x for x in lst["groups"] if x["name"] == "Sales")
    assert g["mail"] == "sales@acme.example" and g["mail_senders"] == "organisation" and lst["mail_senders_available"] is True
    # the address is now taken for aliases, shared mailboxes, other groups and new people
    r = _plan(adm, ah, "directory.account.set_aliases", {"deployment": "prod", "username": "bob", "aliases": ["sales@acme.example"]})
    assert r.status_code == 409 and "the mail address of the group Sales" in r.text
    r = _plan(adm, ah, "directory.shared_mailbox.create", {"deployment": "prod", "name": "sales", "display_name": "Sales"})
    assert r.status_code == 409 and "group Sales" in r.text
    with rt.session() as db:
        from ics.deploy import mailadmin
        assert "group Sales" in mailadmin.taken_for_person(rt, db, "prod", "sales")
    assert _plan(adm, ah, "directory.group.set_mail", {**P, "address": "sales"}).status_code == 409   # unchanged
    # members change -> the set is sent again; removing the address -> an empty set
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_members", {**P, "add": ["bob"]})
    assert job["status"] == "succeeded" and "mail_lists" in job["result"] and _lists_sent(calls)
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_mail", P)
    assert job["status"] == "succeeded" and _lists_sent(calls) == [{"domain": "acme.example", "lists": {}, "internal": [], "members": []}]


def test_every_executor_calls_the_agent_before_its_audit_event(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _mail_env(rt, client, mk_user, login, monkeypatch)
    P = {"deployment": "prod", "name": "Sales"}
    third = login(mk_user("third", "approver"))
    for action, params, extra in (("directory.group.set_mail", {**P, "address": "sales"}, None),
                                  ("directory.group.set_members", {**P, "add": ["bob"]}, None),
                                  ("directory.group.update", {**P, "new_name": "Sales-EU"}, None)):
        SEQ.clear()
        job = base._run_plan(adm, ah, apr, aph, action, params, extra)
        assert job["status"] == "succeeded", (action, job)
        assert any(k == "call" and x in LIST_RBS for k, x in SEQ), action
        _no_call_after_audit()
    with rt.session() as db:
        d_id = db.execute(text("SELECT id FROM deployments WHERE slug='prod'")).scalar()
        groups._store_lists(db, d_id, {"sales": {"cn": "Sales", "local": "sales"}})
        db.commit()
    SEQ.clear()
    assert base._run_plan(adm, ah, apr, aph, "directory.group.delete", P, third)["status"] == "succeeded"
    assert ("call", "cfg.gw_group_senders") in SEQ
    _no_call_after_audit()


def test_rename_moves_the_address_and_delete_frees_it(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _mail_env(rt, client, mk_user, login, monkeypatch)
    assert base._run_plan(adm, ah, apr, aph, "directory.group.set_mail", {"deployment": "prod", "name": "Sales", "address": "sales"})["status"] == "succeeded"
    job = base._run_plan(adm, ah, apr, aph, "directory.group.update", {"deployment": "prod", "name": "Sales", "new_name": "Sales-EU"})
    assert job["status"] == "succeeded", job
    with rt.session() as db:
        d_id = db.execute(text("SELECT id FROM deployments WHERE slug='prod'")).scalar()
        assert groups.stored_lists(db, d_id) == {"sales-eu": {"cn": "Sales-EU", "local": "sales", "senders": "organisation"}}
    # the stand-in directory still calls it Sales: store the address under that name again to delete it
    with rt.session() as db:
        groups._store_lists(db, d_id, {"sales": {"cn": "Sales", "local": "sales"}})
        db.commit()
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.delete", {"deployment": "prod", "name": "Sales"}, login(mk_user("third", "approver")))
    assert job["status"] == "succeeded", job
    assert _lists_sent(calls) == [{"domain": "acme.example", "lists": {}, "internal": [], "members": []}]
    with rt.session() as db:
        assert groups.stored_lists(db, d_id) == {}


def test_a_failed_send_after_a_member_change_is_reported_not_raised(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _mail_env(rt, client, mk_user, login, monkeypatch)
    assert base._run_plan(adm, ah, apr, aph, "directory.group.set_mail", {"deployment": "prod", "name": "Sales", "address": "sales"})["status"] == "succeeded"
    monkeypatch.setattr(groups, "sync_lists", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("mail VM down")))
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_members", {"deployment": "prod", "name": "Sales", "add": ["bob"]})
    assert job["status"] == "succeeded" and "mail VM down" in job["result"]["mail_lists"]["error"]


def test_group_mail_needs_the_new_agent(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _mail_env(rt, client, mk_user, login, monkeypatch)
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {k: {"enabled": True} for k in c.CFG_RUNBOOKS if k != "cfg.gw_lists"})
    r = _plan(adm, ah, "directory.group.set_mail", {"deployment": "prod", "name": "Sales", "address": "sales"})
    assert r.status_code == 409 and "0.10.18" in r.text
    lst = adm.get("/api/v1/deployments/prod/groups").json()
    assert lst["mail_distribution"] is False and "0.10.18" in lst["mail_unavailable_reason"]


def test_senders_change_alone_and_open_addresses(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _mail_env(rt, client, mk_user, login, monkeypatch)
    P = {"deployment": "prod", "name": "Sales", "address": "sales"}
    assert base._run_plan(adm, ah, apr, aph, "directory.group.set_mail", P)["status"] == "succeeded"
    assert _plan(adm, ah, "directory.group.set_mail", P).status_code == 409                    # nothing changes
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_mail", {**P, "senders": "anyone"})
    assert job["status"] == "succeeded" and job["result"]["senders"] == "anyone", job
    assert _lists_sent(calls) == [{"domain": "acme.example", "lists": {"sales": ["jane"]}, "internal": [], "members": []}]
    _schema_ok([x for x in calls if x[1] in LIST_RBS])
    g = next(x for x in adm.get("/api/v1/deployments/prod/groups").json()["groups"] if x["name"] == "Sales")
    assert g["mail_senders"] == "anyone"


def test_older_agent_takes_open_addresses_only(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _mail_env(rt, client, mk_user, login, monkeypatch)
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {k: {"enabled": True} for k in c.CFG_RUNBOOKS
                                                                      if k not in ("cfg.gw_group_mail", "cfg.gw_group_senders")})
    P = {"deployment": "prod", "name": "Sales", "address": "sales"}
    r = _plan(adm, ah, "directory.group.set_mail", P)
    assert r.status_code == 409 and "0.10.19" in r.text and "senders: anyone" in r.text
    lst = adm.get("/api/v1/deployments/prod/groups").json()
    assert lst["mail_distribution"] is True and lst["mail_senders_available"] is False and "0.10.19" in lst["mail_senders_unavailable_reason"]
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_mail", {**P, "senders": "anyone"})
    assert job["status"] == "succeeded", job
    assert [(x[1], x[2]) for x in calls if x[1] in LIST_RBS] == [("cfg.gw_lists", {"domain": "acme.example", "lists": {"sales": ["jane"]}})]
    # an organisation-only address stored while the newer agent was there is never sent to an older one as an open address
    with rt.session() as db:
        d_id = db.execute(text("SELECT id FROM deployments WHERE slug='prod'")).scalar()
        groups._store_lists(db, d_id, {"sales": {"cn": "Sales", "local": "sales", "senders": "organisation"}})
        db.commit()
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_members", {"deployment": "prod", "name": "Sales", "add": ["bob"]})
    assert job["status"] == "succeeded" and "0.10.19" in job["result"]["mail_lists"]["error"] and not _lists_sent(calls)


def test_addresses_stored_before_the_setting_are_open():
    assert groups.senders_of({"cn": "Sales", "local": "sales"}) == "anyone"
    stored = {"a": {"cn": "A", "local": "a"}, "b": {"cn": "B", "local": "b", "senders": "organisation"},
              "c": {"cn": "C", "local": "c", "senders": "organisation"}}
    assert groups.internal_of(stored, {"a": ["x"], "b": ["x"]}) == ["b"]   # c has no members with a mailbox: not in lists


def test_members_only_addresses_are_sent_as_such_and_need_the_newest_agent(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _mail_env(rt, client, mk_user, login, monkeypatch)
    P = {"deployment": "prod", "name": "Sales", "address": "sales", "senders": "members"}
    assert groups.GroupMail(**P).senders == "members"
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_mail", P)
    assert job["status"] == "succeeded" and job["result"]["senders"] == "members", job
    assert _lists_sent(calls) == [{"domain": "acme.example", "lists": {"sales": ["jane"]}, "internal": [], "members": ["sales"]}]
    _schema_ok([x for x in calls if x[1] in LIST_RBS])
    lst = adm.get("/api/v1/deployments/prod/groups").json()
    assert lst["mail_members_available"] is True and lst["mail_members_unavailable_reason"] is None
    assert next(x for x in lst["groups"] if x["name"] == "Sales")["mail_senders"] == "members"
    calls.clear()                                       # a member change sends the set again, still members-only
    assert base._run_plan(adm, ah, apr, aph, "directory.group.set_members", {"deployment": "prod", "name": "Sales", "add": ["bob"]})["status"] == "succeeded"
    assert [x["members"] for x in _lists_sent(calls)] == [["sales"]]
    # an agent before 0.10.20: members-only cannot be chosen, and a stored members-only address is never sent as a wider one
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {k: {"enabled": True} for k in c.CFG_RUNBOOKS if k != "cfg.gw_group_senders"})
    r = _plan(adm, ah, "directory.group.set_mail", {**P, "senders": "members", "address": "sales2"})
    assert r.status_code == 409 and "0.10.20" in r.text
    lst = adm.get("/api/v1/deployments/prod/groups").json()
    assert lst["mail_members_available"] is False and "0.10.20" in lst["mail_members_unavailable_reason"] and lst["mail_senders_available"]
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.group.set_members", {"deployment": "prod", "name": "Sales", "add": ["bob"]})
    assert job["status"] == "succeeded", job
    assert "0.10.20" in job["result"]["mail_lists"]["error"] and not _lists_sent(calls), job["result"]


def test_members_of_picks_members_only_addresses():
    stored = {"a": {"cn": "A", "local": "a", "senders": "members"}, "b": {"cn": "B", "local": "b", "senders": "organisation"},
              "c": {"cn": "C", "local": "c", "senders": "members"}}
    lists = {"a": ["x"], "b": ["x"]}
    assert groups.members_of(stored, lists) == ["a"] and groups.internal_of(stored, lists) == ["b"]

