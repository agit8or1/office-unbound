"""ADR-0021 §3 / P4.2: the console in a tenant context (ConsoleTenantCtx) and the multi-tenant control center.

Covers the tests ADR-0021 asks for: scope (an operator scoped to tenant A gets 404 for tenant B in every context route), role (a viewer
cannot request changes), approval (a context request never auto-approves and never uses the tenant's self_service_auto), audit (switch in
and out, acting_in_tenant on plans), monitoring_only read-only behaviour; plus the privileged-target risk rule and the overview."""
import json

import pytest
from sqlalchemy import text

from ics import tenant_console
from ics.tenant_admin import deployment as tdep

from .test_review5 import world  # noqa: F401
from .test_tenants_api import tenants  # noqa: F401

H = "/api/v1"
PEOPLE = {"dep-a": [{"username": "boss", "email": "boss@acme.example.com", "name": "Boss", "role": "admin", "locked": False, "groups": ["org-admin"], "system": False},
                    {"username": "ann", "email": "ann@acme.example.com", "name": "Ann", "role": "user", "locked": True, "groups": ["mail-users"], "system": False},
                    {"username": "ou-admin", "email": "", "name": "Admin", "role": "admin", "locked": False, "groups": ["org-admin"], "system": True}]}


@pytest.fixture()
def ctxw(rt, world, tenants, mk_user, login, monkeypatch):  # noqa: F811
    adm, sadm, vw = mk_user("plat-adm", "admin"), mk_user("scoped-adm", "admin"), mk_user("plat-view", "viewer")
    with rt.session() as db:
        db.execute(text("UPDATE users SET all_customers = false WHERE username = 'scoped-adm'"))
        db.execute(text("INSERT INTO operator_customers (user_id, customer_id) VALUES (:u, :c)"), {"u": sadm["id"], "c": world["ca"]})
        db.commit()
    calls = []

    def people(rt_, db, slug):
        calls.append(slug)
        if slug not in PEOPLE:
            raise LookupError("directory offline")
        return {"deployment": slug, "domain": "acme.example.com", "people": PEOPLE[slug], "truncated": False}
    monkeypatch.setitem(tenant_console.HOOKS, "people", people)
    tenant_console._people_seen.clear()
    return {**world, "adm": login(adm), "sadm": login(sadm), "vw": login(vw), "calls": calls, "adm_id": adm["id"]}


def _plans(rt):
    with rt.session() as db:
        return db.execute(text("SELECT id, action, status, risk, requested_by, customer_id FROM plans ORDER BY created_at")).all()


def test_every_context_route_answers_404_for_a_tenant_outside_the_scope(ctxw):
    b = ctxw["cb"]
    for who in ("sadm", "sa"):
        c, h = ctxw[who] if who == "sadm" else ctxw["sessions"][who]
        for path in (f"{H}/tenants/{b}/admin", f"{H}/tenants/{b}/admin/requests"):
            assert c.get(path).status_code == 404, (who, path)
        assert c.post(f"{H}/tenants/{b}/switch", headers=h).status_code == 404
        assert c.post(f"{H}/tenants/{b}/switch/exit", headers=h).status_code == 404
    c, h = ctxw["sadm"]
    assert c.get(f"{H}/tenants/{b}/admin/users").status_code == 404
    body = {"deployment": "dep-b", "username": "eve", "password": "correct-horse-1", "role": "user"}
    assert c.post(f"{H}/tenants/{b}/admin/users", headers=h, json=body).status_code == 404
    assert c.post(f"{H}/tenants/{b}/admin/users/lock", headers=h, json={"deployment": "dep-b", "username": "eve", "locked": True}).status_code == 404
    assert c.post(f"{H}/tenants/{b}/admin/users/delete", headers=h, json={"deployment": "dep-b", "username": "eve"}).status_code == 404
    # the tenant's own scope works; another tenant's deployment named inside it does not
    a = ctxw["ca"]
    assert c.get(f"{H}/tenants/{a}/admin").status_code == 200
    assert c.post(f"{H}/tenants/{a}/admin/users", headers=h, json=body).status_code == 404
    assert ctxw["calls"] == []


def test_out_of_scope_requests_create_no_plan_and_read_no_directory(rt, ctxw):
    c, h = ctxw["sadm"]
    body = {"deployment": "dep-b", "username": "eve", "password": "correct-horse-1", "role": "user"}
    c.post(f"{H}/tenants/{ctxw['cb']}/admin/users", headers=h, json=body)
    c.post(f"{H}/tenants/{ctxw['ca']}/admin/users", headers=h, json=body)
    assert _plans(rt) == [] and "dep-b" not in ctxw["calls"]
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM audit_events WHERE action LIKE 'tenant.switch%' OR action = 'tenant.request'")).scalar() == 0


def test_a_viewer_reads_but_cannot_request_changes_and_an_operator_meets_the_catalogue_rule(rt, ctxw):
    a = ctxw["ca"]
    c, h = ctxw["vw"]
    s = c.get(f"{H}/tenants/{a}/admin")
    assert s.status_code == 200 and s.json()["can_change"] is False and s.json()["can_read_people"] is False
    assert [d["slug"] for d in s.json()["deployments"]] == ["dep-a"] and s.json()["deployments"][0]["apps"] == {"mail": True, "files": True}
    assert c.get(f"{H}/tenants/{a}/admin/users").status_code == 403                # people are read by admins, as on the deployment page
    body = {"deployment": "dep-a", "username": "eve", "password": "correct-horse-1", "role": "user"}
    assert c.post(f"{H}/tenants/{a}/admin/users", headers=h, json=body).status_code == 403
    oc, oh = ctxw["sessions"]["all"]                                                 # operator: the directory actions are admin-only
    r = oc.post(f"{H}/tenants/{a}/admin/users", headers=oh, json=body)
    assert r.status_code == 403 and "admin" in r.json()["detail"]
    assert _plans(rt) == []


def test_a_change_in_the_context_is_an_ics_plan_attributed_to_the_platform_admin(rt, ctxw):
    a = ctxw["ca"]
    with rt.session() as db:   # a tenant portal binding that auto-approves its own admins' requests must not matter here
        db.execute(text("UPDATE customers SET provisioning_mode = 'auto' WHERE id = :c"), {"c": a})
        db.commit()
    c, h = ctxw["adm"]
    r = c.post(f"{H}/tenants/{a}/admin/users", headers=h, json={"deployment": "dep-a", "username": "eve", "password": "correct-horse-1", "role": "user",
                                                               "display_name": "Eve Example"})
    assert r.status_code == 202, r.text
    res = r.json()
    assert res["status"] == "pending_approval" and res["risk"] == "normal" and res["job_id"] is None
    assert res["acting_in_tenant"]["tenant_id"] == a and res["acting_in_tenant"]["platform_admin"] == "plat-adm"
    (p,) = _plans(rt)
    assert p.action == "directory.account.set" and str(p.requested_by) == ctxw["adm_id"] and str(p.customer_id) == a
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plan_approvals")).scalar() == 0     # never auto-approved
        t = db.execute(text("SELECT * FROM tenant_requests WHERE plan_id = :p"), {"p": res["plan_id"]}).first()
        assert t.requester_name == "platform:plat-adm" and t.approval_mode == "msp" and t.target_uid == "eve" and str(t.customer_id) == a
        ev = {e.action: e for e in db.execute(text("SELECT action, actor_name, details FROM audit_events WHERE resource_id = :p"), {"p": res["plan_id"]})}
        assert ev["plan.create"].details["acting_in_tenant"]["tenant"] == "cust-a" and ev["plan.create"].actor_name == "plat-adm"
        assert ev["tenant.request"].details["acting_in_tenant"]["platform_admin"] == "plat-adm" and ev["tenant.request"].details["approval_mode"] == "msp"
        blob = json.dumps([dict(x._mapping) for x in db.execute(text("SELECT details FROM audit_events")).all()], default=str)
        assert "correct-horse-1" not in blob                                             # the password stays in the encrypted plan secret
    reqs = c.get(f"{H}/tenants/{a}/admin/requests").json()
    assert reqs[0]["requested_by"] == "platform:plat-adm" and reqs[0]["platform"] and reqs[0]["state"] == "waiting_msp"
    assert reqs[0]["state_label"] == "Waiting for approval" and reqs[0]["deployment"] == "dep-a"
    assert c.get(f"{H}/tenants/{a}/admin").json()["pending_requests"] == 1


def test_privileged_targets_make_the_plan_high_risk(rt, ctxw):
    a = ctxw["ca"]
    c, h = ctxw["adm"]
    post = lambda **b: c.post(f"{H}/tenants/{a}/admin/users", headers=h, json={"deployment": "dep-a", "password": "correct-horse-1", **b})  # noqa: E731
    assert post(username="newadmin", role="admin").json()["risk"] == "high"              # granting org-admin
    assert post(username="boss", role="user").json()["risk"] == "high"                   # an administrator's password: credential takeover
    assert post(username="ann", role="user").json()["risk"] == "normal"
    r = post(username="ou-admin", role="admin")
    assert r.status_code == 409 and "deployment's own administrator" in r.json()["detail"]
    lk = c.post(f"{H}/tenants/{a}/admin/users/lock", headers=h, json={"deployment": "dep-a", "username": "ann", "locked": False})
    assert lk.status_code == 202 and lk.json()["risk"] == "normal"
    de = c.post(f"{H}/tenants/{a}/admin/users/delete", headers=h, json={"deployment": "dep-a", "username": "ann"})
    assert de.status_code == 202 and de.json()["risk"] == "high"
    with rt.session() as db:
        kinds = [r.kind for r in db.execute(text("SELECT kind FROM tenant_requests ORDER BY created_at"))]
    assert kinds == ["user.set", "user.set", "user.set", "user.unlock", "user.delete"]


def test_an_unreadable_directory_is_treated_as_privileged(rt, ctxw, monkeypatch):
    def offline(rt_, db, slug):
        from ics.agentclient import AgentError
        raise AgentError("node offline")
    monkeypatch.setitem(tenant_console.HOOKS, "people", offline)
    c, h = ctxw["adm"]
    r = c.post(f"{H}/tenants/{ctxw['ca']}/admin/users", headers=h, json={"deployment": "dep-a", "username": "ann", "password": "correct-horse-1", "role": "user"})
    assert r.status_code == 202 and r.json()["risk"] == "high"
    u = c.get(f"{H}/tenants/{ctxw['ca']}/admin/users").json()
    assert u["directories"][0]["available"] is False and "could not be read" in u["directories"][0]["reason"]


def test_switching_in_and_out_is_audited_and_creates_nothing_in_the_tenant(rt, ctxw):
    a = ctxw["ca"]
    c, h = ctxw["sadm"]
    r = c.post(f"{H}/tenants/{a}/switch", headers=h)
    assert r.status_code == 200 and r.json()["tenant"]["name"] == "cust-a" and r.json()["acting_as"]["username"] == "scoped-adm"
    assert r.json()["sections"] == ["overview", "users", "apps", "domains", "requests"]
    assert c.post(f"{H}/tenants/{a}/switch").status_code == 403                          # CSRF is still required
    assert c.post(f"{H}/tenants/{a}/switch/exit", headers=h).status_code == 200
    with rt.session() as db:
        ev = db.execute(text("SELECT action, actor_name, resource_id, details FROM audit_events WHERE action LIKE 'tenant.switch%' ORDER BY seq")).all()
        assert [e.action for e in ev] == ["tenant.switch_in", "tenant.switch_out"]
        assert all(e.actor_name == "scoped-adm" and e.resource_id == a and e.details["acting_in_tenant"]["tenant_id"] == a for e in ev)
        assert db.execute(text("SELECT count(*) FROM plans")).scalar() == 0 and db.execute(text("SELECT count(*) FROM jobs")).scalar() == 0
    assert ctxw["calls"] == []                                                           # no directory was even read


@pytest.mark.parametrize("change", ["monitoring_only", "disabled"])
def test_a_monitoring_only_or_disabled_tenant_gets_a_read_only_context(rt, ctxw, change):
    a = ctxw["ca"]
    with rt.session() as db:
        db.execute(text("UPDATE customers SET provisioning_mode = 'monitoring_only' WHERE id = :c" if change == "monitoring_only"
                        else "UPDATE customers SET disabled_at = now() WHERE id = :c"), {"c": a})
        db.commit()
    c, h = ctxw["adm"]
    s = c.get(f"{H}/tenants/{a}/admin").json()
    assert s["read_only"] and not s["can_change"] and s["read_only_reason"]
    r = c.post(f"{H}/tenants/{a}/admin/users", headers=h, json={"deployment": "dep-a", "username": "eve", "password": "correct-horse-1", "role": "user"})
    assert r.status_code == 409 and "Nothing was changed" in r.json()["detail"]
    assert c.post(f"{H}/tenants/{a}/admin/users/lock", headers=h, json={"deployment": "dep-a", "username": "ann", "locked": True}).status_code == 409
    assert c.post(f"{H}/tenants/{a}/admin/users/delete", headers=h, json={"deployment": "dep-a", "username": "ann"}).status_code == 409
    assert _plans(rt) == []
    assert c.get(f"{H}/tenants/{a}/admin/users").status_code == 200                      # reading stays possible


def test_the_control_center_lists_only_tenants_in_scope_with_health_alerts_and_people(rt, ctxw):
    c, h = ctxw["sadm"]
    cc = c.get(f"{H}/control-center").json()
    assert [t["id"] for t in cc["tenants"]] == [ctxw["ca"]] and "cust-b" not in json.dumps(cc)
    t = cc["tenants"][0]
    assert t["deployments"]["total"] == 1 and t["domains"] == ["acme.example.com"]
    assert t["alerts"]["open"] == 1 and t["alerts"]["critical"] == 1                     # world: one open critical incident per tenant
    assert t["health"]["checks"] == 1
    assert t["users"]["known"] is False and t["users"]["as_of"] is None                  # never counted yet: unknown, not zero
    assert t["versions"][0]["deployment"] == "dep-a"
    live = c.get(f"{H}/control-center", params={"users": "true"}).json()["tenants"][0]
    assert live["users"] == {**live["users"], "active": 1, "locked": 1, "known": True, "complete": True}   # the system account is not counted
    assert c.get(f"{H}/control-center").json()["tenants"][0]["users"]["active"] == 1    # kept for the next plain read
    vc, _ = ctxw["vw"]
    assert vc.get(f"{H}/control-center", params={"users": "true"}).status_code == 403    # a live directory read needs admin
    all_ = vc.get(f"{H}/control-center").json()
    assert {x["name"] for x in all_["tenants"]} >= {"cust-a", "cust-b"} and all_["totals"]["alerts"] >= 2
    nc, _ = ctxw["sessions"]["none"]
    assert nc.get(f"{H}/control-center").json()["tenants"] == []


def test_the_control_center_flags_deployments_behind_the_current_catalogue(rt, ctxw, monkeypatch):
    from ics.deploy import appaccess
    from .test_tenants_api import _plan
    monkeypatch.setattr(appaccess, "_applied_plan", lambda db, d: {**_plan(), "catalog": {"version": "0.0.1-old"},
                                                                  "services": [{"component": "portal", "version": "0.5.1"}]})
    c, _ = ctxw["sadm"]
    t = c.get(f"{H}/control-center").json()["tenants"][0]
    assert t["update_available"] and t["versions"][0] == {"deployment": "dep-a", "status": "active", "catalog": "0.0.1-old", "portal": "0.5.1",
                                                          "update_available": True}


def test_the_deployed_portal_lists_what_a_platform_admin_requested_there(rt, ctxw):
    c, h = ctxw["adm"]
    pid = c.post(f"{H}/tenants/{ctxw['ca']}/admin/users", headers=h,
                 json={"deployment": "dep-a", "username": "eve", "password": "correct-horse-1", "role": "user"}).json()["plan_id"]

    class _Ctx:
        def __init__(self, db, slug):
            self.db, self.slug = db, slug
            self.d = db.execute(text("SELECT * FROM deployments WHERE slug = :s"), {"s": slug}).first()
    with rt.session() as db:
        rows = tdep.requests(_Ctx(db, "dep-a"))
        assert [r["id"] for r in rows] == [pid] and rows[0]["requested_by"] == "plat-adm (your service provider)" and not rows[0]["can_decide"]
        assert tdep.requests(_Ctx(db, "dep-b")) == []                                    # another tenant's deployment sees nothing
        assert tdep.requests(_Ctx(db, "dep-a"), plan_id=pid)[0]["summary"] == "Add eve (user)"
