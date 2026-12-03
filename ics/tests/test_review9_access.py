"""Security review 9 (2026-12-03), action-layer findings: R9-M2 (directory account changes through POST /plans bypassed the console's
risk and read-only rules; target promoted between plan and run), R9-L1 (rollout approvers not checked against the change's customer),
R9-L2 (rollout.resume always normal risk), R9-I1 (rollout targets looked up by slug), R9-L5 (capacity series computed every forecast,
uncached), R9-I2 (tenant console live directory reads unaudited)."""
import json

import pytest
from sqlalchemy import text

from ics import tenant_console, worker
from ics.deploy import accounts

from .test_deploy_accounts import _setup
from .test_rollouts import _two, approve, people, plan, start_rollout, tgt, tick  # noqa: F401  (people is a fixture)
from .test_deploy_exec import env  # noqa: F401  (fixture)

H = "/api/v1"
PW = "Jane-pass-1"


def _dir(monkeypatch, people_):
    """The live directory as the agent would answer it (both the action layer and the console read it through this hook)."""
    state = {"people": people_}

    def fn(rt, db, slug):
        if state["people"] is None:
            raise LookupError("agent unreachable")
        return {"deployment": slug, "domain": "acme.example", "people": state["people"], "truncated": False}
    monkeypatch.setitem(accounts.HOOKS, "people", fn)
    return state


def _post(who, action, params):
    return who[0].post(f"{H}/plans", json={"action": action, "params": params}, headers=who[1])


# ---------------------------------------------------------------------------------------------------- R9-M2
def test_r9_m2_direct_plans_get_the_risk_floor_from_the_live_directory(rt, client, mk_user, login, monkeypatch):
    calls = []
    _setup(rt, monkeypatch, calls)
    adm = login(mk_user("boss", "admin"))
    d = _dir(monkeypatch, [{"username": "jane", "role": "user"}, {"username": "max", "role": "admin"}])
    user_set = {"deployment": "prod", "username": "jane", "password": PW, "role": "user"}
    r = _post(adm, "directory.account.set", user_set)
    assert r.status_code == 201, r.text
    assert r.json()["risk"] == "normal" and r.json()["directory_target"]["role_now"] == "user"
    assert r.json()["acting_in_tenant"]["via"] == "api" and r.json()["acting_in_tenant"]["platform_admin"] == "boss"
    assert _post(adm, "directory.account.set", {**user_set, "role": "admin"}).json()["risk"] == "high"          # grants admin
    assert _post(adm, "directory.account.set", {**user_set, "username": "max"}).json()["risk"] == "high"       # an admin's password
    assert _post(adm, "directory.account.lock", {"deployment": "prod", "username": "max", "locked": True}).json()["risk"] == "high"
    assert _post(adm, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True}).json()["risk"] == "normal"
    d["people"] = None
    r = _post(adm, "directory.account.set", user_set).json()                                                   # unreadable: assume admin
    assert r["risk"] == "high" and r["directory_target"]["readable"] is False
    with rt.session() as db:
        ev = db.execute(text("SELECT details FROM audit_events WHERE action = 'plan.create' ORDER BY seq LIMIT 1")).scalar()
    assert ev["acting_in_tenant"]["platform_admin"] == "boss" and PW not in json.dumps(ev)


def test_r9_m2_target_promoted_between_plan_and_run_is_refused(rt, client, mk_user, login, monkeypatch):
    calls = []
    _setup(rt, monkeypatch, calls)
    adm = login(mk_user("boss", "admin"))
    apr = login(mk_user("second", "approver"))
    d = _dir(monkeypatch, [{"username": "jane", "role": "user"}])
    r = _post(adm, "directory.account.set", {"deployment": "prod", "username": "jane", "password": PW, "role": "user"}).json()
    assert r["risk"] == "normal"
    a = apr[0].post(f"{H}/plans/{r['plan_id']}/approve", headers=apr[1]).json()
    d["people"] = [{"username": "jane", "role": "admin"}]                  # promoted after the approval
    assert worker.run_once(rt)
    j = adm[0].get(f"{H}/jobs/{a['job_id']}").json()
    assert j["status"] == "failed" and "now needs high-risk approval" in json.dumps(j["error"])
    assert not [c for c in calls if c[1] == "cfg.ldap_user"]               # nothing was changed in the directory


def test_r9_m2_monitoring_only_and_disabled_tenants_refuse_direct_plans(rt, client, mk_user, login, monkeypatch):
    _setup(rt, monkeypatch, [])
    adm = login(mk_user("boss", "admin"))
    _dir(monkeypatch, [])
    p = {"deployment": "prod", "username": "jane", "password": PW, "role": "user"}
    with rt.session() as db:
        cid = db.execute(text("SELECT c.id FROM customers c JOIN deployments d ON c.slug = d.customer_id WHERE d.slug = 'prod'")).scalar()
        assert cid is not None
        db.execute(text("UPDATE customers SET provisioning_mode = 'monitoring_only' WHERE id = :c"), {"c": cid})
        db.commit()
    r = _post(adm, "directory.account.set", p)
    assert r.status_code == 403 and "monitoring-only" in r.text
    assert _post(adm, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True}).status_code == 403
    with rt.session() as db:
        db.execute(text("UPDATE customers SET provisioning_mode = 'auto', disabled_at = now() WHERE id = :c"), {"c": cid})
        db.commit()
    assert _post(adm, "directory.account.set", p).status_code == 403
    from ics.tenancy import policy
    assert policy.classify("directory.account.set", None)[0] is True


# ---------------------------------------------------------------------------------------------------- R9-I2
def test_r9_i2_tenant_console_directory_reads_are_audited_without_personal_data(rt, client, mk_user, login, monkeypatch):
    _setup(rt, monkeypatch, [])
    adm = login(mk_user("boss", "admin"))
    _dir(monkeypatch, [{"username": "jane.doe", "role": "user", "email": "jane.doe@acme.example", "name": "Jane Doe"}])
    with rt.session() as db:
        cid = str(db.execute(text("SELECT c.id FROM customers c JOIN deployments d ON c.slug = d.customer_id WHERE d.slug = 'prod'")).scalar())
    r = adm[0].get(f"{H}/tenants/{cid}/admin/users")
    assert r.status_code == 200, r.text
    assert tenant_console.HOOKS is accounts.HOOKS
    with rt.session() as db:
        ev = db.execute(text("SELECT details, resource_id FROM audit_events WHERE action = 'tenant.directory_read'")).all()
    assert len(ev) == 1 and ev[0].resource_id == cid
    det = ev[0].details
    assert det["directories"] == [{"deployment": "prod", "available": True, "people": 1}] and det["where"] == "tenant_admin_users"
    assert "jane" not in json.dumps(det).lower()


# ---------------------------------------------------------------------------------------------------- R9-L1 / R9-L2 / R9-I1 (rollouts)
def test_r9_l1_a_rollout_approver_out_of_scope_does_not_approve_the_change(client, people, rt, env):  # noqa: F811
    _two(people, rt)
    rid, _ = start_rollout(people, rt)
    with rt.session() as db:   # ap1 approved the rollout; then it is scoped to no customer at all
        db.execute(text("UPDATE users SET all_customers = false WHERE username = 'ap1'"))
        db.commit()
    tick(rt)
    t = tgt(people, rid, "prod")
    assert t["status"] == "awaiting_approval" and "approvers are not enough" in t["message"]
    with rt.session() as db:   # nobody else approved it on ap1's behalf
        n = db.execute(text("SELECT count(*) FROM plan_approvals WHERE plan_id = :p"), {"p": t["plan_id"]}).scalar()
    assert n == 0


def test_r9_l2_resume_needs_the_rollouts_risk(client, people, rt, env):  # noqa: F811
    _two(people, rt)
    rid, _ = start_rollout(people, rt)
    with rt.session() as db:
        db.execute(text("UPDATE rollouts SET status = 'halted', risk = 'high' WHERE id = :i"), {"i": rid})
        db.commit()
    r = plan(people["adm"], "rollout.resume", {"rollout_id": rid})
    assert r["risk"] == "high" and r["rollout_risk"] == "high"


def test_r9_i1_rollout_targets_follow_the_stored_deployment_id(client, people, rt, env):  # noqa: F811
    _two(people, rt)
    rid, _ = start_rollout(people, rt)
    with rt.session() as db:   # the slug now names another deployment than the one approved (stand-in for destroy + recreate)
        db.execute(text("UPDATE rollout_targets SET deployment_id = (SELECT id FROM deployments WHERE slug = 'prod2') WHERE rollout_id = :r AND slug = 'prod'"),
                   {"r": rid})
        db.commit()
    tick(rt)
    t = tgt(people, rid, "prod")
    assert t["status"] == "failed" and "renamed" in t["message"] and not t["plan_id"]


# ---------------------------------------------------------------------------------------------------- R9-L5
def test_r9_l5_capacity_series_forecasts_one_resource_and_is_cached(rt, client, mk_user, login, monkeypatch):
    from ics.inventory import capacity

    from .test_capacity import _world
    w = _world(rt)
    v, _ = login(mk_user("vw", "viewer"))
    real, seen, fits = capacity.forecasts, [], []
    real_fits = capacity._fits

    def spy(db, eid, **kw):
        seen.append(kw.get("scope_id"))
        return real(db, eid, **kw)

    def spy_fits(db, eid, window_days, scope_id=None):
        out = real_fits(db, eid, window_days, scope_id)
        fits.append({k[1] for k in out})
        return out
    monkeypatch.setattr(capacity, "forecasts", spy)
    monkeypatch.setattr(capacity, "_fits", spy_fits)
    capacity._cache.clear()
    a = v.get(f"{H}/capacity/series", params={"resource": "storage", "id": w["sto"]}).json()
    b = v.get(f"{H}/capacity/series", params={"resource": "storage", "id": w["sto"]}).json()
    assert a["forecast"]["status"] == "critical" and a["forecast"] == b["forecast"]
    assert seen == [w["sto"]]                       # computed once (cached), for this resource only
    assert fits == [{w["sto"]}]                     # the regression query read this resource's samples only
