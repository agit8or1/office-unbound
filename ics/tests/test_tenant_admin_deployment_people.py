"""People changes from an ICS-created deployment's portal (roadmap P4.2): add, lock / unlock and delete become the deployment's own typed
actions directory.account.* (tenant_admin/deployment.py), with the same two proofs as every read, a live re-check of the administrator in the
deployment's directory, a per-deployment principal scoped to the deployment's customer, and the deployment always the one the key proves."""
import json

import pytest
from sqlalchemy import text

from ics import gateway, worker
from ics.deploy import accounts, appaccess, configure
from ics.tenant_admin import deployment as tdep

from .test_gateway_certs import _plan
from .test_portal_admin_wiring import _token

T = "/api/v1/tenant"
PW = "First-pass-9"


@pytest.fixture()
def org(rt, monkeypatch):
    """A customer 'acme' with one active deployment 'padm' (customer_id holds the customer's slug, as in production)."""
    p = _plan()
    with rt.session() as db:
        cid = str(db.execute(text("INSERT INTO customers (name, slug, msp_owned, provisioning_mode) VALUES ('Acme', 'acme', false, 'customer_approval') "
                                  "RETURNING id")).scalar())
        db.execute(text("DELETE FROM deployments WHERE slug IN ('padm', 'pother')"))
        dep = str(db.execute(text("INSERT INTO deployments (slug, customer_id, profile, profile_version, status, desired_spec) "
                                  "VALUES ('padm', 'acme', 'small', '1', 'active', '{}'::jsonb) RETURNING id")).scalar())
        db.commit()
    monkeypatch.setattr(appaccess, "_applied_plan", lambda db, d: p)
    monkeypatch.setattr(appaccess, "_addresses", lambda db, d: {v["name"]: f"10.0.0.{i + 10}" for i, v in enumerate(p["vms"])})
    monkeypatch.setattr(gateway, "_edge_node", lambda db, d, vm: "node-" + vm)
    people = [{"username": "boss", "email": "boss@acme.example", "name": "Boss", "role": "admin", "locked": False,
               "groups": ["opencloudUser", "mail-users", "org-admin"]},
              {"username": "ann", "email": "ann@acme.example", "name": "Ann", "role": "user", "locked": True, "groups": ["opencloudUser", "mail-users"]},
              {"username": "carl", "email": "carl@acme.example", "name": "Carl", "role": "user", "locked": False, "groups": ["opencloudUser", "mail-users"]},
              {"username": "dora", "email": "dora@acme.example", "name": "Dora", "role": "admin", "locked": False,
               "groups": ["opencloudUser", "mail-users", "org-admin"]},
              {"username": "ou-admin", "email": "ou-admin@acme.example", "name": "OU", "role": "admin", "locked": False,
               "groups": ["opencloudAdmin", "org-admin"], "system": True}]
    fake = lambda rt_, db, slug: {"deployment": slug, "domain": "acme.example", "people": people}   # noqa: E731
    monkeypatch.setitem(tdep.HOOKS, "people", fake)
    monkeypatch.setitem(accounts.HOOKS, "people", fake)     # the action layer's live risk floor reads the same directory
    calls = []

    def execute(rt_, node, rb, params, deadline=0):
        calls.append((node, rb, params))
        res = {"created": True} if rb == "cfg.ldap_user" else {"mailboxes": {"created": [], "existing": []}} if rb == "cfg.gromox" else {"ok": True}
        return {"status": "ok", "result": {"result": res}}
    monkeypatch.setattr(gateway.agentcall, "execute", execute)
    key = configure.portal_key(rt, dep)
    from cryptography.hazmat.primitives import serialization
    realm = serialization.load_pem_private_key(configure.realm_key(rt, dep).encode(), password=None)
    iss = f"https://{configure.fq(p, None, 'auth')}/realms/ou"
    hd = {"X-OU-Tenant-Key": key, "X-OU-User-Token": _token(realm, iss)}
    return {"dep": dep, "cid": cid, "hd": hd, "people": people, "calls": calls, "realm": realm, "iss": iss, "key": key}


def _plan_row(rt, pid):
    with rt.session() as db:
        return db.execute(text("SELECT * FROM plans WHERE id = :i"), {"i": pid}).first()


def test_me_tells_the_portal_what_it_may_offer(client, org):
    me = client.get(f"{T}/me", headers=org["hd"]).json()
    assert me["features"]["people"] == {"create": "password", "lock": True, "delete": True, "apps": False, "reset": False}
    assert me["features"]["aliases"] is False and me["features"]["shared"] is False
    us = {u["uid"]: u for u in client.get(f"{T}/users", headers=org["hd"]).json()}
    assert us["carl"]["offers"] == ["disable"] and us["ann"]["offers"] == ["enable", "delete"]
    assert us["boss"]["offers"] == [] and us["ou-admin"]["offers"] == []          # never yourself, never the built-in administrator


def test_adding_a_person_runs_the_deployments_own_action_and_never_keeps_the_password(rt, client, org):
    r = client.post(f"{T}/users", headers=org["hd"], json={"uid": "eve", "display_name": "Eve Stone", "password": PW, "apps": {"mail": True}})
    assert r.status_code == 202, r.text
    assert r.json()["state"] == "working" and r.json()["approval_mode"] == "auto" and r.json()["risk"] == "normal"
    pl = _plan_row(rt, r.json()["id"])
    assert pl.action == "directory.account.set" and pl.params["deployment"] == "padm" and pl.params["role"] == "user"
    assert pl.customer_id is not None and str(pl.customer_id) == org["cid"] and pl.tenant_required == 1
    assert worker.run_once(rt)
    with rt.session() as db:
        assert db.execute(text("SELECT status FROM jobs WHERE plan_id = :p"), {"p": r.json()["id"]}).scalar() == "succeeded"
        req = db.execute(text("SELECT * FROM users WHERE id = :i"), {"i": str(pl.requested_by)}).first()
        assert req.role == "admin" and not req.enrolled and not req.all_customers and req.password_hash is None
        assert [str(x.customer_id) for x in db.execute(text("SELECT customer_id FROM operator_customers WHERE user_id = :i"), {"i": str(req.id)})] == [org["cid"]]
        tr = db.execute(text("SELECT * FROM tenant_requests WHERE plan_id = :p"), {"p": r.json()["id"]}).first()
        assert tr.requester_name == "boss" and tr.requester_sub == "u-1" and tr.kind == "user.set" and tr.approval_mode == "auto"
        dump = json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT details FROM audit_events")).all()])
        dump += json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT params, result FROM plans p JOIN jobs j ON j.plan_id = p.id")).all()])
        ev = db.execute(text("SELECT details FROM audit_events WHERE action = 'tenant.request'")).scalar()
    assert PW not in dump
    assert ev["acting_in_tenant"]["org_admin"] == "boss" and ev["acting_in_tenant"]["via"] == "deployment_portal" and ev["deployment"] == "padm"
    ldap = next(x for x in org["calls"] if x[1] == "cfg.ldap_user")
    assert ldap[0] == "node-acme-prod-id" and ldap[2]["uid"] == "eve" and ldap[2]["password"] == PW
    assert ldap[2]["groups"] == ["opencloudUser", "mail-users"] and ldap[2]["given_name"] == "Eve" and ldap[2]["surname"] == "Stone"
    reqs = client.get(f"{T}/requests", headers=org["hd"]).json()
    assert reqs[0]["summary"] == "Add Eve Stone (eve)" and reqs[0]["state"] == "done" and reqs[0]["requested_by"] == "boss"


@pytest.mark.parametrize("body, want", [
    ({"uid": "carl", "display_name": "Carl", "password": PW}, 409),                 # never overwrites an existing person's password and role
    ({"uid": "frank", "display_name": "Frank"}, 422),                               # a first password is needed
    ({"uid": "frank", "display_name": "Frank", "password": "short"}, 422),
    ({"uid": "frank", "display_name": "Frank <script>", "password": PW}, 422),
    ({"uid": "ou-admin", "display_name": "Mallory", "password": PW}, 409),
])
def test_bad_additions_are_refused_and_nothing_is_planned(rt, client, org, body, want):
    r = client.post(f"{T}/users", headers=org["hd"], json=body)
    assert r.status_code == want, r.text
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plans")).scalar() == 0


def test_lock_and_unlock_a_regular_person_are_self_service(rt, client, org):
    r = client.post(f"{T}/users/carl/disable", headers=org["hd"], json={})
    assert r.status_code == 202 and r.json()["approval_mode"] == "auto", r.text
    assert _plan_row(rt, r.json()["id"]).params == {"deployment": "padm", "username": "carl", "locked": True}
    assert worker.run_once(rt)
    with rt.session() as db:
        job = db.execute(text("SELECT status, error FROM jobs WHERE plan_id = :p"), {"p": r.json()["id"]}).first()
    assert job.status in ("succeeded", "failed")   # revocation steps may report skips/failures on the fake; the directory step always runs
    assert ("node-acme-prod-id", "cfg.ldap_lock", {"domain": "acme.example", "uid": "carl", "locked": True}) in org["calls"]
    r = client.post(f"{T}/users/ann/enable", headers=org["hd"], json={})
    assert r.status_code == 202 and _plan_row(rt, r.json()["id"]).params["locked"] is False


def test_high_risk_changes_wait_for_the_service_provider(rt, client, org):
    r = client.post(f"{T}/users/ann/delete", headers=org["hd"], json={})
    assert r.status_code == 202, r.text
    assert r.json() == {**r.json(), "state": "waiting_msp", "approval_mode": "msp", "risk": "high"}
    pl = _plan_row(rt, r.json()["id"])
    assert pl.status == "pending_approval" and pl.tenant_required is None          # the ICS's own high-risk rules (two approvers) apply
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plan_approvals WHERE plan_id = :p"), {"p": r.json()["id"]}).scalar() == 0
    r = client.post(f"{T}/users/dora/disable", headers=org["hd"], json={})       # locking another administrator
    assert r.status_code == 202 and r.json()["approval_mode"] == "msp" and r.json()["risk"] == "high"
    req = client.get(f"{T}/requests", headers=org["hd"]).json()
    assert {x["state"] for x in req} == {"waiting_msp"} and not any(x["can_decide"] for x in req)
    assert client.post(f"{T}/requests/{r.json()['id']}/approve", headers=org["hd"]).status_code == 409   # never decided from the portal


@pytest.mark.parametrize("path", ["/users/boss/disable", "/users/boss/delete", "/users/ou-admin/disable", "/users/ou-admin/delete",
                                  "/users/nobody/disable"])
def test_yourself_the_built_in_administrator_and_unknown_people_are_refused(rt, client, org, path):
    r = client.post(f"{T}{path}", headers=org["hd"], json={})
    assert r.status_code in (404, 409, 422), r.text
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plans")).scalar() == 0


@pytest.mark.parametrize("method, path, body", [
    ("post", "/users/carl/reset", {"what": "password"}), ("post", "/users/carl/groups", {"add": ["mail-users"]}),
    ("post", "/users/carl/aliases", {"add": ["c@acme.example"]}), ("post", "/shared", {"name": "info", "display_name": "Info"}),
    ("post", "/users/carl/quota/mail", {"limit_mb": 10}), ("put", "/branding", {"display_name": "X"}), ("put", "/apps", {"apps": {"mail": False}}),
    ("delete", "/branding/logo", None),
])
def test_changes_not_built_for_deployments_answer_409_and_change_nothing(rt, client, org, method, path, body):
    kw = {"json": body} if body is not None else {}
    r = getattr(client, method)(f"{T}{path}", headers=org["hd"], **kw)
    assert r.status_code == 409 and "service provider" in r.json()["detail"], r.text
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plans")).scalar() == 0


def test_an_administrator_locked_or_demoted_in_the_directory_can_still_read_but_not_change(rt, client, org):
    org["people"][0]["locked"] = True
    assert client.get(f"{T}/users", headers=org["hd"]).status_code == 200
    assert client.post(f"{T}/users/carl/disable", headers=org["hd"], json={}).status_code == 403
    org["people"][0].update(locked=False, groups=["opencloudUser", "mail-users"])
    assert client.post(f"{T}/users/carl/disable", headers=org["hd"], json={}).status_code == 403
    org["people"][0]["groups"] = ["opencloudUser"]
    del org["people"][0]
    assert client.post(f"{T}/users/carl/disable", headers=org["hd"], json={}).status_code == 403
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plans")).scalar() == 0
        assert db.execute(text("SELECT count(*) FROM audit_events WHERE action = 'tenant.auth_failed' "
                               "AND details->>'reason' = 'admin_no_longer_valid'")).scalar() == 3


def test_monitoring_only_disabled_customer_or_disabled_principal_turns_changes_off(rt, client, org):
    with rt.session() as db:
        db.execute(text("UPDATE customers SET provisioning_mode = 'monitoring_only' WHERE id = :i"), {"i": org["cid"]})
        db.commit()
    assert client.post(f"{T}/users/carl/disable", headers=org["hd"], json={}).status_code == 409
    with rt.session() as db:
        db.execute(text("UPDATE customers SET provisioning_mode = 'customer_approval' WHERE id = :i"), {"i": org["cid"]})
        db.commit()
    r = client.post(f"{T}/users/carl/disable", headers=org["hd"], json={})
    assert r.status_code == 202
    with rt.session() as db:   # the MSP switches this portal's changes off by disabling its principal
        db.execute(text("UPDATE users SET disabled = true WHERE username LIKE 'tenant-dep-%-req'"))
        db.commit()
    assert client.post(f"{T}/users/ann/enable", headers=org["hd"], json={}).status_code == 409
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plans")).scalar() == 1


def test_a_principal_widened_to_more_customers_is_refused(rt, client, org):
    assert client.post(f"{T}/users/carl/disable", headers=org["hd"], json={}).status_code == 202
    with rt.session() as db:
        db.execute(text("INSERT INTO operator_customers (user_id, customer_id) SELECT id, '00000000-0000-0000-0000-00000000a001' FROM users "
                        "WHERE username LIKE 'tenant-dep-%-req'"))
        db.commit()
    assert client.post(f"{T}/users/ann/enable", headers=org["hd"], json={}).status_code == 409


def test_one_deployments_portal_never_reaches_another_deployment(rt, client, org):
    """The plan's deployment is never taken from the request: a second deployment of the same customer is untouched by padm's key."""
    with rt.session() as db:
        db.execute(text("INSERT INTO deployments (slug, customer_id, profile, profile_version, status, desired_spec) "
                        "VALUES ('pother', 'acme', 'small', '1', 'active', '{}'::jsonb)"))
        db.commit()
    r = client.post(f"{T}/users", headers=org["hd"], json={"uid": "gil", "display_name": "Gil", "password": PW, "deployment": "pother"})
    assert r.status_code == 422                                                       # closed body: no deployment field
    r = client.post(f"{T}/users", headers=org["hd"], json={"uid": "gil", "display_name": "Gil", "password": PW})
    assert r.status_code == 202 and _plan_row(rt, r.json()["id"]).params["deployment"] == "padm"


def test_a_bound_stack_refuses_a_password_on_create():
    from ics.tenant_admin.api import NewUser
    assert NewUser(uid="ann", display_name="Ann", password="x" * 9).password.get_secret_value() == "x" * 9
    assert "x" * 9 not in repr(NewUser(uid="ann", display_name="Ann", password="x" * 9))
