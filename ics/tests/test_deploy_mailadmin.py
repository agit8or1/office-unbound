"""Mailbox administration of a deployment (roadmap P4.2, deploy/mailadmin.py): aliases, shared mailboxes with rights, mailbox and file storage
size. The agent is the in-memory stand-in of test_deploy_accounts (gateway.agentcall.execute); every call it sees is checked against the agent's
own closed schema (cfgspec.CHECKS)."""
import copy
import json
import os
import sys

from sqlalchemy import text

from ics.deploy import accounts, appaccess, mailadmin
from ics.tenancy import resolve

from . import test_deploy_accounts as base

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfgspec as c  # noqa: E402

ADMINPW = "ouadminpw-" + "q" * 30
Q = {"storage_kb": None, "send_kb": None, "receive_kb": None, "used_bytes": 1000}
STATE = {"domain": "acme.example", "truncated": False, "aliases": {"jane@acme.example": ["j.doe@acme.example"]}, "mailboxes": [
    {"mail": "bob@acme.example", "state": "active", "login": True, "quota": dict(Q)},
    {"mail": "gone+retired-20261204103000@acme.example", "state": "retired", "login": True},
    {"mail": "jane@acme.example", "state": "active", "login": True, "quota": {**Q, "storage_kb": 1024000, "send_kb": 1024000, "receive_kb": 1024000}},
    {"mail": "old@acme.example", "state": "active", "login": True, "quota": dict(Q)},
    {"mail": "ou-admin@acme.example", "state": "active", "login": True, "quota": dict(Q)},
    {"mail": "support@acme.example", "state": "shared", "login": False, "display_name": "Support desk", "quota": dict(Q),
     "members": {"full_access": ["bob@acme.example"], "send_as": [], "send_on_behalf": []}}]}
PEOPLE = [{"username": u, "role": "user", "locked": False, "name": u.capitalize()} for u in ("bob", "jane", "ou-admin")]


def _env(rt, client, mk_user, login, monkeypatch, results=None, caps=True):
    base.rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    res = {"cfg.gw_mbx_state": copy.deepcopy(STATE), **(results or {})}
    base._setup(rt, monkeypatch, calls, res)
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: ({k: {"enabled": True} for k in c.CFG_RUNBOOKS} if caps else {"cfg.gw_retire": {}}))
    monkeypatch.setattr(appaccess, "admin_password", lambda rt_, db, d: ADMINPW)
    monkeypatch.setitem(accounts.HOOKS, "people", lambda rt_, db, slug: {"people": list(PEOPLE)})
    return adm, ah, apr, aph, calls, res


def _schema_ok(calls):
    for _node, rb, params in calls:
        assert c.CHECKS[rb](copy.deepcopy(params), {"enabled": True}) == params, rb


def _plan(adm, ah, action, params):
    return adm.post("/api/v1/plans", json={"action": action, "params": params}, headers=ah)


def _dump(rt):
    with rt.session() as db:
        return json.dumps([[str(v) for v in r] for r in db.execute(text("SELECT details FROM audit_events")).all()]) + \
            json.dumps([[str(v) for v in r] for r in db.execute(text("SELECT p.params, j.result, j.error FROM plans p JOIN jobs j ON j.plan_id = p.id")).all()])


def test_actions_are_registered_admin_only_tenant_scoped_with_the_risk_tiers():
    from ics.actions import CATALOG, ActionType, _EXEC, _PRECHECK
    for a in mailadmin.ACTIONS:
        spec = CATALOG[ActionType(a)]
        assert spec["admin_only"] is True and spec["risk"] == ("high" if a == "directory.shared_mailbox.delete" else "normal")
        assert ActionType(a) in _EXEC and ActionType(a) in _PRECHECK
        assert resolve.REFS[a] == [("deployment", "deployment")]       # the deployment's tenant, like every directory.* action
    assert "TODO" in mailadmin.MAILADMIN_NEEDED                        # the integration sets the agent version


def test_mail_overview_is_read_live_for_admins_and_joins_the_directory(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, _ = _env(rt, client, mk_user, login, monkeypatch)
    op, _oh = login(mk_user("op", "operator"))
    assert op.get("/api/v1/deployments/prod/mail").status_code == 403
    assert adm.get("/api/v1/deployments/nope/mail").status_code == 404
    r = adm.get("/api/v1/deployments/prod/mail").json()
    assert r["available"] and r["domain"] == "acme.example" and r["complete"] is True
    jane = next(p for p in r["people"] if p["username"] == "jane")
    assert jane["aliases"] == ["j.doe@acme.example"] and jane["mail_quota"] == {"limit_kb": 1024000, "used_bytes": 1000} and jane["mailbox"]
    assert next(p for p in r["people"] if p["username"] == "ou-admin")["system"] is True
    assert r["shared"] == [{"name": "support", "mail": "support@acme.example", "display_name": "Support desk", "members_readable": True,
                            "members": {"full_access": ["bob"], "send_as": [], "send_on_behalf": []}, "used_bytes": 1000}]
    assert not any(k.startswith("_") for k in r)
    assert calls == [("node-acme-prod-groupware", "cfg.gw_mbx_state", {"domain": "acme.example"})]
    _schema_ok(calls)
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {"cfg.gw_retire": {}})    # an older agent
    r = adm.get("/api/v1/deployments/prod/mail").json()
    assert r["available"] is False and "update the deployment's node agent" in r["reason"]


def test_kept_mailboxes_no_longer_list_shared_ones(rt, client, mk_user, login, monkeypatch):
    boxes = {"cfg.gw_mailboxes": {"domain": "acme.example", "truncated": False, "mailboxes": [
        {"mail": m["mail"], "state": m["state"]} for m in STATE["mailboxes"]]}}
    adm, ah, *_ = _env(rt, client, mk_user, login, monkeypatch, boxes)
    r = adm.get("/api/v1/deployments/prod/mailboxes/kept").json()
    assert [k["username"] for k in r["kept"]] == ["old"]


def test_aliases_only_own_domain_unique_and_replaced_by_the_job(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _env(rt, client, mk_user, login, monkeypatch,
                                         {"cfg.gw_aliases": {"mail": "jane@acme.example", "aliases": ["help@acme.example", "j.doe@acme.example"],
                                                             "postfix_map_updated": True}})
    op, oh = login(mk_user("op", "operator"))
    p = {"deployment": "prod", "username": "jane", "aliases": ["Help@acme.example", "j.doe@acme.example"]}
    assert _plan(op, oh, "directory.account.set_aliases", p).status_code == 403
    r = _plan(adm, ah, "directory.account.set_aliases", {**p, "aliases": ["help@other.example"]})
    assert r.status_code == 422 and "@acme.example" in r.text
    for taken, why in (("bob@acme.example", "the person bob"), ("support@acme.example", "a shared mailbox"), ("old@acme.example", "kept mailbox"),
                       ("gone@acme.example", "retired mailbox")):
        r = _plan(adm, ah, "directory.account.set_aliases", {**p, "aliases": [taken]})
        assert r.status_code == 409 and why in r.text, taken
    r = _plan(adm, ah, "directory.account.set_aliases", {"deployment": "prod", "username": "bob", "aliases": ["j.doe@acme.example"]})
    assert r.status_code == 409 and "alternative address of jane" in r.text
    for bad in ({**p, "aliases": ["x+y@acme.example"]}, {**p, "aliases": ["nope"]}, {**p, "username": "ou-admin"}, {**p, "aliases": [f"a{i}@acme.example" for i in range(21)]},
                {**p, "extra": 1}):
        assert _plan(adm, ah, "directory.account.set_aliases", bad).status_code == 422, bad
    r = _plan(adm, ah, "directory.account.set_aliases", {"deployment": "prod", "username": "old", "aliases": []})
    assert r.status_code == 409 and "not a person" in r.text
    r = _plan(adm, ah, "directory.account.set_aliases", p)
    assert r.status_code in (200, 201) and r.json()["risk"] == "normal"
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.account.set_aliases", p)
    assert job["status"] == "succeeded", job
    sent = [x for x in calls if x[1] == "cfg.gw_aliases"]
    assert sent == [("node-acme-prod-groupware", "cfg.gw_aliases", {"domain": "acme.example", "user": "jane", "aliases": ["help@acme.example", "j.doe@acme.example"]})]
    assert [x[1] for x in calls] == ["cfg.gw_mbx_state", "cfg.gw_mbx_state", "cfg.gw_aliases"]   # plan, checked again in the job, changed
    _schema_ok(calls)
    with rt.session() as db:
        det = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.aliases_set'")).scalar()
    assert det["before"] == ["j.doe@acme.example"] and det["after"] == ["help@acme.example", "j.doe@acme.example"] and det["postfix_map_updated"]


def test_an_alias_taken_between_plan_and_job_changes_nothing(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _env(rt, client, mk_user, login, monkeypatch)
    p = {"deployment": "prod", "username": "jane", "aliases": ["help@acme.example"]}
    r = _plan(adm, ah, "directory.account.set_aliases", p)
    assert r.status_code in (200, 201)
    res["cfg.gw_mbx_state"]["aliases"]["bob@acme.example"] = ["help@acme.example"]      # someone gave it to bob meanwhile
    calls.clear()
    a = apr.post(f"/api/v1/plans/{r.json()['plan_id']}/approve", headers=aph)
    assert a.status_code == 200 and a.json()["job_id"], a.text
    assert base.worker.run_once(rt)
    job = adm.get(f"/api/v1/jobs/{a.json()['job_id']}").json()
    assert job["status"] == "failed" and "alternative address of bob" in job["error"]["message"] and "nothing was changed" in job["error"]["message"]
    assert not any(rb == "cfg.gw_aliases" for _, rb, _ in calls)


def test_shared_mailbox_create_grant_revoke_and_high_risk_delete(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _env(rt, client, mk_user, login, monkeypatch, {
        "cfg.gw_shared_create": {"mail": "sales@acme.example", "address_status": 4},
        "cfg.gw_shared_access": {"mail": "support@acme.example", "members": {"full_access": ["bob@acme.example", "jane@acme.example"]}},
        "cfg.gw_shared_delete": {"mail": "support@acme.example", "deleted": True, "kept_as": "support+retired-20261206100000@acme.example",
                                 "store": "/var/lib/gromox/retired/support@acme.example-20261206100000", "note": "nothing was erased"}})
    # create: a free address only, never a person's / kept / retired one
    for name, why in (("jane", "the person jane"), ("old", "kept mailbox"), ("support", "a shared mailbox"), ("gone", "retired mailbox")):
        r = _plan(adm, ah, "directory.shared_mailbox.create", {"deployment": "prod", "name": name, "display_name": "X"})
        assert r.status_code == 409 and why in r.text, name
    for bad in ({"name": "Sales", "display_name": "Sales"}, {"name": "sales", "display_name": " Sales"}, {"name": "sales", "display_name": "<b>"},
                {"name": "ou-admin", "display_name": "x"}):
        assert _plan(adm, ah, "directory.shared_mailbox.create", {"deployment": "prod", **bad}).status_code == 422, bad
    cp = {"deployment": "prod", "name": "sales", "display_name": "Sales team"}
    assert _plan(adm, ah, "directory.shared_mailbox.create", cp).json()["risk"] == "normal"
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.shared_mailbox.create", cp)
    assert job["status"] == "succeeded" and job["result"]["mail"] == "sales@acme.example", job
    assert calls[-1] == ("node-acme-prod-groupware", "cfg.gw_shared_create", {"domain": "acme.example", "name": "sales", "display_name": "Sales team"})
    # grant: a person with a mailbox; not twice; revoke only what is held
    g = {"deployment": "prod", "name": "support", "username": "jane", "kind": "full_access"}
    assert _plan(adm, ah, "directory.shared_mailbox.grant", {**g, "username": "bob"}).status_code == 409          # bob has it already
    assert _plan(adm, ah, "directory.shared_mailbox.revoke", g).status_code == 409                                  # jane does not have it
    assert _plan(adm, ah, "directory.shared_mailbox.grant", {**g, "name": "jane", "username": "bob"}).status_code == 409   # not a shared mailbox
    assert _plan(adm, ah, "directory.shared_mailbox.grant", {**g, "kind": "owner"}).status_code == 422
    assert _plan(adm, ah, "directory.shared_mailbox.grant", {**g, "name": "jane", "username": "jane"}).status_code == 422
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.shared_mailbox.grant", g)
    assert job["status"] == "succeeded", job
    assert calls[-1] == ("node-acme-prod-groupware", "cfg.gw_shared_access", {"domain": "acme.example", "name": "support", "user": "jane",
                                                                            "kind": "full_access", "grant": True})
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.shared_mailbox.revoke", {**g, "username": "bob"})
    assert job["status"] == "succeeded" and calls[-1][2]["grant"] is False and calls[-1][2]["user"] == "bob", job
    # delete: high risk (two approvals), never erases, only a shared mailbox
    assert _plan(adm, ah, "directory.shared_mailbox.delete", {"deployment": "prod", "name": "jane"}).status_code == 409
    r = _plan(adm, ah, "directory.shared_mailbox.delete", {"deployment": "prod", "name": "support"})
    assert r.json()["risk"] == "high" and r.json()["approvals_required"] >= 2
    apr2 = login(mk_user("third", "approver"))
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.shared_mailbox.delete", {"deployment": "prod", "name": "support"}, apr2)
    assert job["status"] == "succeeded" and job["result"]["kept_as"].startswith("support+retired-"), job
    assert calls[-1] == ("node-acme-prod-groupware", "cfg.gw_shared_delete", {"domain": "acme.example", "name": "support"})
    _schema_ok(calls)
    with rt.session() as db:
        det = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.shared_mailbox_deleted'")).scalar()
    assert det["data_retained"] is True and det["store"].startswith("/var/lib/gromox/retired/")


def test_mail_quota_one_number_and_storage_quota_never_leak_the_admin_password(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _env(rt, client, mk_user, login, monkeypatch, {
        "cfg.gw_quota": {"mail": "jane@acme.example", "send_kb": 2048000, "receive_kb": 2048000, "storage_kb": 2048000, "used_bytes": 5},
        "cfg.oc_quota": {"drives": [{"uid": "jane", "total": 5368709120, "used": 1000}, {"uid": "bob", "total": 0, "used": 3}], "set": None}})
    q = {"deployment": "prod", "username": "jane", "limit_mb": 2000}
    for bad in ({**q, "limit_mb": 0}, {**q, "limit_mb": 2_000_000}, {**q, "username": "ou-admin"}):
        assert _plan(adm, ah, "directory.account.set_mail_quota", bad).status_code == 422, bad
    assert _plan(adm, ah, "directory.account.set_mail_quota", {**q, "username": "old"}).status_code == 409
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.account.set_mail_quota", q)
    assert job["status"] == "succeeded", job
    assert calls[-1] == ("node-acme-prod-groupware", "cfg.gw_quota", {"domain": "acme.example", "user": "jane", "send_kb": 2048000,
                                                                    "receive_kb": 2048000, "storage_kb": 2048000})
    job = base._run_plan(adm, ah, apr, aph, "directory.account.set_mail_quota", {**q, "limit_mb": None})
    assert job["status"] == "succeeded" and calls[-1][2]["storage_kb"] is None
    # file storage: read on the files VM, signed in as the deployment administrator (password only inside the signed request)
    r = adm.get("/api/v1/deployments/prod/storage").json()
    assert r["available"] and r["drives"] == [{"username": "jane", "limit_bytes": 5368709120, "used_bytes": 1000},
                                              {"username": "bob", "limit_bytes": None, "used_bytes": 3}]
    assert calls[-1][0] == "node-acme-prod-files" and calls[-1][2]["set"] is None and calls[-1][2]["admin_password"] == ADMINPW
    assert calls[-1][2]["files_host"] == "cloud.acme.example" and calls[-1][2]["auth_host"] == "auth.acme.example"
    assert _plan(adm, ah, "directory.account.set_storage_quota", {"deployment": "prod", "username": "nobody", "quota_mb": 5}).status_code == 409
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.account.set_storage_quota", {"deployment": "prod", "username": "jane", "quota_mb": 5120})
    assert job["status"] == "succeeded", job
    assert calls[-1][1] == "cfg.oc_quota" and calls[-1][2]["set"] == {"uid": "jane", "quota_bytes": 5120 * 1024 * 1024}
    _schema_ok(calls)
    d = _dump(rt)
    i = d.find(ADMINPW)
    assert i < 0 and "total_bytes" in d, d[max(0, i - 300):i + 50]                  # the storage_quota_set audit is there, the password is not
    monkeypatch.setattr(appaccess, "admin_password", lambda rt_, db, d: None)
    r = adm.get("/api/v1/deployments/prod/storage").json()
    assert r["available"] is False and "password is not stored" in r["reason"]


def test_a_new_person_cannot_take_a_shared_mailbox_or_an_alias_address(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls, res = _env(rt, client, mk_user, login, monkeypatch)
    for name, why in (("support", "a shared mailbox"), ("j.doe", "alternative address of jane")):
        calls.clear()
        job = base._run_plan(adm, ah, apr, aph, "directory.account.set", {"deployment": "prod", "username": name, "password": base.PW, "role": "user"})
        assert job["status"] == "failed" and why in job["error"]["message"], job
        assert not any(rb == "cfg.ldap_user" for _, rb, _ in calls)
