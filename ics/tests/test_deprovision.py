"""Deprovisioning across the services (roadmap P1.8): directory.account.lock / .delete also end Keycloak sessions, OpenCloud app tokens and
open IMAP/ActiveSync sessions; directory.account.wipe_devices is a separate, high-risk, admin-only action on named devices. The agent is the
in-memory stand-in of test_deploy_accounts (gateway.agentcall.execute); every call it sees is checked against the agent's own closed schema."""
import json
import os
import sys

from sqlalchemy import text

from ics.deploy import accounts, appaccess

from . import test_deploy_accounts as base

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfgspec as c  # noqa: E402

KCPW = "kcadminpw-" + "z" * 20
DEVS = {"mail": "jane@acme.example", "wipe_available": True,
        "devices": [{"device": "PHONE1", "last_sync": 1790000100, "status": 1, "status_name": "ok", "history": []},
                    {"device": "TABLET2", "last_sync": 1790000200, "status": 0, "status_name": "none", "history": []}]}
REVOKE = {"cfg.oc_revoke": {"uid": "jane", "app_tokens_enabled": False, "revoked": 0},
          "cfg.kc_logout": {"username": "jane", "found": True, "sessions_ended": 2, "consents_revoked": ["ou-portal"], "remaining_sessions": 0},
          "cfg.gw_sessions": {"mail": "jane@acme.example", "imap": {"kick_sent": True, "acknowledged": True}, "activesync": {"requests_signalled": 1}},
          "cfg.gw_devices": DEVS, "cfg.gw_wipe": {"requested": ["PHONE1"], "already_pending": [], "devices": DEVS["devices"]},
          "cfg.ldap_delete": {"deleted": True}}


def _env(rt, client, mk_user, login, monkeypatch, results=None, caps=True):
    base.rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    base._setup(rt, monkeypatch, calls, {**REVOKE, **(results or {})})
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: ({k: {"enabled": True} for k in c.CFG_RUNBOOKS} if caps else {"cfg.ldap_lock": {}}))
    monkeypatch.setattr(appaccess, "keycloak_admin_password", lambda rt_, db, d: KCPW)
    # the live directory read behind the risk rule (R9-M2, plan and execution time) is the tenant console's seam; jane is an ordinary user
    monkeypatch.setitem(accounts.HOOKS, "people", lambda rt_, db, slug: {"people": [{"username": "jane", "role": "user", "locked": False}]})
    return adm, ah, apr, aph, calls


def _schema_ok(calls):
    for _node, rb, params in calls:
        if rb in c.CHECKS:
            assert c.CHECKS[rb](dict(params), {"enabled": True}) == params, rb


def _dump(rt):
    with rt.session() as db:
        return json.dumps([[str(v) for v in r] for r in db.execute(text("SELECT details FROM audit_events")).all()]) + \
            json.dumps([[str(v) for v in r] for r in db.execute(text("SELECT p.params, j.result, j.error FROM plans p JOIN jobs j ON j.plan_id = p.id")).all()])


def test_lock_revokes_on_every_service_in_order_and_never_leaks_the_admin_secret(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    job = base._run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True})
    assert job["status"] == "succeeded", job
    seq = [(n, rb) for n, rb, _ in calls]
    assert seq == [("node-acme-prod-files", "cfg.oc_revoke"), ("node-acme-prod-id", "cfg.ldap_lock"), ("node-acme-prod-id", "cfg.kc_logout"),
                   ("node-acme-prod-groupware", "cfg.gw_sessions")]       # app tokens BEFORE the lock (OpenCloud resolves unlocked people only)
    _schema_ok(calls)
    assert calls[2][2] == {"realm": "ou", "username": "jane", "admin_password": KCPW} and calls[3][2] == {"mail": "jane@acme.example"}
    steps = {s["step"]: s["status"] for s in job["result"]["revocation"]}
    assert steps == {"files.app_tokens": "done", "signin.sessions": "done", "mail.sessions": "done",
                     "chat.sessions": "skipped"}   # this deployment has no chat VM (chat: test_deploy_accounts.py, PA-12)
    assert not any(rb == "cfg.gw_wipe" for _, rb, _ in calls)                  # a wipe is never part of a lock
    d = _dump(rt)
    assert KCPW not in d and "signin.sessions" in d


def test_unlock_changes_only_the_directory(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    job = base._run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": False})
    assert job["status"] == "succeeded" and [rb for _, rb, _ in calls] == ["cfg.ldap_lock"] and job["result"]["revocation"] == []


def test_older_agents_are_skipped_with_the_reason_and_the_lock_still_happens(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch, caps=False)
    job = base._run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True})
    assert job["status"] == "succeeded" and [rb for _, rb, _ in calls] == ["cfg.ldap_lock"]
    rev = job["result"]["revocation"]
    assert all(s["status"] == "skipped" and "0.10.12" in s["reason"] for s in rev if s["step"] != "chat.sessions")
    assert [s["reason"] for s in rev if s["step"] == "chat.sessions"] == ["this deployment has no chat VM"]


def test_a_failed_revocation_fails_the_job_after_the_lock_and_records_every_step(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch,
                                    {"cfg.gw_sessions": {"error": "no gromox-imap acknowledged USER-KICK (... patch 0002)"}})
    job = base._run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True})
    assert job["status"] == "failed"
    err = json.dumps(job["error"])
    assert "locked in the directory" in err and "mail.sessions" in err and "USER-KICK" in err
    assert [rb for _, rb, _ in calls] == ["cfg.oc_revoke", "cfg.ldap_lock", "cfg.kc_logout", "cfg.gw_sessions"]   # nothing stopped early
    with rt.session() as db:
        det = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.account_locked'")).scalar()
    assert {s["step"]: s["status"] for s in det["revocation"]} == {"files.app_tokens": "done", "signin.sessions": "done", "mail.sessions": "failed",
                                                                         "chat.sessions": "skipped"}
    assert KCPW not in _dump(rt)


def test_delete_locks_revokes_then_removes_the_entry(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    apr2 = login(mk_user("third", "approver"))
    job = base._run_plan(adm, ah, apr, aph, "directory.account.delete", {"deployment": "prod", "username": "jane"}, apr2)
    assert job["status"] == "succeeded", job
    assert [rb for _, rb, _ in calls] == ["cfg.oc_revoke", "cfg.ldap_lock", "cfg.kc_logout", "cfg.gw_sessions", "cfg.ldap_delete"]
    assert calls[1][2]["locked"] is True
    _schema_ok(calls)
    assert len(job["result"]["revocation"]) == 4 and KCPW not in _dump(rt)


def test_devices_are_listed_read_only_for_admins_only(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    op, _oh = login(mk_user("op", "operator"))
    assert op.get("/api/v1/deployments/prod/people/jane/devices").status_code == 403
    r = adm.get("/api/v1/deployments/prod/people/jane/devices").json()
    assert r["available"] and [x["device"] for x in r["devices"]] == ["PHONE1", "TABLET2"] and r["wipe_available"] is True
    assert calls == [("node-acme-prod-groupware", "cfg.gw_devices", {"mail": "jane@acme.example"})]
    assert adm.get("/api/v1/deployments/prod/people/Bad%20Name/devices").status_code == 422
    assert adm.get("/api/v1/deployments/nope/people/jane/devices").status_code == 404
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {})
    r = adm.get("/api/v1/deployments/prod/people/jane/devices").json()
    assert r["available"] is False and "0.10.12" in r["reason"]


def test_wipe_is_high_risk_admin_only_checked_against_the_live_list_and_runs_on_named_devices(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    op, oh = login(mk_user("op", "operator"))
    p = {"deployment": "prod", "username": "jane", "devices": ["PHONE1"]}
    assert op.post("/api/v1/plans", json={"action": "directory.account.wipe_devices", "params": p}, headers=oh).status_code == 403
    r = adm.post("/api/v1/plans", json={"action": "directory.account.wipe_devices", "params": {**p, "devices": ["NOPE"]}}, headers=ah)
    assert r.status_code == 409 and "NOPE" in r.text
    for bad in ({**p, "devices": []}, {**p, "devices": ["a|b"]}, {**p, "devices": ["X", "X"]}, {**p, "username": "ou-admin"}, {**p, "all": True}):
        assert adm.post("/api/v1/plans", json={"action": "directory.account.wipe_devices", "params": bad}, headers=ah).status_code == 422, bad
    r = adm.post("/api/v1/plans", json={"action": "directory.account.wipe_devices", "params": p}, headers=ah)
    assert r.status_code in (200, 201) and r.json()["risk"] == "high" and r.json()["approvals_required"] >= 2
    apr2 = login(mk_user("third", "approver"))
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.account.wipe_devices", p, apr2)
    assert job["status"] == "succeeded", job
    wipe = [x for x in calls if x[1] == "cfg.gw_wipe"]
    assert wipe == [("node-acme-prod-groupware", "cfg.gw_wipe", {"mail": "jane@acme.example", "devices": ["PHONE1"]})]
    _schema_ok(wipe)
    with rt.session() as db:
        det = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.account_wipe_requested'")).scalar()
    assert det["devices"] == ["PHONE1"] and det["requested"] == ["PHONE1"]


def test_wipe_is_refused_when_the_node_cannot_deliver_it(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch,
                                    {"cfg.gw_devices": {**DEVS, "wipe_available": False, "wipe_unavailable_reason": "ActiveSync provisioning is off"}})
    r = adm.post("/api/v1/plans", json={"action": "directory.account.wipe_devices",
                                        "params": {"deployment": "prod", "username": "jane", "devices": ["PHONE1"]}}, headers=ah)
    assert r.status_code == 409 and "provisioning is off" in r.text
    assert not any(rb == "cfg.gw_wipe" for _, rb, _ in calls)


def test_wipe_is_refused_unless_the_host_owner_opted_in(rt, client, mk_user, login, monkeypatch):
    """PA-30: remote wipe stays experimental; with ICS_EXPERIMENTAL unset the plan is refused (422) and the device list says why."""
    from ics import experimental
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch)
    experimental.configure(())
    try:
        r = adm.post("/api/v1/plans", json={"action": "directory.account.wipe_devices",
                                            "params": {"deployment": "prod", "username": "jane", "devices": ["PHONE1"]}}, headers=ah)
        assert r.status_code == 422 and "ICS_EXPERIMENTAL=remote-wipe" in r.text
        d = adm.get("/api/v1/deployments/prod/people/jane/devices").json()
        assert d["available"] and d["wipe_available"] is False and "remote-wipe" in d["wipe_unavailable_reason"]
        job = base._run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True})
        assert job["status"] == "succeeded"                                   # deprovisioning itself is not experimental
    finally:
        experimental.configure(experimental.FEATURES)
    assert not any(rb == "cfg.gw_wipe" for _, rb, _ in calls)


# ---------------------------------------------------------------- kept mailboxes of deleted people (directory.mailbox.retire, agent 0.10.15)
BOXES = {"cfg.gw_mailboxes": {"domain": "acme.example", "truncated": False, "mailboxes": [
    {"mail": "jane@acme.example", "state": "active"}, {"mail": "old@acme.example", "state": "active"},
    {"mail": "ou-admin@acme.example", "state": "active"}, {"mail": "gone+retired-20261204103000@acme.example", "state": "retired"},
    {"mail": "x@other.example", "state": "active"}]},
    "cfg.gw_retire": {"mail": "old@acme.example", "retired": True, "kept_as": "old+retired-20261204190000@acme.example",
                      "store": "/var/lib/gromox/retired/old@acme.example-20261204190000", "note": "nothing was erased"}}


def test_kept_mailboxes_are_those_no_person_has_and_are_read_only_for_admins(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch, BOXES)
    op, _oh = login(mk_user("op", "operator"))
    assert op.get("/api/v1/deployments/prod/mailboxes/kept").status_code == 403
    r = adm.get("/api/v1/deployments/prod/mailboxes/kept").json()
    assert r["available"] and r["kept"] == [{"username": "old", "mail": "old@acme.example", "state": "active"}]
    assert r["retired"] == 1 and r["complete"] is True
    assert calls == [("node-acme-prod-groupware", "cfg.gw_mailboxes", {"domain": "acme.example"})]
    _schema_ok(calls)
    assert adm.get("/api/v1/deployments/nope/mailboxes/kept").status_code == 404
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {"cfg.gw_devices": {}})   # agent 0.10.12-0.10.14
    r = adm.get("/api/v1/deployments/prod/mailboxes/kept").json()
    assert r["available"] is False and "0.10.16" in r["reason"]


def test_retire_is_high_risk_admin_only_and_only_for_a_kept_mailbox(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch, BOXES)
    op, oh = login(mk_user("op", "operator"))
    p = {"deployment": "prod", "username": "old"}
    assert op.post("/api/v1/plans", json={"action": "directory.mailbox.retire", "params": p}, headers=oh).status_code == 403
    for who in ("jane", "nobody"):   # a person has the address / no mailbox has it
        r = adm.post("/api/v1/plans", json={"action": "directory.mailbox.retire", "params": {**p, "username": who}}, headers=ah)
        assert r.status_code == 409 and "not a kept mailbox" in r.text, who
    for bad in ({**p, "username": "ou-admin"}, {**p, "username": "Old"}, {**p, "erase": True}):
        assert adm.post("/api/v1/plans", json={"action": "directory.mailbox.retire", "params": bad}, headers=ah).status_code == 422, bad
    r = adm.post("/api/v1/plans", json={"action": "directory.mailbox.retire", "params": p}, headers=ah)
    assert r.status_code in (200, 201) and r.json()["risk"] == "high" and r.json()["approvals_required"] >= 2
    apr2 = login(mk_user("third", "approver"))
    calls.clear()
    job = base._run_plan(adm, ah, apr, aph, "directory.mailbox.retire", p, apr2)
    assert job["status"] == "succeeded", job
    assert job["result"]["kept_as"] == "old+retired-20261204190000@acme.example"
    ret = [x for x in calls if x[1] == "cfg.gw_retire"]
    assert ret == [("node-acme-prod-groupware", "cfg.gw_retire", {"mail": "old@acme.example"})]
    _schema_ok(ret)
    with rt.session() as db:
        det = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.mailbox_retired'")).scalar()
    assert det["username"] == "old" and det["retired"] is True and det["store"].startswith("/var/lib/gromox/retired/")


def test_retire_is_refused_when_the_address_was_given_to_a_person_after_approval(rt, client, mk_user, login, monkeypatch):
    adm, ah, apr, aph, calls = _env(rt, client, mk_user, login, monkeypatch, BOXES)
    p = {"deployment": "prod", "username": "old"}
    r = adm.post("/api/v1/plans", json={"action": "directory.mailbox.retire", "params": p}, headers=ah)
    assert r.status_code in (200, 201)
    # between plan and execution someone gives "old" to a new person: the job must not touch the mailbox
    monkeypatch.setitem(accounts.HOOKS, "people", lambda rt_, db, slug: {"people": [{"username": "jane", "role": "user", "locked": False},
                                                                                      {"username": "old", "role": "user", "locked": False}]})
    apr2 = login(mk_user("third", "approver"))
    calls.clear()
    pid, jid = r.json()["plan_id"], None
    for c_, h_ in ((apr, aph), apr2):
        if jid:
            break
        a = c_.post(f"/api/v1/plans/{pid}/approve", headers=h_)
        assert a.status_code == 200, a.text
        jid = a.json()["job_id"]
    assert base.worker.run_once(rt)
    job = adm.get(f"/api/v1/jobs/{jid}").json()
    assert job["status"] == "failed" and "person in the directory again" in job["error"]["message"]
    assert not any(rb == "cfg.gw_retire" for _, rb, _ in calls)
