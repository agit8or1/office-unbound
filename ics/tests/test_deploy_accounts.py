"""Sign-in accounts on a deployment (deploy/accounts.py, directory.account.set; owner: "change password to 8 char min")."""
import json
import os
import sys

import pytest
from pydantic import ValidationError
from sqlalchemy import text

from ics import gateway, worker
from ics.deploy import accounts, appaccess, configure

from .test_gateway_certs import _plan

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

PW = "Chin00k1"


@pytest.mark.parametrize("pw, ok", [("Chin00k1", True), ("Chin00k", False), ("x" * 129, False), ("Abc-def_9", True),
                                    # symbols and inner spaces (0.13.80, agent 0.10.32; owner 2026-12-12 "add symbol support for passwords")
                                    ("has space1", True), ("Summer2026!", True), ("p@ss w0rd #1 $%^&*()", True), ("Pässwörd€42", True),
                                    ('quote"back\\slash', True), ("x" * 128, True),
                                    (" leading1", False), ("trailing1 ", False), ("tab\tinside", False), ("new\nline12", False), ("nul\x00byte12", False)])
def test_person_passwords_need_8_characters_machine_secrets_keep_16(pw, ok):
    good = {"domain": "acme.example", "uid": "admin", "given_name": "Admin", "surname": "Administrator", "mail": "admin@acme.example",
            "password": pw, "groups": ["mail-users"]}
    if ok:
        assert c.check_ldap_user(good, {"enabled": True})["password"] == pw
        accounts.AccountSet(deployment="prod", username="admin", password=pw)
    else:
        with pytest.raises(Reject):
            c.check_ldap_user(good, {"enabled": True})
        with pytest.raises(ValidationError):
            accounts.AccountSet(deployment="prod", username="admin", password=pw)
    with pytest.raises(Reject):   # a database password (machine secret) still needs 16
        c.check_pg_db({"role": "keycloak", "database": "keycloak", "password": "Chin00k1"}, {"enabled": True})


def test_account_is_created_with_a_mailbox_and_the_password_is_never_stored(rt, client, mk_user, login, monkeypatch):
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    with rt.session() as db:
        db.execute(text("INSERT INTO deployments (slug, customer_id, profile, profile_version, status, desired_spec) "
                        "VALUES ('prod', 'c-000000000000', 'small', '1', 'active', '{}'::jsonb)"))
        db.commit()
    p = _plan()
    monkeypatch.setattr(appaccess, "_applied_plan", lambda db, d: p)
    monkeypatch.setattr(appaccess, "_addresses", lambda db, d: {v["name"]: f"10.0.0.{i + 10}" for i, v in enumerate(p["vms"])})
    monkeypatch.setattr(gateway, "_edge_node", lambda db, d, vm: "node-" + vm)
    monkeypatch.setattr(configure, "secret", lambda rt_, dep, name, make=None: (make() if make else name + "-" + "x" * 24))
    monkeypatch.setattr(configure, "realm_key", lambda rt_, dep, t=None: KEY)
    calls = []

    def execute(rt_, node, rb, params, deadline=0):
        calls.append((node, rb, params))
        res = {"created": True} if rb == "cfg.ldap_user" else {"mailboxes": {"created": ["admin@acme.example"], "existing": ["ou-admin@acme.example"]}}
        return {"status": "ok", "result": {"result": res}}
    monkeypatch.setattr(gateway.agentcall, "execute", execute)
    r = adm.post("/api/v1/plans", json={"action": "directory.account.set", "params": {"deployment": "prod", "username": "admin", "password": PW}}, headers=ah)
    assert r.status_code in (200, 201), r.text
    assert r.json()["risk"] == "high"            # making an administrator is high risk whichever way it is planned (review 9 M2)
    a = apr.post(f"/api/v1/plans/{r.json()['plan_id']}/approve", headers=aph)
    assert a.status_code == 200, a.text
    if not a.json().get("job_id"):
        apr3, aph3 = login(mk_user("third", "approver"))
        a = apr3.post(f"/api/v1/plans/{r.json()['plan_id']}/approve", headers=aph3)
        assert a.status_code == 200, a.text
    assert worker.run_once(rt)
    assert adm.get(f"/api/v1/jobs/{a.json()['job_id']}").json()["status"] == "succeeded"
    ldap = next(x for x in calls if x[1] == "cfg.ldap_user")
    assert ldap[0] == "node-acme-prod-id" and ldap[2]["uid"] == "admin" and ldap[2]["password"] == PW
    assert c.check_ldap_user(ldap[2], {"enabled": True}) == ldap[2]
    assert set(ldap[2]["groups"]) == {"opencloudUser", "mail-users", "org-admin"}    # portal admin, but an ordinary OpenCloud user
    grp = next(x for x in calls if x[1] == "cfg.ldap_groups")[2]
    assert grp["add"] == [] and grp["remove"] == ["opencloudAdmin"]                     # an earlier administrator loses OpenCloud Admin
    assert c.check_ldap_groups(grp, {"enabled": True}) == grp
    gro = next(x for x in calls if x[1] == "cfg.gromox")
    assert gro[0] == "node-acme-prod-groupware" and "admin@acme.example" in gro[2]["mailboxes"]
    with rt.session() as db:
        dump = json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT details FROM audit_events")).all()])
        dump += json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT params, result FROM plans p JOIN jobs j ON j.plan_id = p.id")).all()])
        dump += json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT value FROM system_settings")).all()])
        assert accounts.accounts(db) == {"prod": ["admin"]}
    assert PW not in dump


KEY = configure._rsa_key()


def _setup(rt, monkeypatch, calls, results=None):
    with rt.session() as db:
        db.execute(text("INSERT INTO deployments (slug, customer_id, profile, profile_version, status, desired_spec) "
                        "VALUES ('prod', 'c-000000000000', 'small', '1', 'active', '{}'::jsonb)"))
        db.commit()
    p = _plan()
    monkeypatch.setattr(appaccess, "_applied_plan", lambda db, d: p)
    monkeypatch.setattr(appaccess, "_addresses", lambda db, d: {v["name"]: f"10.0.0.{i + 10}" for i, v in enumerate(p["vms"])})
    monkeypatch.setattr(gateway, "_edge_node", lambda db, d, vm: "node-" + vm)
    monkeypatch.setattr(configure, "secret", lambda rt_, dep, name, make=None: (make() if make else name + "-" + "x" * 24))
    monkeypatch.setattr(configure, "realm_key", lambda rt_, dep, t=None: KEY)

    def execute(rt_, node, rb, params, deadline=0):
        calls.append((node, rb, params))
        return {"status": "ok", "result": {"result": (results or {}).get(rb, {"ok": True})}}
    monkeypatch.setattr(gateway.agentcall, "execute", execute)
    return p


def _run_plan(adm, ah, apr, aph, action, params, extra=None):
    r = adm.post("/api/v1/plans", json={"action": action, "params": params}, headers=ah)
    assert r.status_code in (200, 201), r.text
    jid = r.json().get("job_id")
    for c_, h_ in [(apr, aph), *([extra] if extra else [])]:
        if jid:
            break
        a = c_.post(f"/api/v1/plans/{r.json()['plan_id']}/approve", headers=h_)
        assert a.status_code == 200, a.text
        jid = a.json()["job_id"]
    assert worker.run_once(rt_ref[0])
    return adm.get(f"/api/v1/jobs/{jid}").json()


rt_ref = [None]


def test_a_user_role_gets_user_groups_and_loses_admin_groups(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _setup(rt, monkeypatch, calls)
    job = _run_plan(adm, ah, apr, aph, "directory.account.set",
                    {"deployment": "prod", "username": "jane", "password": "Jane-pass-1", "role": "user", "display_name": "Jane Doe"})
    assert job["status"] == "succeeded", job
    ldap = next(x[2] for x in calls if x[1] == "cfg.ldap_user")
    assert ldap["groups"] == ["opencloudUser", "mail-users"] and ldap["given_name"] == "Jane" and ldap["surname"] == "Doe"
    grp = next(x[2] for x in calls if x[1] == "cfg.ldap_groups")
    assert grp == {"domain": "acme.example", "uid": "jane", "add": [], "remove": ["opencloudAdmin", "org-admin"]}
    assert c.check_ldap_groups(grp, {"enabled": True}) == grp and c.check_ldap_user(ldap, {"enabled": True}) == ldap


def test_a_password_with_symbols_needs_an_agent_that_takes_it(rt, client, mk_user, login, monkeypatch):
    """Agents before 0.10.32 refuse symbols: the ICS says so before calling them (nothing changed), and sends the password once the
    directory VM's agent reports the cfg.ldap_user feature any_password. The password still never lands in a plan, job or audit row."""
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _setup(rt, monkeypatch, calls)
    feats = {"v": []}
    monkeypatch.setattr(gateway, "_node_features", lambda db, node, rb: feats["v"] if rb == "cfg.ldap_user" else [])
    pw = "Spring 2026! #ok"
    job = _run_plan(adm, ah, apr, aph, "directory.account.set", {"deployment": "prod", "username": "jane", "password": pw, "role": "user"})
    msg = (job["error"] or {}).get("message", "")
    assert job["status"] == "failed" and "older than 0.10.32" in msg and "Nothing was changed" in msg
    assert not [x for x in calls if x[1] == "cfg.ldap_user"]
    feats["v"] = ["any_password"]
    job = _run_plan(adm, ah, apr, aph, "directory.account.set", {"deployment": "prod", "username": "jane", "password": pw, "role": "user"})
    assert job["status"] == "succeeded", job
    ldap = next(x[2] for x in calls if x[1] == "cfg.ldap_user")
    assert ldap["password"] == pw and c.check_ldap_user(ldap, {"enabled": True}) == ldap
    feats["v"] = []   # a plain password works with any agent
    assert _run_plan(adm, ah, apr, aph, "directory.account.set", {"deployment": "prod", "username": "jane", "password": "Jane-pass-1", "role": "user"})["status"] == "succeeded"
    with rt.session() as db:
        dump = json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT p.params, j.result, j.error FROM plans p JOIN jobs j ON j.plan_id = p.id")).all()])
        dump += json.dumps([[str(v) for v in row] for row in db.execute(text("SELECT details FROM audit_events")).all()])
    assert pw not in dump


def test_the_agent_reports_that_it_takes_any_password():
    assert "any_password" in c.FEATURES["cfg.ldap_user"] and accounts.ANY_PASSWORD_FEATURE == "any_password"


def test_people_lock_and_delete_go_to_the_deployments_own_directory(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    op, oh = login(mk_user("op", "operator"))
    calls = []
    listing = {"people": [{"uid": "ou-admin", "mail": "ou-admin@acme.example", "display_name": "Office Unbound Administrator",
                           "groups": ["mail-users", "opencloudAdmin", "org-admin"], "locked": False},
                          {"uid": "jane", "mail": "jane@acme.example", "given_name": "Jane", "surname": "Doe", "groups": ["mail-users"], "locked": True}],
               "groups": [], "truncated": False}
    _setup(rt, monkeypatch, calls, {"cfg.ldap_list": listing, "cfg.ldap_delete": {"deleted": True}})
    assert op.get("/api/v1/deployments/prod/people").status_code == 403
    r = adm.get("/api/v1/deployments/prod/people").json()
    assert [(x["username"], x["role"], x["locked"], x["system"]) for x in r["people"]] == [("jane", "user", True, False), ("ou-admin", "admin", False, True)]
    assert r["people"][0]["name"] == "Jane Doe" and calls[-1][0] == "node-acme-prod-id"
    assert _run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": False})["status"] == "succeeded"
    assert calls[-1][1:] == ("cfg.ldap_lock", {"domain": "acme.example", "uid": "jane", "locked": False})
    apr2 = login(mk_user("third", "approver"))   # high risk: two approvers
    assert _run_plan(adm, ah, apr, aph, "directory.account.delete", {"deployment": "prod", "username": "jane"}, apr2)["status"] == "succeeded"
    assert calls[-1][1:] == ("cfg.ldap_delete", {"domain": "acme.example", "uid": "jane"})


def test_tenancy_mode_is_chosen_once_and_not_switched_under_live_deployments(rt, client, mk_user, login):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    assert adm.get("/api/v1/settings/tenancy").json() == {"mode": None, "deployments": 0, "can_change": True, "note": None}
    assert _run_plan(adm, ah, apr, aph, "settings.tenancy.set", {"mode": "single"})["status"] == "succeeded"
    with rt.session() as db:
        db.execute(text("INSERT INTO deployments (slug, customer_id, profile, profile_version, status, desired_spec) "
                        "VALUES ('live', 'c-000000000000', 'small', '1', 'active', '{}'::jsonb)"))
        db.commit()
    t = adm.get("/api/v1/settings/tenancy").json()
    assert t["mode"] == "single" and t["can_change"] is False and "not available" in t["note"]
    job = _run_plan(adm, ah, apr, aph, "settings.tenancy.set", {"mode": "multi"})
    assert job["status"] == "failed" and "not available" in json.dumps(job["error"])
    assert adm.get("/api/v1/settings/tenancy").json()["mode"] == "single"


def test_ou_admin_and_bad_names_are_refused_when_the_plan_is_made():
    """Security review 2026-11-21: ou-admin is never changed or locked from People; names follow the agent's rule."""
    import pytest
    from pydantic import ValidationError
    from ics.deploy.accounts import AccountLock, AccountSet
    for bad in (lambda: AccountLock(deployment="prod", username="ou-admin", locked=True),
                lambda: AccountSet(deployment="prod", username="ou-admin", password="abcdefgh1"),
                lambda: AccountSet(deployment="prod", username="jane", password="abcdefgh1", display_name="Jane 2")):
        with pytest.raises(ValidationError):
            bad()
    assert AccountSet(deployment="prod", username="jane", password="abcdefgh1", display_name="Jane O'Neil").display_name == "Jane O'Neil"


def test_no_people_role_is_an_opencloud_admin():
    """Administration happens in the console: no People role maps to OpenCloud's Admin role (only the built-in ou-admin keeps it)."""
    assert all("opencloudAdmin" not in g and "opencloudUser" in g for g in accounts.ROLE_GROUPS.values())
    assert configure.ORG_ADMIN_GROUP in accounts.ROLE_GROUPS["admin"] and configure.ORG_ADMIN_GROUP not in accounts.ROLE_GROUPS["user"]
    assert accounts.NEVER_GROUPS == ["opencloudAdmin"] and set(accounts.NEVER_GROUPS) <= set(configure.LDAP_GROUPS)


def test_a_new_account_whose_mailbox_is_refused_is_removed_again(rt, client, mk_user, login, monkeypatch):
    """Live on northstar-demo 2026-12-04: re-creating a deleted username met the kept mailbox; the entry stayed and blocked every later
    mailbox. Now the new entry is deleted again, the address leaves the mailbox list and the error says what to do."""
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _setup(rt, monkeypatch, calls, {"cfg.ldap_user": {"created": True}, "cfg.ldap_delete": {"deleted": True}})
    ok = gateway.agentcall.execute

    def execute(rt_, node, rb, params, deadline=0):
        if rb == "cfg.gromox":
            calls.append((node, rb, params))
            return {"status": "ok", "result": {"result": {"error": "mailbox jane@acme.example is linked to another directory entry; nothing changed"}}}
        return ok(rt_, node, rb, params, deadline)
    monkeypatch.setattr(gateway.agentcall, "execute", execute)
    job = _run_plan(adm, ah, apr, aph, "directory.account.set",
                    {"deployment": "prod", "username": "jane", "password": "Jane-pass-1", "role": "user"})
    assert job["status"] == "failed"
    assert "still has the mailbox of a deleted account" in json.dumps(job["error"]) and "choose another username" in json.dumps(job["error"])
    assert [rb for _, rb, _ in calls if rb != "cfg.ldap_list"] == ["cfg.ldap_user", "cfg.ldap_groups", "cfg.gromox", "cfg.ldap_delete"]
    assert calls[-1][2] == {"domain": "acme.example", "uid": "jane"}
    with rt.session() as db:
        assert accounts.accounts(db).get("prod", []) == []
        assert db.execute(text("SELECT count(*) FROM audit_events WHERE action = 'deployment.account_set_undone'")).scalar() == 1
    # the next person's mailbox list no longer carries the refused address
    calls.clear()
    monkeypatch.setattr(gateway.agentcall, "execute", ok)
    job = _run_plan(adm, ah, apr, aph, "directory.account.set",
                    {"deployment": "prod", "username": "joe", "password": "Joe-pass-12", "role": "user"})
    assert job["status"] == "succeeded", job
    gro = next(x[2] for x in calls if x[1] == "cfg.gromox")
    assert "joe@acme.example" in gro["mailboxes"] and "jane@acme.example" not in gro["mailboxes"]


def test_an_existing_account_is_never_removed_when_its_mailbox_fails(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _setup(rt, monkeypatch, calls, {"cfg.ldap_user": {"created": False}})
    ok = gateway.agentcall.execute

    def execute(rt_, node, rb, params, deadline=0):
        if rb == "cfg.gromox":
            return {"status": "ok", "result": {"result": {"error": "mailbox x@acme.example is linked to another directory entry; nothing changed"}}}
        return ok(rt_, node, rb, params, deadline)
    monkeypatch.setattr(gateway.agentcall, "execute", execute)
    job = _run_plan(adm, ah, apr, aph, "directory.account.set",
                    {"deployment": "prod", "username": "jane", "password": "Jane-pass-1", "role": "user"})
    assert job["status"] == "failed"
    assert "cfg.ldap_delete" not in [rb for _, rb, _ in calls]
    with rt.session() as db:
        assert accounts.accounts(db).get("prod") == ["jane"]


# ---------------------------------------------------------------- chat accounts made in advance (owner 2026-12-10)
def _chat_setup(rt, monkeypatch, calls, results=None, chat_caps=True):
    from ics.deploy.plan import generate_plan
    from .test_deploy_plan import cap, inp, pinned
    layout = [{"name": "id", "components": ["identity", "edge", "portal"]}, {"name": "files", "components": ["files", "office", "chat"]},
              {"name": "mail", "components": ["groupware"]}]
    p = generate_plan(inp(profile="custom", users=20, domain="acme.example", custom_layout=layout), cap(3), pinned())
    assert p["errors"] == []
    _setup(rt, monkeypatch, calls, results)
    monkeypatch.setattr(appaccess, "_applied_plan", lambda db, d: p)
    monkeypatch.setattr(appaccess, "_addresses", lambda db, d: {v["name"]: f"10.0.0.{i + 10}" for i, v in enumerate(p["vms"])})
    chat_vm = configure.vm_of(p, "chat", None)
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {"cfg.chat_users": {}} if chat_caps and node == "node-" + chat_vm else {})
    return p, chat_vm


def test_a_new_person_gets_a_chat_account_right_away(rt, client, mk_user, login, monkeypatch):
    """Coworkers can find and call someone who never opened chat: directory.account.set also runs cfg.chat_users on the chat VM."""
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    p, chat_vm = _chat_setup(rt, monkeypatch, calls, {"cfg.chat_users": {"created": ["jane"], "existing": 0, "failed": []}})
    job = _run_plan(adm, ah, apr, aph, "directory.account.set",
                    {"deployment": "prod", "username": "jane", "password": "Jane-pass-1", "role": "user", "display_name": "Jane Doe"})
    assert job["status"] == "succeeded", job
    node, rb, params = next(x for x in calls if x[1] == "cfg.chat_users")
    assert node == "node-" + chat_vm
    assert params == {"mas_host": "mas.acme.example", "client_id": configure.MAS_ADMIN_CLIENT, "client_secret": params["client_secret"],
                      "people": [{"username": "jane", "display_name": "Jane Doe"}]}
    assert c.CHECKS["cfg.chat_users"](dict(params), {"enabled": True}) == params           # what the agent accepts
    assert job["result"]["chat"]["status"] == "done"
    with rt.session() as db:
        ev = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.account_set'")).scalars().all()[-1]
    assert ev["chat"] == {"status": "done"} and params["client_secret"] not in json.dumps(ev)


def test_an_older_chat_agent_or_a_chat_failure_never_fails_adding_a_person(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _chat_setup(rt, monkeypatch, calls, chat_caps=False)
    job = _run_plan(adm, ah, apr, aph, "directory.account.set",
                    {"deployment": "prod", "username": "jane", "password": "Jane-pass-1", "role": "user", "display_name": "Jane Doe"})
    assert job["status"] == "succeeded" and job["result"]["chat"]["status"] == "skipped" and "0.10.29" in job["result"]["chat"]["reason"]
    assert not any(x[1] == "cfg.chat_users" for x in calls)


def test_chat_sync_makes_accounts_for_every_unlocked_person(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    listing = {"people": [{"uid": "ou-admin", "mail": "ou-admin@acme.example", "display_name": "Office Unbound Administrator",
                           "groups": ["mail-users", "opencloudAdmin", "org-admin"], "locked": False},
                          {"uid": "jane", "mail": "jane@acme.example", "given_name": "Jane", "surname": "Doe", "groups": ["mail-users"], "locked": False},
                          {"uid": "gone", "mail": "gone@acme.example", "given_name": "Old", "surname": "Timer", "groups": ["mail-users"], "locked": True},
                          {"uid": "sam", "mail": "sam@acme.example", "display_name": "Sam <Admin>", "groups": ["mail-users", "org-admin"], "locked": False}],
               "groups": [], "truncated": False}
    _chat_setup(rt, monkeypatch, calls, {"cfg.ldap_list": listing, "cfg.chat_users": {"created": ["jane"], "existing": 1, "failed": []}})
    job = _run_plan(adm, ah, apr, aph, "directory.chat.sync", {"deployment": "prod"})
    assert job["status"] == "succeeded", job
    people = next(x[2] for x in calls if x[1] == "cfg.chat_users")["people"]
    # the built-in administrator and locked people are left out; a name the chat service would refuse is sent without a display name
    assert people == [{"username": "jane", "display_name": "Jane Doe"}, {"username": "sam", "display_name": None}]
    assert job["result"]["people"] == 2
    with rt.session() as db:
        ev = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.chat_synced'")).scalars().one()
    assert ev["created"] == ["jane"] and ev["existing"] == 1 and ev["status"] == "done"


# ---------------------------------------------------------------- chat on lock / unlock / delete (PA-12, agent 0.10.30)
def _chat_lock_setup(rt, monkeypatch, calls, caps=("cfg.chat_users", "cfg.chat_lock"), secret="S" * 43):
    p, chat_vm = _chat_setup(rt, monkeypatch, calls, {"cfg.chat_lock": {"username": "jane", "user_known": True, "mode": "lock",
                                                                       "sessions_ended": 2, "remaining_sessions": 0}})
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {k: {} for k in caps} if node == "node-" + chat_vm else {})
    monkeypatch.setattr(configure, "stored_mas_admin_secret", lambda rt_, dep, t: secret)
    return p, chat_vm


def test_a_lock_also_locks_the_chat_account_and_ends_its_sessions(rt, client, mk_user, login, monkeypatch):
    """A chat app keeps its own session at the chat sign-in service after the Keycloak session that started it is gone: the lock ends it too."""
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    p, chat_vm = _chat_lock_setup(rt, monkeypatch, calls)
    job = _run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True})
    assert job["status"] == "succeeded", job
    rbs = [rb for _, rb, _ in calls]
    assert rbs.index("cfg.ldap_lock") < rbs.index("cfg.chat_lock")          # after the directory lock: no new sign-in can replace it
    node, rb, params = next(x for x in calls if x[1] == "cfg.chat_lock")
    assert node == "node-" + chat_vm
    assert params == {"mas_host": "mas.acme.example", "client_id": configure.MAS_ADMIN_CLIENT, "client_secret": params["client_secret"],
                      "username": "jane", "mode": "lock"}
    assert c.CHECKS["cfg.chat_lock"](dict(params), {"enabled": True}) == params
    step = next(s for s in job["result"]["revocation"] if s["step"] == "chat.sessions")
    assert step["status"] == "done" and step["result"]["sessions_ended"] == 2
    with rt.session() as db:
        ev = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.account_locked'")).scalars().all()[-1]
    assert params["client_secret"] not in json.dumps(ev) and any(s["step"] == "chat.sessions" for s in ev["revocation"])


def test_an_unlock_gives_the_chat_account_back_and_a_delete_locks_it(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _chat_lock_setup(rt, monkeypatch, calls)
    assert _run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": False})["status"] == "succeeded"
    assert [x[2]["mode"] for x in calls if x[1] == "cfg.chat_lock"] == ["unlock"]
    calls.clear()
    apr2 = login(mk_user("third", "approver"))   # high risk: two approvers
    job = _run_plan(adm, ah, apr, aph, "directory.account.delete", {"deployment": "prod", "username": "jane"}, apr2)
    assert job["status"] == "succeeded", job
    rbs = [rb for _, rb, _ in calls]
    assert rbs.index("cfg.chat_lock") < rbs.index("cfg.ldap_delete") and [x[2]["mode"] for x in calls if x[1] == "cfg.chat_lock"] == ["close"]
    assert any(st["step"] == "chat.close" and st["status"] == "done" for st in job["result"]["revocation"])


def test_an_older_chat_agent_is_reported_not_silently_passed(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _chat_lock_setup(rt, monkeypatch, calls, caps=("cfg.chat_users",))
    job = _run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True})
    assert job["status"] == "succeeded", job
    step = next(s for s in job["result"]["revocation"] if s["step"] == "chat.sessions")
    assert step["status"] == "skipped" and "0.10.30" in step["reason"] and "cfg.chat_lock" in step["reason"]
    assert not any(x[1] == "cfg.chat_lock" for x in calls)


def _failing_chat(monkeypatch):
    ok = gateway.agentcall.execute

    def execute(rt_, node, rb, params, deadline=0):
        if rb == "cfg.chat_lock":
            return {"status": "error", "code": "failed", "result": {"error": "the chat account is locked but 1 session(s) are still active"}}
        return ok(rt_, node, rb, params, deadline)
    monkeypatch.setattr(gateway.agentcall, "execute", execute)


def test_a_failed_chat_step_fails_the_lock_and_the_unlock_says_what_happened(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _chat_lock_setup(rt, monkeypatch, calls)
    _failing_chat(monkeypatch)
    job = _run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True})
    assert job["status"] == "failed" and "jane is locked in the directory, but revocation is incomplete" in job["error"]["message"] and "chat.sessions" in job["error"]["message"]
    job = _run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": False})
    assert job["status"] == "failed" and "jane is unlocked in the directory, but giving the chat account back failed" in job["error"]["message"]


def test_a_missing_chat_secret_is_a_recorded_failure_never_a_new_secret(rt, client, mk_user, login, monkeypatch):
    rt_ref[0] = rt
    adm, ah = login(mk_user("boss", "admin"))
    apr, aph = login(mk_user("second", "approver"))
    calls = []
    _chat_lock_setup(rt, monkeypatch, calls, secret=None)
    job = _run_plan(adm, ah, apr, aph, "directory.account.lock", {"deployment": "prod", "username": "jane", "locked": True})
    assert job["status"] == "failed" and "chat administrator secret is missing" in job["error"]["message"]
    assert not any(x[1] == "cfg.chat_lock" for x in calls) and any(x[1] == "cfg.ldap_lock" for x in calls)
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM audit_events WHERE action = 'deployment.account_locked'")).scalar() == 1
