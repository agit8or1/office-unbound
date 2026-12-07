"""Mail settings from an ICS-created deployment's portal (roadmap P4.2): other addresses, shared mailboxes with their rights, mailbox and file
storage sizes are read live like the console's Mail tab and changed with the deployment's own typed actions (tenant_admin/deployment.py).
Routine changes are approved by the organisation; deleting a shared mailbox and any change to an administrator wait for the service
provider (owner: "the organisation approves routine changes; deletes and admin changes wait for the MSP")."""
import copy
import os
import sys

import pytest
from sqlalchemy import text

from ics import gateway, worker
from ics.deploy import accounts, appaccess

from .test_tenant_admin_deployment_people import org  # noqa: F401  - the fixture
from .test_tenant_admin_deployment_people import T, _plan_row

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfgspec as c  # noqa: E402

Q = {"storage_kb": None, "send_kb": None, "receive_kb": None, "used_bytes": 2048}
STATE = {"domain": "acme.example", "truncated": False, "aliases": {"carl@acme.example": ["c.k@acme.example"]}, "mailboxes": [
    {"mail": "boss@acme.example", "state": "active", "login": True, "quota": dict(Q)},
    {"mail": "carl@acme.example", "state": "active", "login": True, "quota": {**Q, "storage_kb": 102400}},
    {"mail": "dora@acme.example", "state": "active", "login": True, "quota": dict(Q)},
    {"mail": "ou-admin@acme.example", "state": "active", "login": True, "quota": dict(Q)},
    {"mail": "info@acme.example", "state": "shared", "login": False, "display_name": "Info desk", "quota": dict(Q),
     "members": {"full_access": ["carl@acme.example"], "send_as": [], "send_on_behalf": []}}]}
DRIVES = {"drives": [{"uid": "carl", "total": 1073741824, "used": 5000}, {"uid": "boss", "total": 0, "used": 10}]}


@pytest.fixture()
def mail(org, monkeypatch):  # noqa: F811
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {k: {"enabled": True} for k in c.CFG_RUNBOOKS})
    monkeypatch.setattr(appaccess, "admin_password", lambda rt_, db, d: "A" * 24)
    state = copy.deepcopy(STATE)

    def execute(rt_, node, rb, params, deadline=0):
        org["calls"].append((node, rb, params))
        res = state if rb == "cfg.gw_mbx_state" else DRIVES if rb == "cfg.oc_quota" else {"ok": True, "aliases": params.get("aliases", [])}
        return {"status": "ok", "result": {"result": res}}
    monkeypatch.setattr(gateway.agentcall, "execute", execute)
    return org


def _plans(rt):
    with rt.session() as db:
        return db.execute(text("SELECT count(*) FROM plans")).scalar()


def test_me_offers_the_mail_settings_when_the_agents_can(client, mail):
    me = client.get(f"{T}/me", headers=mail["hd"]).json()
    assert me["features"]["aliases"] and me["features"]["shared"] and me["features"]["mail_quota"] and me["features"]["files_quota"]


def test_reads_come_live_from_the_mail_server_without_the_built_in_administrator(client, mail):
    al = client.get(f"{T}/aliases", headers=mail["hd"]).json()
    assert al["domains"] == ["acme.example"] and [u["uid"] for u in al["users"]] == ["boss", "carl", "dora"]
    assert next(u for u in al["users"] if u["uid"] == "carl")["aliases"] == ["c.k@acme.example"]
    sh = client.get(f"{T}/shared", headers=mail["hd"]).json()
    assert sh["mailboxes"] == [{"name": "info", "mail": "info@acme.example", "display_name": "Info desk", "created_at": None,
                                "grants": {"full_access": ["carl"], "send_as": [], "send_on_behalf": []}}]
    assert "ou-admin" not in [p["uid"] for p in sh["people"]]
    q = client.get(f"{T}/quotas", headers=mail["hd"]).json()
    carl = next(u for u in q["users"] if u["uid"] == "carl")
    assert carl["mail"]["limit_kb"] == 102400 and carl["files"] == {"used_bytes": 5000, "limit_bytes": 1073741824}
    assert q["available"] == {"mail": True, "files": True} and q["files_quota_supported"] is True
    assert "ou-admin" not in [u["uid"] for u in q["users"]]


def test_routine_changes_for_a_regular_person_are_approved_by_the_organisation(rt, client, mail):
    for path, body, action, params in (
            ("/users/carl/aliases", {"add": ["sales@acme.example"], "remove": []}, "directory.account.set_aliases",
             {"username": "carl", "aliases": ["c.k@acme.example", "sales@acme.example"]}),
            ("/shared", {"name": "hello", "display_name": "Hello"}, "directory.shared_mailbox.create", {"name": "hello", "display_name": "Hello"}),
            ("/shared/info/grant", {"uid": "carl", "kind": "send_as"}, "directory.shared_mailbox.grant",
             {"name": "info", "username": "carl", "kind": "send_as"}),
            ("/shared/info/revoke", {"uid": "carl", "kind": "full_access"}, "directory.shared_mailbox.revoke",
             {"name": "info", "username": "carl", "kind": "full_access"}),
            ("/users/carl/quota/mail", {"limit_mb": 500}, "directory.account.set_mail_quota", {"username": "carl", "limit_mb": 500}),
            ("/users/carl/quota/files", {"quota_mb": 2048}, "directory.account.set_storage_quota", {"username": "carl", "quota_mb": 2048})):
        r = client.post(f"{T}{path}", headers=mail["hd"], json=body)
        assert r.status_code == 202, (path, r.text)
        assert r.json()["approval_mode"] == "auto" and r.json()["state"] == "working", (path, r.json())
        pl = _plan_row(rt, r.json()["id"])
        assert pl.action == action and pl.params == {"deployment": "padm", **params}, path
        assert worker.run_once(rt)
        with rt.session() as db:
            assert db.execute(text("SELECT status FROM jobs WHERE plan_id = :p"), {"p": r.json()["id"]}).scalar() == "succeeded", path
    reqs = client.get(f"{T}/requests", headers=mail["hd"]).json()
    assert {x["summary"] for x in reqs} >= {"Change addresses of carl", "Create shared mailbox hello", "Set file storage of carl"}


def test_deleting_a_shared_mailbox_and_changes_to_an_administrator_wait_for_the_service_provider(rt, client, mail):
    for path, body in (("/shared/info/delete", {}), ("/users/dora/aliases", {"add": ["d@acme.example"]}),
                       ("/users/dora/quota/mail", {"limit_mb": 10}), ("/shared/info/grant", {"uid": "dora", "kind": "full_access"})):
        r = client.post(f"{T}{path}", headers=mail["hd"], json=body)
        assert r.status_code == 202, (path, r.text)
        assert r.json()["approval_mode"] == "msp" and r.json()["state"] == "waiting_msp", (path, r.json())
        assert _plan_row(rt, r.json()["id"]).status == "pending_approval"
    assert not worker.run_once(rt)                                  # nothing runs before the service provider approves


@pytest.mark.parametrize("path, body", [
    ("/users/ou-admin/aliases", {"add": ["x@acme.example"]}),       # the built-in administrator
    ("/users/ou-admin/quota/mail", {"limit_mb": 10}),
    ("/users/nobody/quota/files", {"quota_mb": 10}),                 # not a person
    ("/users/carl/aliases", {"add": ["c.k@acme.example"]}),          # nothing changes
    ("/users/carl/aliases", {"add": ["boss@acme.example"]}),         # a person's address
    ("/users/carl/aliases", {"add": ["x@other.example"]}),           # another domain
    ("/shared", {"name": "carl", "display_name": "Carl"}),           # a person's address
])
def test_refused_changes_plan_nothing(rt, client, mail, path, body):
    r = client.post(f"{T}{path}", headers=mail["hd"], json=body)
    assert r.status_code in (404, 409, 422), r.text
    assert _plans(rt) == 0


def test_without_the_mail_agent_the_portal_is_told_and_nothing_is_planned(rt, client, org, monkeypatch):  # noqa: F811
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {"cfg.ldap_list": {}})
    me = client.get(f"{T}/me", headers=org["hd"]).json()
    assert me["features"]["aliases"] is False and me["features"]["files_quota"] is False
    r = client.get(f"{T}/aliases", headers=org["hd"])
    assert r.status_code == 409 and "not available" in r.json()["detail"]
    assert client.post(f"{T}/users/carl/aliases", headers=org["hd"], json={"add": ["s@acme.example"]}).status_code == 409
    assert _plans(rt) == 0
