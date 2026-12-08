"""The organisation's own groups from an ICS-created deployment's portal (roadmap P4.2): list, create, rename or describe, members, the
group's mail address and who may write to it, delete. Each change is the deployment's own directory.group.* action through
tenant_admin/deployment.submit(): routine changes are approved by the organisation, deleting a group waits for the service provider.
System groups (app access, administrator rights) are never shown or changed here, and the built-in administrator is never offered."""
import copy
import os
import sys

import pytest
from sqlalchemy import text

from ics import gateway, worker
from ics.deploy import accounts, appaccess

from .test_tenant_admin_deployment_mail import STATE
from .test_tenant_admin_deployment_people import org  # noqa: F401  - the fixture
from .test_tenant_admin_deployment_people import T, _plan_row

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfgspec as c  # noqa: E402

LIST = {"suffix": "dc=acme,dc=example", "truncated": False,
        "people": [{"uid": "ou-admin", "display_name": "Administrator", "groups": ["org-admin"]},
                   {"uid": "carl", "display_name": "Carl", "groups": ["Sales", "mail-users"]},
                   {"uid": "dora", "display_name": "Dora", "groups": ["mail-users", "org-admin"]}],
        "groups": [{"cn": "Sales", "members": ["carl", "ou-admin"], "description": "Sales team"},
                   {"cn": "mail-users", "members": ["carl", "dora", "ou-admin"]},
                   {"cn": "org-admin", "members": ["dora", "ou-admin"]}]}


@pytest.fixture()
def grp(org, monkeypatch):  # noqa: F811
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {k: {"enabled": True} for k in c.CFG_RUNBOOKS})
    monkeypatch.setattr(appaccess, "admin_password", lambda rt_, db, d: "A" * 24)
    state = copy.deepcopy(STATE)

    def execute(rt_, node, rb, params, deadline=0):
        org["calls"].append((node, rb, params))
        res = (LIST if rb == "cfg.ldap_list" else state if rb == "cfg.gw_mbx_state" else
               {"lists": len(params.get("lists") or {}), "internal": len(params.get("internal") or []), "changed": True} if rb == "cfg.gw_group_mail"
               else {"cn": params.get("cn"), "created": True, "updated": True, "deleted": True, "ok": True})
        return {"status": "ok", "result": {"result": res}}
    monkeypatch.setattr(gateway.agentcall, "execute", execute)
    return org


def _plans(rt):
    with rt.session() as db:
        return db.execute(text("SELECT count(*) FROM plans")).scalar()


def test_me_offers_groups_and_the_list_leaves_out_system_groups_and_the_built_in_administrator(client, grp):
    assert client.get(f"{T}/me", headers=grp["hd"]).json()["features"]["groups"] is True
    v = client.get(f"{T}/directory-groups", headers=grp["hd"]).json()
    assert [g["name"] for g in v["groups"]] == ["Sales"]
    assert v["groups"][0]["members"] == ["carl"] and v["groups"][0]["description"] == "Sales team" and v["groups"][0]["mail"] is None
    assert [p["uid"] for p in v["people"]] == ["carl", "dora"]
    assert v["mail"] is True and v["mail_senders"] is True and v["mail_members"] is True and v["domain"] == "acme.example"


def test_routine_group_changes_are_approved_by_the_organisation_and_run(rt, client, grp):
    for path, body, action, params in (
            ("/directory-groups", {"name": "Support", "description": "Help desk"}, "directory.group.create",
             {"name": "Support", "description": "Help desk"}),
            ("/directory-groups/Sales/update", {"new_name": "Sales2", "description": None}, "directory.group.update",
             {"name": "Sales", "new_name": "Sales2", "description": None}),
            ("/directory-groups/Sales/members", {"add": ["dora"], "remove": ["carl"]}, "directory.group.set_members",
             {"name": "Sales", "add": ["dora"], "remove": ["carl"]}),
            ("/directory-groups/Sales/mail", {"address": "sales", "senders": "anyone"}, "directory.group.set_mail",
             {"name": "Sales", "address": "sales", "senders": "anyone"}),
            ("/directory-groups/Sales/mail", {"address": "sales", "senders": "members"}, "directory.group.set_mail",
             {"name": "Sales", "address": "sales", "senders": "members"})):
        r = client.post(f"{T}{path}", headers=grp["hd"], json=body)
        assert r.status_code == 202, (path, r.text)
        assert r.json()["approval_mode"] == "auto" and r.json()["state"] == "working", (path, r.json())
        pl = _plan_row(rt, r.json()["id"])
        assert pl.action == action and {k: pl.params.get(k) for k in params} == params and pl.params["deployment"] == "padm", path
        assert worker.run_once(rt)
        with rt.session() as db:
            assert db.execute(text("SELECT status FROM jobs WHERE plan_id = :p"), {"p": r.json()["id"]}).scalar() == "succeeded", path
    reqs = {x["summary"] for x in client.get(f"{T}/requests", headers=grp["hd"]).json()}
    assert reqs >= {"Create group Support", "Change group Sales to Sales2", "Change members of group Sales", "Set the address of group Sales"}


def test_the_first_portal_change_never_holds_the_audit_lock_while_an_agent_is_called(rt, client, grp, monkeypatch):
    """The first change creates the deployment's portal principal (an audit event: the global audit lock until commit). The group precheck
    then calls the agent, whose own audit event is written from another session: with the lock still held the console stalled (demo,
    2026-12-08). The fake agent checks from a separate session that the audit lock is free."""
    from ics import audit
    free = []
    inner = gateway.agentcall.execute

    def execute(rt_, node, rb, params, deadline=0):
        with rt.session() as other:
            free.append(other.execute(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": audit._LOCK_ID}).scalar())
            other.rollback()
        return inner(rt_, node, rb, params, deadline)
    monkeypatch.setattr(gateway.agentcall, "execute", execute)
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM users WHERE username LIKE 'tenant-dep-%'")).scalar() == 0   # really the first change
    r = client.post(f"{T}/directory-groups", headers=grp["hd"], json={"name": "Support", "description": "Help desk"})
    assert r.status_code == 202, r.text
    assert free and all(free), free


def test_deleting_a_group_waits_for_the_service_provider(rt, client, grp):
    r = client.post(f"{T}/directory-groups/Sales/delete", headers=grp["hd"], json={"reason": "not needed"})
    assert r.status_code == 202 and r.json()["approval_mode"] == "msp" and r.json()["state"] == "waiting_msp", r.text
    assert _plan_row(rt, r.json()["id"]).status == "pending_approval"
    assert not worker.run_once(rt)


@pytest.mark.parametrize("path, body", [
    ("/directory-groups", {"name": "org-admin"}),                                   # a system group
    ("/directory-groups", {"name": "mail-users"}),
    ("/directory-groups", {"name": "Sales"}),                                       # exists already
    ("/directory-groups", {"name": "bad name"}),
    ("/directory-groups/org-admin/members", {"add": ["carl"]}),                     # administrator rights stay with the service provider
    ("/directory-groups/Sales/members", {"add": ["ou-admin"]}),                     # the built-in administrator
    ("/directory-groups/Sales/members", {"remove": ["ou-admin"]}),
    ("/directory-groups/Nope/members", {"add": ["carl"]}),                          # no such group
    ("/directory-groups/Sales/mail", {"address": "carl"}),                          # a person's address
    ("/directory-groups/Sales/mail", {"address": "postmaster"}),                    # reserved
    ("/directory-groups/Sales/mail", {"address": "sales", "senders": "everyone"}),  # not a choice
    ("/directory-groups/mail-users/delete", {}),
])
def test_refused_group_changes_plan_nothing(rt, client, grp, path, body):
    r = client.post(f"{T}{path}", headers=grp["hd"], json=body)
    assert r.status_code in (404, 409, 422), r.text
    assert _plans(rt) == 0


def test_without_the_group_agent_the_portal_is_told_and_nothing_is_planned(rt, client, org, monkeypatch):  # noqa: F811
    monkeypatch.setattr(accounts, "node_caps", lambda db, node: {"cfg.ldap_list": {}})
    assert client.get(f"{T}/me", headers=org["hd"]).json()["features"]["groups"] is False
    r = client.get(f"{T}/directory-groups", headers=org["hd"])
    assert r.status_code == 409 and "not available" in r.json()["detail"]
    assert client.post(f"{T}/directory-groups", headers=org["hd"], json={"name": "Support"}).status_code in (409, 422)
    assert _plans(rt) == 0
