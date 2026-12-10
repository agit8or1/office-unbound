"""deployment.forget (owner 2026-12-10 "remove old deployments/unused deployments"): a DESTROYED deployment's records are removed from the console
through plan -> approval -> job -> audit; the audit log keeps every earlier event. Fake provider (test double) for the create and destroy."""
import pytest
from sqlalchemy import text

from ics import audit, worker

from .test_deploy_exec import _active, env, job, submit  # noqa: F401

H = "/api/v1"
pytestmark = pytest.mark.usefixtures("no_vm_floor")


@pytest.fixture()
def actors(mk_user, login):
    """operator creates and destroys (as in test_deploy_exec); deployment.forget is admin-only and high risk (two approvers)."""
    return (login(mk_user("op", "operator")), login(mk_user("ap1", "approver")), login(mk_user("ap2", "approver")),
            login(mk_user("adm", "admin")))


def _destroyed(actors, rt):
    _active(actors[:3], rt)
    o, oh = actors[0]
    dh = o.post(f"{H}/deployments/prod/destroy/preview", headers=oh).json()["plan_hash"]
    r, _ = submit(actors[:3], rt, "deployment.destroy", {"deployment_id": "prod", "confirm": "prod", "plan_hash": dh}, approvals=1)
    jid = actors[2][0].post(f"{H}/plans/{r['plan_id']}/approve", headers=actors[2][1]).json()["job_id"]
    assert worker.run_once(rt)
    assert job(actors[0], jid)["status"] == "succeeded"
    with rt.session() as db:
        return str(db.execute(text("SELECT id FROM deployments WHERE slug = 'prod'")).scalar())


def _forget(actors, rt, params, expect=201):
    (a, ah), (c1, h1), (c2, h2) = actors[3], actors[1], actors[2]
    r = a.post(f"{H}/plans", json={"action": "deployment.forget", "params": params}, headers=ah)
    assert r.status_code == expect, r.text
    if expect != 201:
        return r
    pid = r.json()["plan_id"]
    assert c1.post(f"{H}/plans/{pid}/approve", headers=h1).status_code == 200
    jid = c2.post(f"{H}/plans/{pid}/approve", headers=h2).json()["job_id"]
    assert worker.run_once(rt)
    return r.json(), jid


def _count(rt, table, did):
    with rt.session() as db:
        return db.execute(text(f"SELECT count(*) FROM {table} WHERE deployment_id = :d"), {"d": did}).scalar()


def test_a_destroyed_deployment_is_forgotten_and_the_audit_log_keeps_its_history(client, actors, rt, env):
    did = _destroyed(actors, rt)
    assert _count(rt, "deployment_events", did) > 0 and _count(rt, "deployment_revisions", did) > 0
    with rt.session() as db:
        before = db.execute(text("SELECT count(*) FROM audit_events WHERE resource_id = :d"), {"d": did}).scalar()
        db.execute(text("INSERT INTO guest_bootstrap (bid, deployment_id, vm, vmid, mode, expires_at, secret_enc) "
                        "VALUES ('b-forget-test', :d, 'prod-groupware', 901, 'callback', now(), '\\x00'::bytea)"), {"d": did})
        db.commit()
    pv, jid = _forget(actors, rt, {"deployment_id": "prod", "confirm": "prod"})
    assert job(actors[0], jid)["status"] == "succeeded", job(actors[0], jid)["error"]
    res = job(actors[0], jid)["result"]
    assert res["forgotten"] is True and res["removed"]["events"] > 0 and res["removed"]["bootstrap_secrets_wiped"] == 1
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM deployments WHERE slug = 'prod'")).scalar() == 0
        for t in ("deployment_events", "deployment_revisions", "deployment_resources", "deployment_secrets", "job_steps"):
            assert _count(rt, t, did) == 0, t
        b = db.execute(text("SELECT state, secret_enc, secret_deleted_at FROM guest_bootstrap WHERE bid = 'b-forget-test'")).one()
        assert b.secret_enc is None and b.secret_deleted_at is not None and b.state == "revoked"   # kept as a record, credential wiped
        rows = db.execute(text("SELECT action, details FROM audit_events WHERE resource_id = :d ORDER BY seq"), {"d": did}).all()
        assert len(rows) == before + 1                                   # nothing earlier was removed from the audit log
        assert "deployment.destroyed" in [r.action for r in rows]
        last = rows[-1]
        assert last.action == "deployment.forgotten" and last.details["slug"] == "prod" and last.details["removed"]["events"] > 0
        assert not audit.verify_chain(db)["problems"]                  # the chain still verifies
    # the deployment no longer appears in the list or the history
    o, oh = actors[0]
    assert "prod" not in [d["slug"] for d in o.get(f"{H}/deployments", headers=oh).json()]


def test_refused_unless_destroyed_and_fully_removed(client, actors, rt, env):
    _active(actors[:3], rt)
    r = _forget(actors, rt, {"deployment_id": "prod", "confirm": "prod"}, expect=409)
    assert "not destroyed" in r.text
    _forget(actors, rt, {"deployment_id": "ghost", "confirm": "ghost"}, expect=404)


def test_refused_while_a_resource_or_a_vm_is_left(client, actors, rt, env):
    did = _destroyed(actors, rt)
    with rt.session() as db:
        db.execute(text("UPDATE deployment_resources SET state = 'failed' WHERE deployment_id = :d AND logical_name = "
                        "(SELECT min(logical_name) FROM deployment_resources WHERE deployment_id = :d)"), {"d": did})
        db.commit()
    r = _forget(actors, rt, {"deployment_id": "prod", "confirm": "prod"}, expect=409)
    assert "not removed" in r.text
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM deployments WHERE slug = 'prod'")).scalar() == 1
        db.execute(text("UPDATE deployment_resources SET state = 'removed' WHERE deployment_id = :d"), {"d": did})
        db.commit()


def test_refused_while_the_inventory_still_shows_a_vm_tagged_with_the_slug(client, actors, rt, env):
    """Regression (found live 2026-12-10): the inventory tags VMs with the deployment SLUG; the guard compared the id and never matched."""
    _destroyed(actors, rt)
    with rt.session() as db:
        ep = db.execute(text("SELECT id FROM endpoints LIMIT 1")).scalar()
        if ep is None:
            ep = db.execute(text("INSERT INTO endpoints (name, type, base_url, token_id, token_secret_enc, fingerprint_sha256) VALUES "
                                 "('pve-test', 'proxmox', 'https://pve.test:8006', 'u@pve!t', :s, :f) RETURNING id"), {"s": b"x", "f": "cd" * 32}).scalar()
        db.execute(text("INSERT INTO infra_guests (endpoint_id, vmid, kind, node, name, status, ou_deployment_id, observed_at) "
                        "VALUES (:e, 999, 'vm', 'pve06', 'prod-files', 'running', 'prod', now())"), {"e": ep})
        db.commit()
    r = _forget(actors, rt, {"deployment_id": "prod", "confirm": "prod"}, expect=409)
    assert "latest inventory still shows its VMs" in r.text and "prod-files (999)" in r.text


def test_needs_the_name_typed_and_an_administrator(client, actors, rt, env):
    _destroyed(actors, rt)
    _forget(actors, rt, {"deployment_id": "prod", "confirm": "other"}, expect=422)
    o, oh = actors[0]                                                    # an operator may destroy, but not erase the records
    r = o.post(f"{H}/plans", json={"action": "deployment.forget", "params": {"deployment_id": "prod", "confirm": "prod"}}, headers=oh)
    assert r.status_code == 403, r.text
