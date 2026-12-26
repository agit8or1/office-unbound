"""deployment.rollback (roadmap P5.1): restore the applied change's pre-change VM snapshots, VM by VM, through plan -> approval -> job ->
audit. Fake provider for the flow and the refusals; the Proxmox SIMULATOR (a test double, not evidence about a real cluster) for the
provider calls of the happy path."""
import json
import time
import uuid

import pytest
from sqlalchemy import text

from ics import audit, worker
from ics.deploy import ops
from ics.deploy.ports import ExecEnv
from ics.providers.base import ProviderError

from .infra_fixtures import mutations, sim  # noqa: F401
from . import phpsec_reports
from .test_deploy_exec import FakeChecks, _active, _php_check, _uuid_nodes, cprev, env, job, seed_inventory, submit  # noqa: F401

H = "/api/v1"
pytestmark = pytest.mark.usefixtures("no_vm_floor")


@pytest.fixture()
def actors(mk_user, login):
    """deployment.rollback is admin-only: an admin requests, two approvers decide (high risk)."""
    return login(mk_user("adm", "admin")), login(mk_user("ap1", "approver")), login(mk_user("ap2", "approver"))


def _arm(prov):
    """The fake provider keeps snapshot names per VM and supports list_snapshots / rollback."""
    prov.snaps = {}
    orig = prov.snapshot

    def snap(ref, name):
        prov.snaps.setdefault(ref.vmid, []).append(name)
        return orig(ref, name)

    def lst(ref):
        prov.calls.append(("list_snapshots", ref.vmid))
        return [{"name": n, "snaptime": 0} for n in prov.snaps.get(ref.vmid, [])]

    def rollback(ref, name):
        prov._rec("rollback", prov.vms[ref.vmid]["name"], name)
        assert name in prov.snaps.get(ref.vmid, []), name
        prov.vms[ref.vmid]["status"] = "stopped"
        return prov._task("rollback", ref.vmid, ref.node)
    prov.snapshot, prov.list_snapshots, prov.rollback = snap, lst, rollback


def _window(rt) -> str:
    with rt.session() as db:
        wid = str(db.execute(text("INSERT INTO maintenance_windows (name, starts_at, ends_at, independently_approved) VALUES "
                                  "('mw', now() - interval '1 minute', now() + interval '1 hour', true) RETURNING id")).scalar())
        db.commit()
    return wid


def _change(actors, rt, users: int) -> dict:
    pv = cprev(actors[0], {"users": users})
    params = {"deployment_id": "prod", "changes": {"users": users}, "plan_hash": pv["plan"]["plan_hash"], "maintenance": "window",
              "maintenance_window_id": _window(rt)}
    r, jid = submit(actors, rt, "deployment.change", params, approvals=1)
    assert job(actors[0], jid)["status"] == "succeeded", job(actors[0], jid)
    return pv


def _changed(actors, rt, env):
    _arm(env.provider)
    _active(actors, rt, users=30)
    _change(actors, rt, 40)


def preview(actors) -> dict:
    r = actors[0][0].get(f"{H}/deployments/prod/rollback/preview")
    assert r.status_code == 200, r.text
    return r.json()


def _params(pv: dict, **kw) -> dict:
    return {"deployment_id": "prod", "target_revision": pv["target_revision"], "plan_hash": pv["plan_hash"], **kw}


def _dep(actors) -> dict:
    return actors[0][0].get(f"{H}/deployments/prod").json()


# ---- happy path -----------------------------------------------------------------------------------------------------------------

def test_preview_then_rollback_restores_every_vm_in_order_and_records_the_revision(client, actors, rt, env):
    _changed(actors, rt, env)
    prov = env.provider
    recorded = {prov.vms[v]["name"]: [n for n in prov.snaps[v] if n.startswith("ou-pre-change-")] for v in prov.snaps}
    pv = preview(actors)
    assert pv["eligible"] and pv["reason"] is None and pv["current_revision"] == 2 and pv["target_revision"] == 1, pv
    assert [v["name"] for v in pv["vms"]] == ["acme-prod-files", "acme-prod-groupware", "acme-prod-id"] == pv["order"]
    for v in pv["vms"]:
        assert [v["restore_snapshot"]] == recorded[v["name"]] and v["downtime_seconds"] > 0 and v["safety_snapshot"].startswith("ou-pre-rollback-")
    assert pv["downtime_seconds"] == sum(v["downtime_seconds"] for v in pv["vms"]) and "lost" in pv["data_loss"]
    with rt.session() as db:   # the preview writes nothing
        assert db.execute(text("SELECT count(*) FROM plans WHERE action = 'deployment.rollback'")).scalar() == 0
    prov.calls.clear()
    r, jid = submit(actors, rt, "deployment.rollback", _params(pv))
    j = job(actors[0], jid)
    assert r["risk"] == "high" and j["status"] == "succeeded", j
    # per VM: safety snapshot, then rollback to the recorded snapshot, then start (it was running); one VM after the other
    seq = [(c[0], c[1], c[2] if len(c) > 2 else None) for c in prov.calls if c[0] in ("snapshot", "rollback", "power")]
    names = [v["name"] for v in pv["vms"]]
    want = []
    for n in names:
        want += [("snapshot", n, "safety"), ("rollback", n, recorded[n][0]), ("power", n, "start")]
    got = [(op, n, "safety" if op == "snapshot" and a.startswith("ou-pre-rollback-") else a) for op, n, a in seq]
    assert got == want, got
    assert all(prov.vms[v]["status"] == "running" for v in prov.vms)
    assert [c[0] for c in prov.calls].index("list_snapshots") < [c[0] for c in prov.calls].index("snapshot")   # live check before any change
    # the deployment is on revision 1 again: revision rows, desired spec, resources, event, audit
    d = _dep(actors)
    assert d["current_revision"] == 1 and d["status"] == "active" and d["desired_spec"]["users"] == 30
    assert [(x["revision"], x["status"]) for x in d["revisions"]] == [(1, "applied"), (2, "superseded")]
    res = {x["logical_name"]: x for x in actors[0][0].get(f"{H}/deployments/prod/resources").json() if x["kind"] == "vm"}
    assert all(x["state"] == "present" for x in res.values())
    ev = actors[0][0].get(f"{H}/deployments/prod/events").json()
    rb = next(e for e in ev if e["kind"] == "rolled_back")
    assert rb["details"]["from_revision"] == 2 and rb["details"]["to_revision"] == 1 and set(rb["details"]["safety_snapshots"]) == set(names)
    with rt.session() as db:
        a = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.rolled_back' ORDER BY id DESC LIMIT 1")).scalar()
        steps = db.execute(text("SELECT step_key FROM job_steps WHERE job_id = :j ORDER BY seq"), {"j": jid}).scalars().all()
    assert a["vms"] == {n: recorded[n][0] for n in names} and a["target_revision"] == 1 and a["plan_hash"] == pv["plan_hash"]
    assert steps[:3] == ["rollback.safety:acme-prod-files", "rollback.restore:acme-prod-files", "rollback.agent:acme-prod-files"]
    assert any(s.startswith("health.verify:acme-prod-files:") and s.endswith(":rollback") for s in steps)
    # nothing more to roll back to (revision 1 is the first one)
    pv2 = preview(actors)
    assert not pv2["eligible"] and "first" in pv2["reason"]
    # re-applying the rolled-back change runs every step again: nothing is carried over from the job the rollback undid
    prov.calls.clear()
    _change(actors, rt, 40)
    assert sorted(c[1] for c in prov.calls if c[0] == "snapshot") == names
    assert _dep(actors)["current_revision"] == 2


def test_happy_path_against_the_proxmox_simulator(client, actors, rt, env, sim):  # noqa: F811
    """The rollback job's provider calls go through the real Proxmox provider to the simulator: safety snapshot, rollback endpoint, start."""
    _changed(actors, rt, env)
    pv = preview(actors)
    s = sim.sim
    s.vms.pop(100, None)    # the simulator's unrelated default guest uses a vmid the fake provider handed out
    with rt.session() as db:
        refs = {r.logical_name: r.provider_ref for r in db.execute(text("SELECT logical_name, provider_ref FROM deployment_resources r JOIN deployments d "
                                                                        "ON d.id = r.deployment_id WHERE d.slug = 'prod' AND r.kind = 'vm'"))}
    for v in pv["vms"]:
        ref = refs[v["name"]]
        s.add_vm(int(ref["vmid"]), ref["node"], v["name"], status="running", tags="ou-managed;ou-deployment-prod", pool="ou-lab", cores=4)
        s.vms[int(ref["vmid"])]["snapshots"][v["restore_snapshot"]] = {**s.vms[int(ref["vmid"])]["cfg"], "cores": 2}
    ops.set_env_factory(lambda r, d: ExecEnv(provider=mutations(sim), agent=env.agent, checks=FakeChecks(), sleep=time.sleep, clock=time.monotonic,
                                             poll_interval=0.05, task_timeout=30, max_attempts=1, retry_delay=0))   # built inside the job
    r, jid = submit(actors, rt, "deployment.rollback", _params(pv))
    j = job(actors[0], jid)
    assert j["status"] == "succeeded", j
    for v in pv["vms"]:
        g = s.vms[int(refs[v["name"]]["vmid"])]
        assert g["cfg"]["cores"] == 2 and g["status"] == "running", g          # restored config, started again
        safety = [n for n in g["snapshots"] if n.startswith("ou-pre-rollback-")]
        assert len(safety) == 1 and g["snapshots"][safety[0]]["cores"] == 4    # the state before the rollback is kept
    assert _dep(actors)["current_revision"] == 1


# ---- refusals ---------------------------------------------------------------------------------------------------------------------

def test_refusals_first_revision_wrong_target_stale_hash_and_role(client, actors, rt, env, mk_user, login):
    _arm(env.provider)
    _active(actors, rt, users=30)
    pv = preview(actors)
    assert not pv["eligible"] and "first" in pv["reason"]
    r = submit(actors, rt, "deployment.rollback", {"deployment_id": "prod", "target_revision": 1, "plan_hash": "0" * 64}, expect=409)
    assert "first" in r.text
    _change(actors, rt, 40)
    pv = preview(actors)
    assert pv["eligible"]
    assert "only revision 1" in submit(actors, rt, "deployment.rollback", _params(pv, target_revision=2), expect=409).text
    assert "preview again" in submit(actors, rt, "deployment.rollback", _params(pv, plan_hash="1" * 64), expect=409).text
    submit(actors, rt, "deployment.rollback", {"deployment_id": "ghost", "target_revision": 1, "plan_hash": "1" * 64}, expect=404)
    submit(actors, rt, "deployment.rollback", {**_params(pv), "extra": 1}, expect=422)
    op = login(mk_user("op", "operator"))
    assert op[0].post(f"{H}/plans", json={"action": "deployment.rollback", "params": _params(pv)}, headers=op[1]).status_code == 403
    assert op[0].get(f"{H}/deployments/prod/rollback/preview").json()["eligible"]          # the preview is a read (viewer and up)
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plans WHERE action = 'deployment.rollback'")).scalar() == 0


def test_refused_while_another_job_holds_the_lease_or_a_rollout_is_unfinished(client, actors, rt, env):
    _changed(actors, rt, env)
    pv = preview(actors)
    with rt.session() as db:
        did = db.execute(text("SELECT id FROM deployments WHERE slug = 'prod'")).scalar()
        db.execute(text("INSERT INTO deployment_locks (deployment_id, job_id, lease_expires_at) VALUES (:d, :j, now() + interval '5 minutes')"),
                   {"d": did, "j": str(uuid.uuid4())})
        db.commit()
    assert not preview(actors)["eligible"] and "lease" in preview(actors)["reason"]
    assert "lease" in submit(actors, rt, "deployment.rollback", _params(pv), expect=409).text
    with rt.session() as db:
        db.execute(text("DELETE FROM deployment_locks"))
        rid = db.execute(text("INSERT INTO rollouts (name, status, changes, risk, soak_seconds, health_timeout_seconds, max_parallel, current_ring) "
                              "VALUES ('agent update', 'halted', '{}'::jsonb, 'normal', 0, 600, 1, 0) RETURNING id")).scalar()
        db.execute(text("INSERT INTO rollout_targets (rollout_id, deployment_id, slug, ring, diff_hash, status) VALUES (:r, :d, 'prod', 0, :h, 'failed')"),
                   {"r": rid, "d": did, "h": "a" * 64})
        db.commit()
    assert "rollout" in submit(actors, rt, "deployment.rollback", _params(pv), expect=409).text
    with rt.session() as db:
        db.execute(text("UPDATE rollouts SET status = 'aborted'"))
        db.commit()
    r, jid = submit(actors, rt, "deployment.rollback", _params(pv))
    assert job(actors[0], jid)["status"] == "succeeded"


def test_refused_when_a_snapshot_is_missing_or_was_pruned(client, actors, rt, env):
    _changed(actors, rt, env)
    pv = preview(actors)
    files = next(v for v in pv["vms"] if v["name"] == "acme-prod-files")
    with rt.session() as db:   # deployment.snapshots.prune deleted it (its audit names it)
        did = str(db.execute(text("SELECT id FROM deployments WHERE slug = 'prod'")).scalar())
        audit.append(db, "deployment.snapshots.pruned", actor_name="worker", resource="deployment", resource_id=did,
                     details={"slug": "prod", "deleted": [f"acme-prod-files/{files['restore_snapshot']}"], "failed": [], "kept": 0})
        db.commit()
    p2 = preview(actors)
    assert not p2["eligible"] and "acme-prod-files" in p2["reason"] and "prune" in p2["reason"]
    assert "no usable pre-change snapshot" in submit(actors, rt, "deployment.rollback", _params(pv), expect=409).text
    with rt.session() as db:   # the change never took one (a VM without a snapshot step)
        db.execute(text("UPDATE job_steps SET result = '{}'::jsonb WHERE step_key = 'vm.snapshot:acme-prod-id' AND revision = 2"))
        db.commit()
    assert "acme-prod-id (the change took no pre-change snapshot of it)" in preview(actors)["reason"]


def test_a_snapshot_deleted_on_proxmox_after_approval_fails_the_job_before_any_change(client, actors, rt, env):
    _changed(actors, rt, env)
    prov = env.provider
    pv = preview(actors)
    r, jid = submit(actors, rt, "deployment.rollback", _params(pv), run=False)
    gone = next(v for v in pv["vms"] if v["name"] == "acme-prod-groupware")
    prov.snaps[gone["vmid"]].remove(gone["restore_snapshot"])       # deleted by hand in Proxmox
    prov.calls.clear()
    worker.run_once(rt)
    j = job(actors[0], jid)
    assert j["status"] == "failed" and "no longer exists" in j["error"]["message"] and "acme-prod-groupware" in j["error"]["message"]
    assert not [c for c in prov.calls if c[0] in ("snapshot", "rollback", "power")]
    assert _dep(actors)["current_revision"] == 2


def test_refused_when_the_change_created_a_vm(client, actors, rt, env):
    _arm(env.provider)
    _active(actors, rt, profile="medium", users=100, optional={"office": False})
    pv = cprev(actors[0], {"optional": {"office": True}})
    assert {"kind": "vm", "name": "acme-prod-office"} in pv["diff"]["added"]
    params = {"deployment_id": "prod", "changes": {"optional": {"office": True}}, "plan_hash": pv["plan"]["plan_hash"]}
    if pv["diff"]["requires_maintenance"]:
        params.update(maintenance="window", maintenance_window_id=_window(rt))
    r, jid = submit(actors, rt, "deployment.change", params, approvals=1 if pv["diff"]["risk"] != "high" else 2)
    assert job(actors[0], jid)["status"] == "succeeded", job(actors[0], jid)
    p = preview(actors)
    assert not p["eligible"] and "created acme-prod-office" in p["reason"] and "cannot un-create" in p["reason"]


# ---- failure stops ----------------------------------------------------------------------------------------------------------------

def test_a_failed_vm_stops_the_rollback_and_later_vms_are_not_touched(client, actors, rt, env):
    _changed(actors, rt, env)
    prov = env.provider
    pv = preview(actors)
    ok_rollback = prov.rollback

    def failing(ref, name):
        if prov.vms[ref.vmid]["name"] == "acme-prod-groupware":
            raise ProviderError("invalid_request", "snapshot rollback refused (VM is locked)")
        return ok_rollback(ref, name)
    prov.rollback = failing
    prov.calls.clear()
    r, jid = submit(actors, rt, "deployment.rollback", _params(pv))
    j = job(actors[0], jid)
    assert j["status"] == "failed" and "locked" in j["error"]["message"], j
    touched = {c[1] for c in prov.calls if c[0] in ("snapshot", "rollback", "power")}
    assert touched == {"acme-prod-files", "acme-prod-groupware"}                      # acme-prod-id is never touched
    assert [c[1] for c in prov.calls if c[0] == "rollback"] == ["acme-prod-files"]
    d = _dep(actors)
    assert d["current_revision"] == 2 and d["status"] == "active" and d["desired_spec"]["users"] == 40
    ev = next(e for e in actors[0][0].get(f"{H}/deployments/prod/events").json() if e["kind"] == "rollback_failed")
    assert ev["details"]["restored"] == ["acme-prod-files"] and set(ev["details"]["safety_snapshots"]) == {"acme-prod-files", "acme-prod-groupware"}
    with rt.session() as db:
        a = db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.rollback_failed' ORDER BY id DESC LIMIT 1")).scalar()
        assert a["restored"] == ["acme-prod-files"] and "locked" in a["error"]
        assert db.execute(text("SELECT count(*) FROM audit_events WHERE action = 'deployment.rolled_back'")).scalar() == 0
    # fixed: the same plan re-submitted continues with the VM that failed (the finished VM is carried over, not rolled back twice)
    prov.rollback = ok_rollback
    prov.calls.clear()
    assert preview(actors)["plan_hash"] == pv["plan_hash"]
    r, jid2 = submit(actors, rt, "deployment.rollback", _params(pv))
    assert job(actors[0], jid2)["status"] == "succeeded", job(actors[0], jid2)
    assert [c[1] for c in prov.calls if c[0] == "rollback"] == ["acme-prod-groupware", "acme-prod-id"]
    assert _dep(actors)["current_revision"] == 1


# ---- tenancy ------------------------------------------------------------------------------------------------------------------------

def test_scope_the_preview_and_the_plan_resolve_to_the_deployments_customer(client, actors, rt, env, mk_user, login):
    from ics.tenancy import resolve
    from .test_vault_m import mk_customer
    _changed(actors, rt, env)
    pv = preview(actors)
    cid = mk_customer(rt, "Rollback Tenant", msp_owned=True, mode="auto")
    stranger = login(mk_user("adm-none", "admin"))
    with rt.session() as db:
        slug = db.execute(text("SELECT slug FROM customers WHERE id = :c"), {"c": cid}).scalar()
        db.execute(text("UPDATE deployments SET customer_id = :s WHERE slug = 'prod'"), {"s": slug})
        db.execute(text("UPDATE users SET all_customers = false WHERE username = 'adm-none'"))
        db.commit()
        assert [k for _, k, _ in resolve.references(db, "deployment.rollback", _params(pv))] == ["deployment"]
        assert resolve.derive(db, "deployment.rollback", _params(pv)) == cid          # the plan belongs to the deployment's customer
    assert stranger[0].get(f"{H}/deployments/prod/rollback/preview").status_code == 404
    r = stranger[0].post(f"{H}/plans", json={"action": "deployment.rollback", "params": _params(pv)}, headers=stranger[1])
    assert r.status_code == 404 and "prod" not in r.text
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM plans WHERE action = 'deployment.rollback'")).scalar() == 0


def test_a_vm_whose_only_change_was_the_agent_update_is_kept_not_a_blocker(client, actors, rt, env):
    # live 2026-12-03: an agent-only update takes no pre-change snapshot (northstar-demo meet/phone), which blocked the whole rollback
    from ics.deploy.rollback import _agent_only
    d = {"steps": [{"key": "agent.update:a", "target": "a"}, {"key": "vm.snapshot:b", "target": "b"}, {"key": "comp.upgrade:b:x", "target": "b"}]}
    assert _agent_only(d, "a") and not _agent_only(d, "b") and not _agent_only(d, "c")
    _changed(actors, rt, env)
    with rt.session() as db:   # acme-prod-id: only its agent was updated and no snapshot was taken
        did = str(db.execute(text("SELECT id FROM deployments WHERE slug = 'prod'")).scalar())
        diff = db.execute(text("SELECT diff FROM deployment_revisions WHERE deployment_id = :d AND revision = 2"), {"d": did}).scalar()
        diff["steps"] = [s for s in diff["steps"] if s.get("target") != "acme-prod-id"] + \
            [{"key": "agent.update:acme-prod-id", "target": "acme-prod-id", "kind": "agent_update", "op": "update", "params": {}}]
        db.execute(text("UPDATE deployment_revisions SET diff = CAST(:x AS jsonb) WHERE deployment_id = :d AND revision = 2"),
                   {"x": json.dumps(diff), "d": did})
        db.execute(text("UPDATE job_steps SET result = '{}'::jsonb WHERE step_key = 'vm.snapshot:acme-prod-id' AND revision = 2"))
        db.commit()
    pv = preview(actors)
    assert pv["eligible"], pv
    assert pv["kept_agent_only"] == ["acme-prod-id"] and "acme-prod-id" not in [v["name"] for v in pv["vms"]] and pv["vms"]


def test_a_rollback_that_restores_vulnerable_php_keeps_service_and_flags_it(client, actors, rt, env):
    """Owner brief 2026-12-22: a restored snapshot may carry PHP below the security floor. The rollback restores availability (it does not
    fail), and the result is recorded and alerted: the node's php_security check is RED until the next upgrade applies the fix."""
    _uuid_nodes(env)
    _changed(actors, rt, env)
    pv = preview(actors)
    assert pv["eligible"], pv
    gw = next(v for v in pv["vms"] if "groupware" in v["name"])
    assert gw["security"] == ["groupware"]
    env.agent.php_report = lambda: phpsec_reports.report(phpsec_reports.OLD, phpsec_reports.FLOOR)
    _, jid = submit(actors, rt, "deployment.rollback", _params(pv))
    assert job(actors[0], jid)["status"] == "succeeded"
    with rt.session() as db:
        st = db.execute(text("SELECT status, result FROM job_steps WHERE job_id = :j AND step_key = :k"),
                        {"j": jid, "k": f"security.record:{gw['name']}:groupware:rollback"}).first()
    assert st.status == "succeeded" and st.result["status"] == "red" and st.result["remediation_required"] is True
    assert _php_check(rt).state == "critical"
