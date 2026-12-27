"""Patch rings and staged rollouts (roadmap P5.1) on a real DB with the fake provider/agent of test_deploy_exec: ring assignment, rollout
preview -> rollout.create -> approval -> job, the controller starting ring 0, health verification, soak, the next ring, automatic halt on a
failed health check, pause / resume / abort, the explicit-approval fallback when a re-planned change differs, refusals and single-admin mode."""
import dataclasses

import pytest
from sqlalchemy import text

from ics import rollouts, worker

from .test_deploy_exec import H, create, env, job, seed_inventory  # noqa: F401  (env is a fixture)

OFFICE_OFF = {"profile": "medium", "users": 100, "optional": {"office": False}}
ADD_OFFICE = {"optional": {"office": True}}


@pytest.fixture()
def people(mk_user, login):
    op = login(mk_user("op", "operator"))
    a1, a2 = login(mk_user("ap1", "approver")), login(mk_user("ap2", "approver"))
    adm = login(mk_user("boss", "admin"))
    return {"op": op, "a1": a1, "a2": a2, "adm": adm}


def _two(people, rt):
    """Two active deployments without the office VM: prod (moved to the canary ring) and prod2 (broad ring, the default)."""
    seed_inventory(rt)
    actors = (people["op"], people["a1"], people["a2"])
    for slug in ("prod", "prod2"):
        _, _, jid = create(actors, rt, deployment_id=slug, **OFFICE_OFF)
        assert job(people["op"], jid)["status"] == "succeeded"
    r = plan(people["op"], "patch_ring.set", {"deployment_id": "prod", "ring": 0})
    assert r["status"] == "approved" and r["risk"] == "low"                 # ring assignment: low risk, auto-approved, still a job + audit
    assert worker.run_once(rt)
    rings = {d["slug"]: d["patch_ring"] for d in people["op"][0].get(f"{H}/patch-rings").json()["deployments"]}
    assert rings == {"prod": 0, "prod2": 2}


def plan(who, action, params, expect=201):
    c, h = who
    r = c.post(f"{H}/plans", json={"action": action, "params": params}, headers=h)
    assert r.status_code == expect, r.text
    return r.json()


def approve(who, pid, expect=200):
    c, h = who
    r = c.post(f"{H}/plans/{pid}/approve", headers=h)
    assert r.status_code == expect, r.text
    return r.json()


def preview(who, changes=ADD_OFFICE, **kw):
    c, h = who
    r = c.post(f"{H}/rollouts/preview", json={"changes": changes, **kw}, headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def start_rollout(people, rt, **kw):
    pv = preview(people["adm"])
    params = {"name": "office for everyone", **pv["params"], "soak_minutes": 1, **kw}
    params.pop("maintenance") if params.get("maintenance") is None else None
    c = plan(people["adm"], "rollout.create", params)
    assert c["status"] == "pending_approval" and c["risk"] == "normal" and c["rollout"]["rings"] == [0, 2]
    d = approve(people["a1"], c["plan_id"])
    assert worker.run_once(rt)
    assert job(people["op"], d["job_id"])["status"] == "succeeded"
    with rt.session() as db:
        return str(db.execute(text("SELECT id FROM rollouts WHERE plan_id = :p"), {"p": c["plan_id"]}).scalar()), c


def tick(rt):
    rollouts.tick(rt, force=True)


def ro(people, rid):
    r = people["op"][0].get(f"{H}/rollouts/{rid}")
    assert r.status_code == 200, r.text
    return r.json()


def tgt(people, rid, slug):
    return next(t for t in ro(people, rid)["targets"] if t["slug"] == slug)


def checks_ok(rt, slug, state="ok"):
    with rt.session() as db:
        n = db.execute(text("UPDATE checks SET state = :s, last_run_at = now() + interval '1 second' WHERE deployment_id = "
                            "(SELECT id FROM deployments WHERE slug = :d)"), {"s": state, "d": slug}).rowcount
        db.commit()
    assert n > 0


def end_soak(rt, rid):
    with rt.session() as db:
        db.execute(text("UPDATE rollouts SET ring_soak_until = now() - interval '1 second' WHERE id = :i"), {"i": rid})
        db.commit()


def test_a_rollout_updates_the_canary_ring_first_then_soaks_then_the_next_ring(client, people, rt, env):
    _two(people, rt)
    pv = preview(people["adm"])
    assert [(t["deployment_id"], t["ring"], t["ring_name"]) for t in pv["targets"]] == [("prod", 0, "canary"), ("prod2", 2, "broad")]
    assert all(t["summary"]["added"] >= 1 and len(t["diff_hash"]) == 64 for t in pv["targets"]) and not pv["blocked"]
    with rt.session() as db:   # the preview writes nothing
        assert db.execute(text("SELECT count(*) FROM rollouts")).scalar() == 0
    rid, created = start_rollout(people, rt)
    r = ro(people, rid)
    assert r["status"] == "running" and r["current_ring"] == 0 and [t["status"] for t in r["targets"]] == ["pending", "pending"]

    tick(rt)                                                       # ring 0: prod is planned and approved through the rollout's approval
    t = tgt(people, rid, "prod")
    assert t["status"] == "queued" and t["plan_status"] == "approved" and tgt(people, rid, "prod2")["status"] == "pending"
    with rt.session() as db:
        p = db.execute(text("SELECT action, risk, requested_by, params FROM plans WHERE id = :i"), {"i": t["plan_id"]}).first()
        assert p.action == "deployment.change" and p.risk == "normal" and p.params["deployment_id"] == "prod"
        appr = db.execute(text("SELECT u.username FROM plan_approvals a JOIN users u ON u.id = a.approver_id WHERE a.plan_id = :p"),
                          {"p": t["plan_id"]}).scalars().all()
        assert appr == ["ap1"]                                     # the rollout's approver, bound to this exact diff
        ev = db.execute(text("SELECT details FROM audit_events WHERE action = 'plan.approve' AND resource_id = :p"), {"p": t["plan_id"]}).scalar()
        assert ev["via"] == "rollout" and ev["rollout_id"] == rid and ev["diff_hash"] == t["diff_hash"]
    assert worker.run_once(rt)                                     # the normal deployment.change job
    assert job(people["op"], t["job_id"])["status"] == "succeeded"
    assert "acme-prod-office" in [v["name"] for v in env.provider.vms.values()]

    tick(rt)
    assert tgt(people, rid, "prod")["status"] == "verifying"       # waits for checks that ran after the change
    checks_ok(rt, "prod")
    tick(rt)
    assert tgt(people, rid, "prod")["status"] == "succeeded"
    r = ro(people, rid)
    assert r["ring_soak_until"] and r["current_ring"] == 0 and tgt(people, rid, "prod2")["status"] == "pending"
    tick(rt)
    assert tgt(people, rid, "prod2")["status"] == "pending"        # still soaking
    end_soak(rt, rid)
    tick(rt)
    r = ro(people, rid)
    assert r["current_ring"] == 2 and tgt(people, rid, "prod2")["status"] == "queued"
    assert worker.run_once(rt)
    tick(rt)
    checks_ok(rt, "prod2")
    tick(rt)
    r = ro(people, rid)
    assert r["status"] == "completed" and [t["status"] for t in r["targets"]] == ["succeeded", "succeeded"]
    assert [x["done"] for x in r["rings"]] == [1, 1] and all(t["revision"] == 2 for t in r["targets"])
    assert people["op"][0].get(f"{H}/rollouts").json()[0]["done"] == 2
    with rt.session() as db:
        acts = db.execute(text("SELECT action FROM audit_events WHERE resource = 'rollout' ORDER BY seq")).scalars().all()
        assert acts[0] == "rollout.created" and "rollout.ring_started" in acts and acts[-1] == "rollout.completed"
        from ics import audit
        assert audit.verify_chain(db)["ok"]


def test_a_critical_health_check_halts_the_rollout_and_resume_retries(client, people, rt, env):
    _two(people, rt)
    rid, _ = start_rollout(people, rt)
    tick(rt)
    assert worker.run_once(rt)
    tick(rt)
    checks_ok(rt, "prod", "critical")
    tick(rt)
    r = ro(people, rid)
    assert r["status"] == "halted" and "critical" in r["halt_reason"] and tgt(people, rid, "prod")["status"] == "failed"
    end_soak(rt, rid)
    tick(rt)
    assert tgt(people, rid, "prod2")["status"] == "pending" and tgt(people, rid, "prod2")["plan_id"] is None   # nothing new starts
    # resuming continues past a failure: a decision (normal risk, needs an approver)
    c = plan(people["adm"], "rollout.resume", {"rollout_id": rid, "reason": "fixed the mail service"})
    assert c["status"] == "pending_approval" and c["risk"] == "normal"
    plan(people["adm"], "rollout.pause", {"rollout_id": rid}, expect=409)    # only a running rollout can be paused
    d = approve(people["a2"], c["plan_id"])
    assert worker.run_once(rt) and job(people["op"], d["job_id"])["status"] == "succeeded"
    assert ro(people, rid)["status"] == "running" and tgt(people, rid, "prod")["status"] == "pending"
    checks_ok(rt, "prod")
    tick(rt)            # the retry re-plans prod: the change is already applied, nothing to do
    t = tgt(people, rid, "prod")
    assert t["status"] == "skipped" and "up to date" in t["message"]
    tick(rt)            # the ring is complete again: its soak starts over after the resume
    assert ro(people, rid)["ring_soak_until"] is not None


def test_pause_stops_new_work_and_abort_withdraws_waiting_changes(client, people, rt, env):
    _two(people, rt)
    rid, _ = start_rollout(people, rt)
    c = plan(people["adm"], "rollout.pause", {"rollout_id": rid, "reason": "change freeze"})
    assert c["status"] == "approved" and c["risk"] == "low"                 # stopping is never blocked by an approval
    assert worker.run_once(rt)
    tick(rt)
    r = ro(people, rid)
    assert r["status"] == "paused" and all(t["status"] == "pending" for t in r["targets"])
    with rt.session() as db:    # a re-planned change that differs from the approved one waits for an explicit approval
        db.execute(text("UPDATE rollout_targets SET diff_hash = :h WHERE rollout_id = :r AND slug = 'prod'"), {"h": "0" * 64, "r": rid})
        db.commit()
    c = plan(people["adm"], "rollout.resume", {"rollout_id": rid})
    approve(people["a1"], c["plan_id"])
    assert worker.run_once(rt)
    tick(rt)
    t = tgt(people, rid, "prod")
    assert t["status"] == "awaiting_approval" and t["plan_status"] == "pending_approval" and "differs" in t["message"]
    tick(rt)
    assert tgt(people, rid, "prod")["status"] == "awaiting_approval"
    c = plan(people["adm"], "rollout.abort", {"rollout_id": rid, "reason": "wrong change"})
    assert c["status"] == "approved" and worker.run_once(rt)
    r = ro(people, rid)
    assert r["status"] == "aborted" and {t["status"] for t in r["targets"]} == {"cancelled"} and r["finished_at"]
    with rt.session() as db:
        assert db.execute(text("SELECT status FROM plans WHERE id = :i"), {"i": t["plan_id"]}).scalar() == "rejected"
    plan(people["adm"], "rollout.resume", {"rollout_id": rid}, expect=409)


def test_explicitly_approved_fallback_change_runs_and_the_rollout_continues(client, people, rt, env):
    _two(people, rt)
    rid, _ = start_rollout(people, rt)
    with rt.session() as db:
        db.execute(text("UPDATE rollout_targets SET diff_hash = :h WHERE rollout_id = :r AND slug = 'prod'"), {"h": "0" * 64, "r": rid})
        db.commit()
    tick(rt)
    t = tgt(people, rid, "prod")
    assert t["status"] == "awaiting_approval"
    d = approve(people["a2"], t["plan_id"])
    assert d["status"] == "approved" and worker.run_once(rt)
    tick(rt)
    assert tgt(people, rid, "prod")["status"] == "verifying"


def test_failed_change_job_halts_the_rollout(client, people, rt, env):
    _two(people, rt)
    rid, _ = start_rollout(people, rt)
    env.provider.fail["clone"] = 99
    tick(rt)
    assert worker.run_once(rt)
    tick(rt)
    r = ro(people, rid)
    assert r["status"] == "halted" and "job failed" in r["halt_reason"] and tgt(people, rid, "prod")["status"] == "failed"
    env.provider.fail.clear()


def test_refusals(client, people, rt, env, mk_user, login):
    _two(people, rt)
    pv = preview(people["adm"])
    base = {"name": "r1", **{k: v for k, v in pv["params"].items() if v is not None}}
    plan(people["op"], "rollout.create", base, expect=403)                         # admin only (spans tenants)
    bad = {**base, "targets": [{**base["targets"][0], "diff_hash": "1" * 64}, base["targets"][1]]}
    assert "differs from the preview" in str(plan(people["adm"], "rollout.create", bad, expect=409))
    wrong_ring = {**base, "targets": [{**base["targets"][0], "ring": 1}, base["targets"][1]]}
    plan(people["adm"], "rollout.create", wrong_ring, expect=409)
    dup = {**base, "targets": [base["targets"][0], base["targets"][0]]}
    plan(people["adm"], "rollout.create", dup, expect=422)
    empty = preview(people["adm"], changes={})
    assert empty["targets"] == [] and {u["deployment_id"] for u in empty["unchanged"]} == {"prod", "prod2"}
    plan(people["adm"], "rollout.create", {**base, "changes": {}}, expect=422)     # no difference for a target
    plan(people["adm"], "rollout.create", {**base, "targets": [{"deployment_id": "ghost", "ring": 0, "diff_hash": "1" * 64}]}, expect=404)
    rid, _ = start_rollout(people, rt)
    assert "unfinished rollout" in str(plan(people["adm"], "rollout.create", base, expect=409))
    plan(people["op"], "patch_ring.set", {"deployment_id": "prod2", "ring": 1}, expect=409)   # members of a running rollout keep their ring
    assert people["op"][0].post(f"{H}/rollouts/preview", json={"changes": {}, "deployments": ["ghost"]}, headers=people["op"][1]).status_code == 404
    # a tenant-scoped operator sees no rollouts and cannot plan one
    with rt.session() as db:
        cid = db.execute(text("INSERT INTO customers (name) VALUES ('other') RETURNING id")).scalar()
        db.commit()
    sc = login(mk_user("scoped", "operator"))
    with rt.session() as db:
        db.execute(text("UPDATE users SET all_customers = false WHERE username = 'scoped'"))
        db.execute(text("INSERT INTO operator_customers (user_id, customer_id) SELECT id, :c FROM users WHERE username = 'scoped'"), {"c": str(cid)})
        db.commit()
    assert sc[0].get(f"{H}/rollouts").json() == [] and sc[0].get(f"{H}/rollouts/{rid}").status_code == 404
    assert sc[0].post(f"{H}/rollouts/preview", json={"changes": {}}, headers=sc[1]).status_code == 403
    assert people["op"][0].get(f"{H}/rollouts/00000000-0000-0000-0000-000000000000").status_code == 404


def test_single_admin_runs_a_rollout_alone(client, mk_user, login, rt, env, monkeypatch):
    monkeypatch.setattr(rt, "settings", dataclasses.replace(rt.settings, approval_mode="single_admin"))
    adm = login(mk_user("owner", "admin"))
    seed_inventory(rt)
    from .test_deploy_exec import preview as dpreview, spec_body
    for slug in ("prod", "prod2"):
        p = dpreview(adm, deployment_id=slug, **OFFICE_OFF)
        c = plan(adm, "deployment.create", {"spec": spec_body(deployment_id=slug, **OFFICE_OFF), "plan_hash": p["plan_hash"]})
        approve(adm, c["plan_id"])
        assert worker.run_once(rt)
    c = plan(adm, "patch_ring.set", {"deployment_id": "prod", "ring": 0})
    assert worker.run_once(rt)
    pv = preview(adm)
    c = plan(adm, "rollout.create", {"name": "solo", **{k: v for k, v in pv["params"].items() if v is not None}, "soak_minutes": 0,
                                     "max_parallel": 2})
    assert c["self_approval"] is True
    approve(adm, c["plan_id"])
    assert worker.run_once(rt)
    with rt.session() as db:
        rid = str(db.execute(text("SELECT id FROM rollouts")).scalar())
    tick(rt)
    assert tgt({"op": adm}, rid, "prod")["status"] == "queued"
    assert worker.run_once(rt)
    tick(rt)
    checks_ok(rt, "prod")
    tick(rt)      # soak 0: ring 2 starts in the same pass
    assert tgt({"op": adm}, rid, "prod2")["status"] == "queued"
    assert worker.run_once(rt)
    tick(rt)
    checks_ok(rt, "prod2")
    tick(rt)
    assert ro({"op": adm}, rid)["status"] == "completed"


def test_the_daily_php_check_halts_on_red_but_never_holds_a_ring_on_yellow(client, people, rt, env):
    """A rollout waits for every check of a changed deployment to run ok after the job. The php_security check runs daily, and the change
    job's own security.verify step already gated the node: a YELLOW (update available, stale lists) must not hold a ring for a day, a RED
    one halts it like any critical check."""
    seed_inventory(rt)
    actors = (people["op"], people["a1"], people["a2"])
    _, _, jid = create(actors, rt)
    assert job(actors[0], jid)["status"] == "succeeded"
    with rt.session() as db:
        dep = db.execute(text("SELECT id FROM deployments WHERE slug = 'prod'")).scalar()
        db.execute(text("UPDATE checks SET state = 'ok', last_run_at = now() WHERE deployment_id = :d"), {"d": dep})
        db.execute(text("INSERT INTO checks (name, kind, config, interval_seconds, created_by, deployment_id, customer_id, state, last_run_at) "
                        "VALUES ('prod-mail-php-security', 'php_security', CAST(:c AS jsonb), 86400, (SELECT id FROM users LIMIT 1), :d, "
                        "'00000000-0000-0000-0000-00000000a001', "
                        "'warning', now() - interval '20 hours')"),
                   {"c": '{"node_id": "00000000-0000-0000-0000-000000000009", "vm": "prod-mail", "required": true}', "d": dep})
        db.commit()
        assert rollouts.health(db, dep, None)[0] == "ok"
        db.execute(text("UPDATE checks SET state = 'critical' WHERE name = 'prod-mail-php-security'"))
        assert rollouts.health(db, dep, None) == ("failed", ["prod-mail-php-security"])
        db.rollback()
