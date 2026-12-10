"""Owner 2026-12-10: "cleanup old deployments, incidents, etc." and "incidents that show up are kind of false positives, they also need a way to
dismiss". incident.dismiss closes a false positive with a reason; incident.forget removes a closed (recovered or dismissed) incident; node.forget
removes the record of a decommissioned node agent. Every one goes plan -> approval -> job -> hash-chained audit."""
import dataclasses

from sqlalchemy import text

from ics import audit, monitor

from .test_removals import H, audit_actions, mk_check, request, run, team  # noqa: F401


def mk_incident(rt, cid, status="open"):
    with rt.session() as db:
        iid = str(db.execute(text("INSERT INTO incidents (check_id, severity, status, title, message, recovered_at) VALUES "
                                  "(:c, 'warning', :s, 'c1: warning', 'disk 81%', CASE WHEN :s = 'recovered' THEN now() END) RETURNING id"),
                             {"c": cid, "s": status}).scalar())
        db.commit()
    return iid


def test_an_operator_dismisses_a_false_positive_with_a_reason(client, rt, team):
    cid = mk_check(rt)
    iid = mk_incident(rt, cid)
    request(team, "incident.dismiss", {"incident_id": iid, "reason": "x"}, expect=422)          # a reason is required
    p = request(team, "incident.dismiss", {"incident_id": iid, "reason": "forecast noise on the lab host"})
    assert p["risk"] == "low" and p["job_id"]
    assert run(rt, team, p["job_id"])["status"] == "succeeded"
    with rt.session() as db:
        i = db.execute(text("SELECT * FROM incidents WHERE id = :i"), {"i": iid}).one()
        assert i.status == "dismissed" and i.dismissed_at is not None and i.dismiss_reason == "forecast noise on the lab host"
        assert monitor._active_incident(db, cid) is None                       # the monitor no longer sees it: no re-notify or escalation
        assert not audit.verify_chain(db)["problems"]
    assert "incident.dismissed" in audit_actions(rt)
    assert iid not in [x["id"] for x in team["op"][0].get(f"{H}/incidents?status=active").json()]
    assert iid in [x["id"] for x in team["op"][0].get(f"{H}/incidents?status=closed").json()]
    request(team, "incident.dismiss", {"incident_id": iid, "reason": "again please"}, expect=409)


def test_a_dismissed_check_opens_a_new_incident_after_it_recovers_and_fails_again(client, rt, team):
    """The monitor opens incidents only on a state CHANGE (monitor.apply_result), so a check that stays in warning never reopens a dismissed one."""
    cid = mk_check(rt)
    iid = mk_incident(rt, cid)
    p = request(team, "incident.dismiss", {"incident_id": iid, "reason": "false positive"})
    run(rt, team, p["job_id"])
    with rt.session() as db:
        check = db.execute(text("SELECT * FROM checks WHERE id = :i"), {"i": cid}).one()
        monitor._transition(db, check, "warning", "ok", "fine")                # recovering does not touch the dismissed incident
        assert db.execute(text("SELECT status FROM incidents WHERE id = :i"), {"i": iid}).scalar() == "dismissed"
        monitor._transition(db, check, "ok", "warning", "81% again")           # failing again is new information: a new incident
        rows = db.execute(text("SELECT status FROM incidents WHERE check_id = :c ORDER BY opened_at"), {"c": cid}).scalars().all()
        assert sorted(rows) == ["dismissed", "open"]
        db.rollback()


def test_dismissals_count_toward_the_acknowledgement_burst_limit(client, rt, team, monkeypatch):
    monkeypatch.setattr(rt, "settings", dataclasses.replace(rt.settings, ack_burst_limit=2))
    cid = mk_check(rt)
    risks = []
    for _ in range(3):
        iid = mk_incident(rt, cid)
        p = request(team, "incident.dismiss", {"incident_id": iid, "reason": "false positive"})
        risks.append(p["risk"])
        if p.get("job_id"):
            run(rt, team, p["job_id"])
    assert risks[:2] == ["low", "low"] and risks[2] == "normal"               # the third in an hour needs someone else's approval


def test_an_admin_removes_closed_incidents_only(client, rt, team):
    cid = mk_check(rt)
    live = mk_incident(rt, cid)
    request(team, "incident.forget", {"incident_id": live}, who="adm", expect=409)    # open: dismiss it first
    with rt.session() as db:
        db.execute(text("UPDATE incidents SET status = 'recovered', recovered_at = now() WHERE id = :i"), {"i": live})
        db.commit()
    request(team, "incident.forget", {"incident_id": live}, who="op", expect=403)     # administrators only
    p = request(team, "incident.forget", {"incident_id": live, "reason": "old"}, who="adm", approvers=("ap1",))
    assert run(rt, team, p["job_id"])["status"] == "succeeded"
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM incidents WHERE id = :i"), {"i": live}).scalar() == 0
        assert not audit.verify_chain(db)["problems"]
    assert "incident.forgotten" in audit_actions(rt)


def _node(rt, status):
    with rt.session() as db:
        nid = str(db.execute(text("INSERT INTO nodes (name, address, port, tls_fingerprint_sha256, agent_pubkey, agent_key_fp, capabilities, status) "
                                  "VALUES ('n-' || :s, '10.0.0.9', 8443, :f, '', :f, '{}'::jsonb, :s) RETURNING id"),
                             {"f": "0" * 64, "s": status}).scalar())
        db.commit()
    return nid


def test_only_a_decommissioned_node_agent_record_can_be_removed(client, rt, team):
    live = _node(rt, "enrolled")
    request(team, "node.forget", {"node_id": live}, who="adm", expect=409)
    old = _node(rt, "decommissioned")
    with rt.session() as db:
        db.execute(text("INSERT INTO agent_requests (node_id, job_id, nonce, action, issued_at, expires_at) VALUES (:n, gen_random_uuid(), 'abc', 'x', now(), now())"), {"n": old})
        db.commit()
    request(team, "node.forget", {"node_id": old}, who="op", expect=403)
    p = request(team, "node.forget", {"node_id": old}, who="adm", approvers=("ap1",))
    job = run(rt, team, p["job_id"])
    assert job["status"] == "succeeded", job["error"]
    assert job["result"]["agent_requests_deleted"] == 1
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM nodes WHERE id = :i"), {"i": old}).scalar() == 0
        assert db.execute(text("SELECT count(*) FROM nodes WHERE id = :i"), {"i": live}).scalar() == 1
    assert "node.forgotten" in audit_actions(rt)
