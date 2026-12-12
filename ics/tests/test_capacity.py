"""Capacity analytics and forecasting (roadmap P5.2): trend + forecast from the recorded metric samples only (no provider call), the read API
with tenant scoping, the `capacity_forecast` infra alert rule through check.create -> incident, and the pure forecast arithmetic."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from ics import monitor, worker
from ics.inventory import capacity, infra_checks

H = "/api/v1"
GiB = 1 << 30


@pytest.fixture(autouse=True)
def _fresh_cache():
    capacity._cache.clear()
    yield
    capacity._cache.clear()


def _series(db, eid, st, sid, metric, values, step_h=1, res="1h"):
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    n = len(values)
    for i, v in enumerate(values):
        db.execute(text("INSERT INTO metric_samples (endpoint_id, scope_type, scope_id, metric, resolution, ts, value, vmax) VALUES "
                        "(:e, :t, :s, :m, :r, :ts, :v, :v)"),
                   {"e": eid, "t": st, "s": sid, "m": metric, "r": res, "ts": now - timedelta(hours=step_h * (n - 1 - i)), "v": float(v)})


def _world(rt, customer=None):
    """One cluster: storage growing 1 GiB/h towards 100 GiB, a node whose memory is flat, a node with 6 h of history only, a growing container
    disk and a VM whose disk usage Proxmox does not report (all zero)."""
    with rt.session() as db:
        eid = str(db.execute(text("INSERT INTO endpoints (name, type, base_url, token_id, token_secret_enc, fingerprint_sha256" + (", customer_id" if customer else "")
                                  + ") VALUES ('c1', 'proxmox', 'https://pve.test:8006', 'u@pve!t', :s, :f" + (", :c" if customer else "") + ") RETURNING id"),
                             {"s": b"x", "f": "ab" * 32, "c": customer}).scalar())
        sto = str(db.execute(text("INSERT INTO infra_storage (endpoint_id, name, node, type, active, enabled, used, total, shared, observed_at) VALUES "
                                  "(:e, 'local-lvm', 'pve01', 'lvmthin', true, true, :u, :t, false, now()) RETURNING id"),
                             {"e": eid, "u": 47 * GiB, "t": 100 * GiB}).scalar())
        n1 = str(db.execute(text("INSERT INTO infra_nodes (endpoint_id, name, status, mem_total, disk_total, observed_at) VALUES "
                                 "(:e, 'pve01', 'online', :m, :d, now()) RETURNING id"), {"e": eid, "m": 64 * GiB, "d": 50 * GiB}).scalar())
        n2 = str(db.execute(text("INSERT INTO infra_nodes (endpoint_id, name, status, mem_total, observed_at) VALUES (:e, 'pve02', 'online', :m, now()) "
                                 "RETURNING id"), {"e": eid, "m": 64 * GiB}).scalar())
        ct = str(db.execute(text("INSERT INTO infra_guests (endpoint_id, vmid, kind, node, name, status, disk_max, ou_deployment_id, observed_at) VALUES "
                                 "(:e, 201, 'lxc', 'pve01', 'files', 'running', :d, 'acme', now()) RETURNING id"), {"e": eid, "d": 40 * GiB}).scalar())
        vm = str(db.execute(text("INSERT INTO infra_guests (endpoint_id, vmid, kind, node, name, status, disk_max, observed_at) VALUES "
                                 "(:e, 101, 'vm', 'pve01', 'app', 'running', :d, now()) RETURNING id"), {"e": eid, "d": 32 * GiB}).scalar())
        _series(db, eid, "storage", sto, "used_bytes", [i * GiB for i in range(48)])             # 0 .. 47 GiB over 47 h: +24 GiB/day
        _series(db, eid, "node", n1, "mem_used_bytes", [32 * GiB] * 48)                           # flat
        _series(db, eid, "node", n1, "cpu_pct", [20 + (i % 3) for i in range(48)])               # noise around 21 %
        _series(db, eid, "node", n2, "mem_used_bytes", [i * GiB for i in range(6)])               # 5 h of history only
        _series(db, eid, "guest", ct, "disk_used_bytes", [10 * GiB + i * (GiB // 4) for i in range(48)])
        _series(db, eid, "guest", vm, "disk_used_bytes", [0] * 48)
        db.commit()
    return {"eid": eid, "sto": sto, "n1": n1, "n2": n2, "ct": ct, "vm": vm}


def test_pure_forecast_arithmetic():
    p = capacity.project(50.0, 10.0 / capacity.DAY, 100.0, 90)
    assert p["days_to_threshold"] == 4.0 and p["days_to_full"] == 5.0 and p["pct"] == 50.0 and p["trend"] == "growing"
    assert capacity.project(95.0, 1.0 / capacity.DAY, 100.0, 90)["days_to_threshold"] == 0.0
    assert capacity.project(50.0, -1.0, 100.0, 90)["trend"] == "not_growing" and capacity.project(50.0, 0, 100.0, 90)["days_to_threshold"] is None
    assert capacity.project(1.0, 1.0, None, 90)["trend"] == "unknown"
    assert [capacity.classify(d, 30, 7) for d in (None, 0, 7, 8, 30, 31)] == ["ok", "critical", "critical", "warning", "warning", "ok"]
    assert [capacity.confidence(x) for x in (None, 0.1, 0.5, 0.9)] == ["none", "low", "medium", "high"]


def test_forecasts_from_recorded_history_only(rt, monkeypatch):
    w = _world(rt)
    from ics.providers import proxmox as pp
    monkeypatch.setattr(pp, "open_read_provider", lambda *a, **k: pytest.fail("a forecast must never contact the provider"))
    with rt.session() as db:
        items = {(x["resource"], x["name"]): x for x in capacity.forecasts(db, w["eid"])}
    s = items[("storage", "local-lvm")]
    # 47 GiB of 100 GiB, +24 GiB/day: 90 % (90 GiB) in (90-47)/24 = 1.8 days, full in 2.2 days; perfect fit
    assert s["status"] == "critical" and s["days_to_threshold"] == pytest.approx(1.8, abs=0.05) and s["days_to_full"] == pytest.approx(2.2, abs=0.05)
    assert s["r2"] == pytest.approx(1.0) and s["confidence"] == "high" and s["pct"] == 47.0 and "grow the storage" in s["recommendation"]
    assert s["threshold_date"] and s["samples"] == 48 and s["resolution"] == "1h"
    assert items[("node_memory", "pve01")]["status"] == "not_growing" and items[("node_memory", "pve01")]["recommendation"] is None
    assert items[("node_cpu", "pve01")]["status"] in ("ok", "not_growing") and items[("node_cpu", "pve01")]["capacity"] == 100
    assert items[("node_memory", "pve02")]["status"] == "insufficient"                    # < 24 h: no date, never a guess
    g = items[("guest_disk", "files")]
    # 10 GiB + 0.25 GiB/h: 21.75 of 40 GiB now, +6 GiB/day: 90 % (36 GiB) in 2.4 days
    assert g["deployment"] == "acme" and g["vmid"] == 201 and g["status"] == "critical" and g["days_to_threshold"] == pytest.approx(2.4, abs=0.05)
    assert "resize" in g["recommendation"]
    assert ("guest_disk", "app") not in items                                            # usage not reported by Proxmox: nothing to forecast
    with rt.session() as db:
        order = [x["status"] for x in capacity.forecasts(db, w["eid"])]
        assert order.index("critical") < order.index("insufficient")
        assert [x["resource"] for x in capacity.forecasts(db, w["eid"], resource="storage")] == ["storage"]


def test_api_series_scope_and_validation(rt, client, mk_user, login):
    w = _world(rt)
    v, _ = login(mk_user("vw", "viewer"))
    r = v.get(f"{H}/capacity/forecast")
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["summary"]["critical"] >= 1 and b["items"][0]["resource"] == "storage" and b["items"][0]["endpoint"] == "c1"
    assert "no provider call" in b["source"]
    assert v.get(f"{H}/capacity/forecast", params={"threshold_pct": 99, "warn_days": 1, "crit_days": 0}).json()["params"]["threshold_pct"] == 99
    for bad in ({"window_days": 0}, {"threshold_pct": 20}, {"crit_days": 9, "warn_days": 3}, {"resource": "gpu"}):
        assert v.get(f"{H}/capacity/forecast", params=bad).status_code == 422
    assert v.get(f"{H}/capacity/forecast", params={"endpoint": "00000000-0000-0000-0000-000000000009"}).status_code == 404
    s = v.get(f"{H}/capacity/series", params={"resource": "storage", "id": w["sto"]}).json()
    assert s["points"] and s["forecast"]["status"] == "critical" and len(s["trend"]) == 3
    assert s["trend"][-1]["value"] == pytest.approx(90 * GiB, rel=0.01)                    # the line ends at the threshold
    assert v.get(f"{H}/capacity/series", params={"resource": "storage", "id": w["n1"]}).status_code == 404   # wrong kind for the id
    assert v.get(f"{H}/capacity/series", params={"resource": "rm", "id": w["sto"]}).status_code == 422
    assert client.get(f"{H}/capacity/forecast").status_code == 401
    # a tenant-scoped operator sees only its own clusters
    with rt.session() as db:
        cid = str(db.execute(text("INSERT INTO customers (name) VALUES ('other') RETURNING id")).scalar())
        db.commit()
    sc, _ = login(mk_user("scoped", "operator"))
    with rt.session() as db:
        db.execute(text("UPDATE users SET all_customers = false WHERE username = 'scoped'"))
        db.execute(text("INSERT INTO operator_customers (user_id, customer_id) SELECT id, :c FROM users WHERE username = 'scoped'"), {"c": cid})
        db.commit()
    assert sc.get(f"{H}/capacity/forecast").json()["items"] == []
    assert sc.get(f"{H}/capacity/series", params={"resource": "storage", "id": w["sto"]}).status_code == 404


def test_capacity_forecast_rule(rt):
    w = _world(rt)
    ev = lambda **kw: infra_checks.evaluate(rt, {"endpoint_id": w["eid"], "rule": "capacity_forecast", **kw})   # noqa: E731
    o = ev()
    assert o.status == "critical" and "storage local-lvm reaches 90% in 2 d" in o.message and o.details["insufficient_history"] == 1
    assert ev(resource="node_memory").status == "ok"
    assert ev(resource="storage", threshold_pct=100, warn_days=10, crit_days=1).status == "warning"   # full in 2.2 days: warning, not critical
    assert ev(target="pve02").status == "ok"
    assert ev(target="nothing-here").details["cause"] == "no_history"
    # a noisy trend (weak fit) never raises an alert by itself
    with rt.session() as db:
        db.execute(text("DELETE FROM metric_samples WHERE scope_id = :s"), {"s": w["sto"]})
        _series(db, w["eid"], "storage", w["sto"], "used_bytes", [(50 + (30 if i % 2 else 0) + i * 0.02) * GiB for i in range(480)])   # 20 days
        db.commit()
    o = ev(resource="storage", threshold_pct=95, warn_days=365, crit_days=0)
    assert o.status == "ok" and o.details["weak_trends"] == 1
    for bad in ({"crit_days": 9, "warn_days": 3}, {"threshold_pct": 10}, {"resource": "gpu"}):
        with pytest.raises(Exception):
            infra_checks.InfraCheckConfig.model_validate({"endpoint_id": w["eid"], "rule": "capacity_forecast", **bad})


def test_a_short_trend_never_predicts_far_ahead(rt):
    """Owner 2026-12-12 (false capacity alerts): pve06 memory rose for 40 h after deployments were created and the 40 h line was extended
    33 days ahead into a warning. A forecast may reach MAX_EXTRAPOLATION x its history; being at or over the threshold still alerts."""
    assert capacity.within_horizon(5.0, 40 / 24) and not capacity.within_horizon(33.0, 40 / 24)
    assert capacity.within_horizon(0, 0.1) and capacity.within_horizon(None, 0.1) and capacity.within_horizon(30.0, 10.0)
    w = _world(rt)
    ev = lambda **kw: infra_checks.evaluate(rt, {"endpoint_id": w["eid"], "rule": "capacity_forecast", **kw})   # noqa: E731
    with rt.session() as db:
        db.execute(text("DELETE FROM metric_samples WHERE scope_id = :s"), {"s": w["sto"]})
        # 40 h of steady growth, 0.12 GiB/h from 46 GiB of 100: 90 % in ~15 days
        _series(db, w["eid"], "storage", w["sto"], "used_bytes", [(46 + i * 0.12) * GiB for i in range(40)])
        db.commit()
        item = [x for x in capacity.forecasts(db, w["eid"], warn_days=45, crit_days=7, resource="storage") if x["scope_id"] == w["sto"]][0]
    assert item["trend"] == "growing" and 10 < item["days_to_threshold"] < 20 and item["status"] == "ok" and "cannot predict" in item["note"]
    assert ev(resource="storage", warn_days=45, crit_days=7).status == "ok"
    assert ev(resource="storage", threshold_pct=50, warn_days=45, crit_days=7).status == "critical"   # already over 50 %: alerts at once
    with rt.session() as db:   # the same growth sustained for 10 days is believed
        db.execute(text("DELETE FROM metric_samples WHERE scope_id = :s"), {"s": w["sto"]})
        _series(db, w["eid"], "storage", w["sto"], "used_bytes", [(20 + i * 0.12) * GiB for i in range(240)])
        db.commit()
    assert ev(resource="storage", warn_days=45, crit_days=7).status == "warning"


def test_capacity_forecast_alert_opens_an_incident(rt, client, mk_user, login):
    w = _world(rt)
    op, oh = login(mk_user("op", "operator"))
    r = op.post(f"{H}/plans", json={"action": "check.create", "params": {"name": "c1-capacity-forecast", "kind": "infra", "interval_seconds": 3600,
                                                                          "fail_threshold": 1, "config": {"endpoint_id": w["eid"], "rule": "capacity_forecast"}}},
                headers=oh)
    assert r.status_code == 201, r.text
    if r.json()["status"] != "approved":
        ap, aph = login(mk_user("ap", "approver"))
        assert ap.post(f"{H}/plans/{r.json()['plan_id']}/approve", headers=aph).status_code == 200
    while worker.run_once(rt):
        pass
    with rt.session() as db:
        db.execute(text("UPDATE checks SET next_run_at = now() - interval '1 second'"))
        db.commit()
    assert monitor.run_due_checks(rt) >= 1
    with rt.session() as db:
        st, msg = db.execute(text("SELECT state, last_message FROM checks WHERE name = 'c1-capacity-forecast'")).first()
        inc = db.execute(text("SELECT count(*) FROM incidents")).scalar()
    assert st == "critical" and "local-lvm" in msg and inc == 1


def test_steps_from_vms_added_or_removed_are_not_read_as_growth(rt):
    """Owner 2026-12-10 "the forecast is incorrect, fix": pve06's memory rose in steps as deployments were created (100 -> 140 GiB over three
    weeks) and fell to 113 GiB when the demo was destroyed; one line through the whole window warned "90 % in 51 d". The fit now starts after
    the latest step: right after one there is no forecast ("changed recently"), and a later trend is measured from after the step only."""
    w = _world(rt)
    with rt.session() as db:
        db.execute(text("DELETE FROM metric_samples WHERE scope_id = :n"), {"n": w["n1"]})
        db.execute(text("UPDATE infra_nodes SET mem_total = :m WHERE id = :n"), {"m": 251 * GiB, "n": w["n1"]})
        steps = [100] * 120 + [110] * 120 + [120] * 120 + [130] * 120 + [140] * 100      # deployments created: +10 GiB every 5 days
        _series(db, w["eid"], "node", w["n1"], "mem_used_bytes", [v * GiB for v in steps + [113, 113]])   # demo destroyed 2 h ago
        db.commit()
    with rt.session() as db:
        m = next(x for x in capacity.forecasts(db, w["eid"], warn_days=60, crit_days=14) if (x["resource"], x["name"]) == ("node_memory", "pve01"))
    assert m["status"] == "insufficient" and "changed recently" in m["note"] and m["trend_since"] and m["pct"] == pytest.approx(45.0, abs=0.1)
    assert m["days_to_threshold"] is None
    cfg = infra_checks.InfraCheckConfig(endpoint_id=w["eid"], rule="capacity_forecast", resource="node_memory", warn_days=60, crit_days=14)
    assert infra_checks._forecast(rt, cfg).status == "ok"                                 # no alert from a step
    # two days later the series is flat after the step: "not growing", the old steps are not part of the fit
    with rt.session() as db:
        db.execute(text("DELETE FROM metric_samples WHERE scope_id = :n"), {"n": w["n1"]})
        _series(db, w["eid"], "node", w["n1"], "mem_used_bytes", [v * GiB for v in steps + [113] * 48])
        db.commit()
    capacity._cache.clear()
    with rt.session() as db:
        m = next(x for x in capacity.forecasts(db, w["eid"], warn_days=60, crit_days=14) if (x["resource"], x["name"]) == ("node_memory", "pve01"))
    assert m["status"] == "not_growing" and m["samples"] == 47 and m["days_to_threshold"] is None
