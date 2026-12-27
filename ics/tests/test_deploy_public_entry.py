"""deployment.public.publish (P2.20, owner 2026-12-17 "simplify ALL processes"): when the best-effort public.publish step of a create was
refused, the console says why and publishes the names again through plan -> approval -> job -> audit, without a hand edit of nginx and without
an unrelated change. The root helper is a socket on the real host; here its client is replaced and the calls are recorded."""
import pytest
from sqlalchemy import text

from ics import worker
from ics.deploy import publicentry
from ics.network import publicroute

from .test_deploy_exec import _active, actors, env, job, submit  # noqa: F401

H = "/api/v1"
pytestmark = pytest.mark.usefixtures("no_vm_floor")


@pytest.fixture(autouse=True)
def enrolled(monkeypatch):
    """The fake agent enrolls no nodes row; the gateway's enrolled address is the one lookup replaced here (same query as the create step)."""
    monkeypatch.setattr(publicentry, "address", lambda db, did, vm: "10.20.0.5")


def _status(op):
    r = op[0].get(f"{H}/deployments/prod/public-entry", headers=op[1])
    assert r.status_code == 200, r.text
    return r.json()


def test_a_refused_publish_is_shown_and_publish_again_routes_the_names(client, actors, rt, env, monkeypatch):
    refused = []
    monkeypatch.setattr(publicroute, "publish", lambda slug, ip, names, **kw: refused.append(slug) or (_ for _ in ()).throw(
        publicroute.PublicRouteError("the public entry helper refused or failed: ERR no grant for prod")))
    _active(actors, rt)
    st = _status(actors[0])
    assert refused == ["prod"] and st["gateway"] and st["names"] and st["address"]
    assert st["last"]["ok"] is False and "no grant" in st["last"]["message"] and st["can_publish"]
    assert st["grant_command"] == ("sudo ou-public-route grant prod --gateway 10.20.0.5/32 " + " ".join(f"--name {n}" for n in st["names"]))

    # still refused: the job fails with the helper's reason (not best effort here) and nothing is recorded as published
    r, jid = submit(actors, rt, "deployment.public.publish", {"deployment_id": "prod"}, approvals=1)
    assert r["risk"] == "normal" and job(actors[0], jid)["status"] == "failed"
    assert _status(actors[0])["last"]["ok"] is False

    sent = []
    monkeypatch.setattr(publicroute, "publish", lambda slug, ip, names, **kw: sent.append((slug, ip, names)) or f"applied: {slug} ({len(names)} names)")
    r, jid = submit(actors, rt, "deployment.public.publish", {"deployment_id": "prod"}, approvals=1)
    assert job(actors[0], jid)["status"] == "succeeded"
    assert sent == [("prod", st["address"], st["names"])]
    st2 = _status(actors[0])
    assert st2["last"]["ok"] is True and st2["last"]["message"].startswith("applied")
    with rt.session() as db:
        assert db.execute(text("SELECT count(*) FROM audit_events WHERE action = 'deployment.public_published'")).scalar() == 1


def test_publish_again_is_refused_while_it_cannot_run(client, actors, rt, env, monkeypatch, mk_user, login):
    monkeypatch.setattr(publicroute, "publish", lambda slug, ip, names, **kw: "applied")
    submit(actors, rt, "deployment.public.publish", {"deployment_id": "ghost"}, expect=404)
    submit(actors, rt, "deployment.public.publish", {"deployment_id": "prod", "names": ["x.example"]}, expect=422)   # no names, address or command
    _active(actors, rt)
    with rt.session() as db:
        db.execute(text("UPDATE deployments SET status = 'failed' WHERE slug = 'prod'"))
        db.commit()
    r = submit(actors, rt, "deployment.public.publish", {"deployment_id": "prod"}, expect=409)
    assert "only an active deployment" in r.text
    assert _status(actors[0])["can_publish"] is False
    v = login(mk_user("vw", "viewer"))
    assert v[0].get(f"{H}/deployments/prod/public-entry", headers=v[1]).status_code == 200
    assert v[0].post(f"{H}/plans", json={"action": "deployment.public.publish", "params": {"deployment_id": "prod"}}, headers=v[1]).status_code == 403
