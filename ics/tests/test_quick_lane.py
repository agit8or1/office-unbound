"""Quick job lane (0.13.41, found live 2026-12-04): the network-isolation wizard's read-only "Check the node" step waited minutes behind an
agent rollout on the single main lane. Short read-only wizard steps are now also claimed by a quick lane; nothing else ever is."""
from sqlalchemy import text

from ics import actions


def _queue(rt, *names):
    with rt.session() as db:
        uid = db.execute(text("INSERT INTO users (username,password_hash,totp_secret_enc,role) VALUES ('ql-u','x','\\x00','admin') "
                              "ON CONFLICT (username) DO UPDATE SET role = 'admin' RETURNING id")).scalar()
        ids = {}
        for n in names:
            pid = db.execute(text("INSERT INTO plans (action,params,risk,status,requested_by) VALUES (:a,'{}','low','approved',:u) RETURNING id"),
                             {"a": n, "u": uid}).scalar()
            ids[n] = db.execute(text("INSERT INTO jobs (plan_id,action,status) VALUES (:p,:a,'queued') RETURNING id"), {"p": pid, "a": n}).scalar()
        db.commit()
    return ids


def test_quick_lane_takes_only_quick_actions_even_behind_a_long_job(rt):
    ids = _queue(rt, "deployment.change", "backup.run", "provider.ssh.discover", "provider.ssh.sdn_preview", "provider.ssh.sdn_prepare")
    got = []
    while (j := actions.claim_job(rt, quick_lane=True)) is not None:
        got.append(j["action"])
    # the two read-only wizard steps, in queue order; never the deployment change, the backup or the high-risk node change
    assert got == ["provider.ssh.discover", "provider.ssh.sdn_preview"]
    assert set(actions.QUICK_ACTIONS) == {"provider.ssh.discover", "provider.ssh.sdn_preview", "network.isolation.verify"}
    # the main lane still takes everything that is not a backup (quick actions included, when it is free first)
    main = actions.claim_job(rt)
    assert main["action"] == "deployment.change"
    assert actions.claim_job(rt)["action"] == "provider.ssh.sdn_prepare"
    assert actions.claim_job(rt) is None
    with rt.session() as db:
        st = dict(db.execute(text("SELECT action, status FROM jobs WHERE id = ANY(:i)"), {"i": [str(v) for v in ids.values()]}).all())
    assert st["backup.run"] == "queued" and st["provider.ssh.discover"] == "running"


def test_main_lane_can_still_run_quick_actions(rt):
    _queue(rt, "network.isolation.verify")
    assert actions.claim_job(rt)["action"] == "network.isolation.verify"
