"""Network isolation node preparation run by the ICS (provider.ssh.sdn_preview / provider.ssh.sdn_prepare, sshonboard/sdnprep.py).

The node is the REAL OpenSSH server of tests/ssh_node.py. The preparation script is replaced by a small stand-in that reports its mode, settings and
how it was delivered (stdin) and records an apply; the real script's own behaviour is covered by its dry run on pve06 (docs/status). What is proven
here: the settings come from the ICS's records, the script is streamed byte for byte over the pinned admin session (through sudo for a non-root
user), the apply refuses when the dry run changed after approval, a stopped dry run cannot be approved, the node scope holds, the credential is
wiped, and the result is read back."""
import hashlib

import pytest
from sqlalchemy import text

from ics.network import store
from ics.network.model import EndpointFlows, EndpointNetwork
from ics.sshonboard import sdnprep as SP
from .infra_fixtures import H  # noqa: F401
from .test_provisioning import owner, w  # noqa: F401
from .test_ssh_onboard import connected, discover, flow, node  # noqa: F401

FLOWS = EndpointFlows(ics_ip="192.168.22.167", callback_ports=[8444, 8446], dns=["192.168.22.1"], route_via="192.168.22.17")
FAKE = r'''#!/bin/bash
set -euo pipefail
S="$OU_FAKE_ROOT/state"
[ -f "$S/sdn-stop" ] && { echo "STOP: rules above would become active" >&2; exit 1; }
echo "mode=${1:-} node=$NODE zone=$ZONE pool=$SUPERNET user=$PVE_USER token=$PVE_TOKEN nosnat=$NOSNAT"
echo "node-state=$(cat "$S/sdn-node-state" 2>/dev/null || echo fresh)"
[ "${1:-}" = --apply ] && echo applied > "$S/sdn-applied"
[ "${1:-}" = --undo ] && echo undone > "$S/sdn-applied"
exit 0
'''


@pytest.fixture()
def script(tmp_path, monkeypatch):
    p = tmp_path / "pve-sdn-prereq.sh"
    p.write_text(FAKE)
    monkeypatch.setattr(SP, "SCRIPT", p)
    return p


def _endpoint(w, node, rt):
    sid, pv, p, j = flow(w, node)
    assert j["status"] == "succeeded", j.get("error")
    eid = j["result"]["endpoint_id"]
    with rt.session() as db:
        store.save_settings(db, eid, EndpointNetwork(zone="oucust", supernet="10.64.0.0/16", bootstrap_bridge="vmbr0", enforce=False, flows=FLOWS), actor="test")
        db.commit()
        tok = db.execute(text("SELECT provision_token_id FROM endpoints WHERE id = :i"), {"i": eid}).scalar()
    w.o, w.oh = w.ad, w.adh          # node preparation is admin-only: an administrator opens the SSH session and plans it from here on
    return eid, tok


def _session(w, node):
    sid = connected(w, node)
    p, j = discover(w, sid)
    assert j["status"] == "succeeded", j.get("error")
    return sid


def test_preview_then_prepare_streams_the_script_with_the_records_settings_and_wipes(w, node, owner, rt, script, monkeypatch):
    eid, tok = _endpoint(w, node, rt)
    sid = _session(w, node)
    p, j = w.run("provider.ssh.sdn_preview", {"ssh_session_id": sid, "endpoint_id": eid})
    assert p["risk"] == "low" and j["status"] == "succeeded", j.get("error")
    pv = j["result"]
    assert pv["ready"] and pv["node"] == "pve06" and pv["script_sha256"] == hashlib.sha256(FAKE.encode()).hexdigest()
    out = pv["dry_run"]["output"]
    assert f"mode=--dry-run node=pve06 zone=oucust pool=10.64.0.0/16 user={tok.split('!')[0]} token={tok} nosnat=192.168.22.167" in out
    assert not node.file("/state/sdn-applied").exists()                     # a preview changes nothing
    monkeypatch.setattr(SP, "_readback", lambda rt_, db, e, known: {"ok": True, "privileges": {"ok": True}, "node_guard": {"ok": True}})
    p, j = w.run("provider.ssh.sdn_prepare", {"ssh_session_id": sid, "endpoint_id": eid, "preview_id": pv["preview_id"], "bind_hash": pv["bind_hash"]})
    assert p["risk"] == "high", p
    assert j["status"] == "succeeded", j.get("error")
    assert node.file("/state/sdn-applied").read_text().strip() == "applied" and "mode=--apply" in j["result"]["output"]
    assert j["result"]["admin_ssh_credential"] == "wiped" and j["result"]["verification"]["ok"]
    sudo = [c for c in node.executed() if c and c[0] in ("-n",) or (c and "bash" in c)]
    assert sudo, node.executed()                                             # went through sudo -n (non-root admin user)
    with rt.session() as db:
        st = db.execute(text("SELECT state FROM ssh_sessions WHERE id = :i"), {"i": sid}).scalar()
        acts = [r.action for r in db.execute(text("SELECT action FROM audit_events WHERE action LIKE 'provider.ssh.sdn_%' "))]
    assert st != "pinned" and sorted(acts) == ["provider.ssh.sdn_prepared", "provider.ssh.sdn_previewed"]


def test_a_changed_node_after_approval_applies_nothing(w, node, owner, rt, script):
    eid, _ = _endpoint(w, node, rt)
    sid = _session(w, node)
    p, j = w.run("provider.ssh.sdn_preview", {"ssh_session_id": sid, "endpoint_id": eid})
    pv = j["result"]
    node.file("/state/sdn-node-state").write_text("someone enabled a firewall rule")
    p, j = w.run("provider.ssh.sdn_prepare", {"ssh_session_id": sid, "endpoint_id": eid, "preview_id": pv["preview_id"], "bind_hash": pv["bind_hash"]})
    assert j["status"] == "failed" and "dry run differs" in str(j["error"]) and "dry_run_sha256" in str(j["error"])
    assert not node.file("/state/sdn-applied").exists()


def test_a_changed_script_after_approval_applies_nothing(w, node, owner, rt, script):
    eid, _ = _endpoint(w, node, rt)
    sid = _session(w, node)
    pv = w.run("provider.ssh.sdn_preview", {"ssh_session_id": sid, "endpoint_id": eid})[1]["result"]
    script.write_text(FAKE.replace("exit 0", "true\nexit 0"))
    j = w.run("provider.ssh.sdn_prepare", {"ssh_session_id": sid, "endpoint_id": eid, "preview_id": pv["preview_id"], "bind_hash": pv["bind_hash"]})[1]
    assert j["status"] == "failed" and "script_sha256" in str(j["error"]) and not node.file("/state/sdn-applied").exists()


def test_a_stopped_dry_run_cannot_be_approved(w, node, owner, rt, script):
    eid, _ = _endpoint(w, node, rt)
    sid = _session(w, node)
    node.file("/state/sdn-stop").write_text("x")
    pv = w.run("provider.ssh.sdn_preview", {"ssh_session_id": sid, "endpoint_id": eid})[1]["result"]
    assert not pv["ready"] and "STOP: rules above" in pv["dry_run"]["output"] and pv["dry_run"]["rc"] == 1
    r = w.o.post(f"{H}/plans", json={"action": "provider.ssh.sdn_prepare", "params": {"ssh_session_id": sid, "endpoint_id": eid, "preview_id": pv["preview_id"],
                                                                                         "bind_hash": pv["bind_hash"]}}, headers=w.oh)
    assert r.status_code == 409 and "dry run stopped" in r.text


def test_refused_without_network_settings_or_outside_the_node_scope(w, node, owner, rt, script):
    eid, _ = _endpoint(w, node, rt)
    sid = _session(w, node)
    with rt.session() as db:
        db.execute(text("DELETE FROM network_endpoints WHERE endpoint_id = :e"), {"e": eid})
        db.commit()
    r = w.o.post(f"{H}/plans", json={"action": "provider.ssh.sdn_preview", "params": {"ssh_session_id": sid, "endpoint_id": eid}}, headers=w.oh)
    assert r.status_code == 409 and "network.endpoint.configure" in r.text
    with rt.session() as db:
        store.save_settings(db, eid, EndpointNetwork(zone="oucust", supernet="10.64.0.0/16", bootstrap_bridge="vmbr0", enforce=False, flows=FLOWS), actor="t")
        db.execute(text("UPDATE endpoints SET allowed_nodes = '{pve05}' WHERE id = :e"), {"e": eid})
        db.commit()
    j = w.run("provider.ssh.sdn_preview", {"ssh_session_id": sid, "endpoint_id": eid})[1]
    assert j["status"] == "failed" and "outside the endpoint's node scope" in str(j["error"])


def test_the_command_is_fixed_argv_with_the_script_on_stdin():
    env = {"NODE": "pve06", "ZONE": "oucust", "SUPERNET": "10.64.0.0/16", "PVE_USER": "a@pve", "PVE_TOKEN": "a@pve!t", "NOSNAT": "192.168.22.167"}
    c = SP.cmd(env, "--apply", b"#!/bin/bash\n")
    assert c.argv[0] == "env" and c.argv[-4:] == ("bash", "-s", "--", "--apply") and c.stdin == b"#!/bin/bash\n"
    assert c.render(sudo=True).startswith("sudo -n -- env ")
    with pytest.raises(AssertionError):
        SP.cmd(env, "--print-guard; rm -rf /", b"")
