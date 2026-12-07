"""Agent runbooks net.readdress / net.readdress.confirm (P2.10): closed schema, registration, and the root helper's confirm-or-revert state
machine against temporary directories (no command runs: the helper's _run is replaced by a recorder)."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent import nethelper as nh  # noqa: E402
from ou_agent import netspec as n  # noqa: E402
from ou_agent import runbooks  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

from ics.guest import agentcall  # noqa: E402

MAC = "bc:24:11:aa:bb:01"
STATIC = {"mac": MAC, "mode": "static", "address": "10.64.1.10/24", "gateway": "10.64.1.1", "dns": ["192.168.22.1"], "revert_seconds": 120}


def test_registered_and_implied():
    for r in n.NET_RUNBOOKS:
        assert r in c.CFG_RUNBOOKS and r in c.CHECKS and r in h.DISPATCH and r in agentcall.GUEST_RUNBOOKS
    # every deployment VM carries cfg.hosts, so every one of them can be moved; a VM without it does not get the runbook
    assert {"net.readdress", "net.readdress.confirm"} <= set(c.with_implied({"cfg.hosts": {"enabled": True}}))
    assert "net.readdress" not in c.with_implied({"service.status": {"units": ["x"]}})


def test_validation_static_ok_and_normalised():
    p = n.check_readdress({**STATIC, "mac": MAC.upper()})
    assert p["mac"] == MAC and p["apply_delay_seconds"] == 5 and p["address"] == "10.64.1.10/24"


@pytest.mark.parametrize("bad", [
    {"mac": "bc:24:11:aa:bb"}, {"mac": "00:00:00:00:00:00"}, {"mode": "manual"}, {"revert_seconds": 59}, {"revert_seconds": 601},
    {"revert_seconds": True}, {"apply_delay_seconds": 1}, {"address": "10.64.1.10"}, {"address": "10.64.1.0/24"}, {"address": "10.64.1.255/24"},
    {"address": "10.64.1.10/31"}, {"address": "127.0.0.2/8"}, {"gateway": "10.64.2.1"}, {"gateway": "10.64.1.10"}, {"dns": []},
    {"dns": ["1.1.1.1"] * 4}, {"dns": ["x"]}, {"dns": ["1.1.1.1", "1.1.1.1"]}, {"address": "10.64.1.10/24\nDNS=6.6.6.6"},
    {"extra": 1}])
def test_validation_rejects(bad):
    with pytest.raises(Reject):
        n.check_readdress({**STATIC, **bad})


def test_validation_dhcp_mode():
    assert n.check_readdress({"mac": MAC, "mode": "dhcp", "revert_seconds": 60})["mode"] == "dhcp"
    with pytest.raises(Reject):
        n.check_readdress({"mac": MAC, "mode": "dhcp", "revert_seconds": 60, "address": "10.64.1.10/24"})
    with pytest.raises(Reject):
        n.check_readdress({k: v for k, v in STATIC.items() if k != "dns"})


def test_confirm_validation():
    assert n.check_confirm({"id": "0123456789abcdef"}) == {"id": "0123456789abcdef"}
    for bad in ({"id": "xyz"}, {"id": "0123456789abcdef", "x": 1}, {}, {"id": 5}):
        with pytest.raises(Reject):
            n.check_confirm(bad)


def test_render_networkd_file():
    p = n.check_readdress(STATIC)
    body = n.render_network(p)
    assert f"MACAddress={MAC}" in body and "Address=10.64.1.10/24" in body and "Gateway=10.64.1.1" in body and "DNS=192.168.22.1" in body
    assert n.render_network(n.check_readdress({"mac": MAC, "mode": "dhcp", "revert_seconds": 60})) is None
    assert n.NETWORK_FILE < "10-ou-dhcp.network" and n.NETWORK_FILE < "10-netplan-eth0.network"   # sorts before the image's DHCP file


def test_change_id_stable_and_timer_independent():
    a = n.check_readdress(STATIC)
    b = n.check_readdress({**STATIC, "revert_seconds": 300, "apply_delay_seconds": 9})
    assert n.change_id(a) == n.change_id(b) and n.ID_RE.fullmatch(n.change_id(a))
    assert n.change_id(a) != n.change_id(n.check_readdress({**STATIC, "address": "10.64.1.11/24"}))


@pytest.fixture
def guest(tmp_path, monkeypatch):
    sysnet = tmp_path / "sys"
    (sysnet / "eth0").mkdir(parents=True)
    (sysnet / "eth0" / "address").write_text(MAC + "\n")
    (sysnet / "lo").mkdir()
    (sysnet / "lo" / "address").write_text("00:00:00:00:00:00\n")
    netd = tmp_path / "netd"
    netd.mkdir()
    (netd / "10-ou-dhcp.network").write_text("[Match]\nType=ether\n[Network]\nDHCP=yes\n")
    monkeypatch.setattr(nh, "SYS_NET", str(sysnet))
    monkeypatch.setattr(nh, "NETD_DIR", str(netd))
    monkeypatch.setattr(nh, "CLOUD_DIR", str(tmp_path / "cloud"))
    monkeypatch.setattr(nh, "STATE_DIR", str(tmp_path / "state"))
    calls = []

    class R:
        returncode, stdout, stderr = 0, "", ""

    def run(argv, what, check=True):
        calls.append(argv)
        return R()
    monkeypatch.setattr(nh, "_run", run)
    return {"netd": netd, "cloud": tmp_path / "cloud", "calls": calls, "state": tmp_path / "state"}


def _vnet(g):
    return g["netd"] / n.NETWORK_FILE


def test_stage_schedules_revert_before_apply_and_changes_nothing(guest):
    p = n.check_readdress(STATIC)
    r = nh.net_readdress(p)
    assert r["status"] == "staged" and r["interface"] == "eth0" and r["revert_in_seconds"] == 125 and r["address"] == "10.64.1.10"
    units = [a[4] for a in guest["calls"]]
    assert units == [f"--unit=ou-net-revert-{r['id']}", f"--unit=ou-net-apply-{r['id']}"]
    assert all(a[0] == "/usr/bin/systemd-run" and a[-2:] in (["revert", r["id"]], ["apply", r["id"]]) for a in guest["calls"])
    assert not _vnet(guest).exists()                     # nothing applied while the answer is still on its way
    assert oct(os.stat(guest["state"]).st_mode & 0o777) == "0o700"
    # a retry of the same target is idempotent; another target while one is pending is refused
    assert nh.net_readdress(p)["status"] == "pending"
    with pytest.raises(nh.Failed):
        nh.net_readdress(n.check_readdress({**STATIC, "address": "10.64.1.11/24"}))


def test_apply_then_confirm(guest):
    r = nh.net_readdress(n.check_readdress(STATIC))
    with pytest.raises(nh.Failed):
        nh.net_confirm({"id": r["id"]})                  # not applied yet: confirming would lock in an untested address
    assert nh.main(["apply", r["id"]]) == 0
    assert "Address=10.64.1.10/24" in _vnet(guest).read_text()
    assert ["/usr/bin/networkctl", "reconfigure", "eth0"] in guest["calls"]
    c1 = nh.net_confirm({"id": r["id"]})
    assert c1 == {"id": r["id"], "status": "confirmed", "already": False}
    assert ["/usr/bin/systemctl", "stop", f"ou-net-revert-{r['id']}.timer"] in guest["calls"]
    assert "config: disabled" in (guest["cloud"] / n.CLOUD_CFG).read_text()
    assert nh.net_confirm({"id": r["id"]})["already"] is True        # a retried confirm is harmless
    assert nh.main(["revert", r["id"]]) == 0                           # a late revert after the confirm does nothing
    assert _vnet(guest).exists()
    assert nh.net_readdress(n.check_readdress(STATIC))["status"] == "unchanged"


def test_revert_restores_previous_state(guest):
    r = nh.net_readdress(n.check_readdress(STATIC))
    nh.main(["apply", r["id"]])
    assert nh.main(["revert", r["id"]]) == 0
    assert not _vnet(guest).exists()                     # back to the image's DHCP file
    with pytest.raises(nh.Failed):
        nh.net_confirm({"id": r["id"]})                  # the ICS must learn that it was reverted
    st = json.loads((guest["state"] / "state.json").read_text())
    assert "pending" not in st and st["history"][-1]["result"] == "reverted"


def test_revert_of_static_to_static_restores_old_file_and_dhcp_mode_removes(guest):
    _vnet(guest).write_text("old\n")
    r = nh.net_readdress(n.check_readdress({**STATIC, "address": "10.64.1.20/24"}))
    nh.main(["apply", r["id"]])
    nh.main(["revert", r["id"]])
    assert _vnet(guest).read_text() == "old\n"
    d = nh.net_readdress(n.check_readdress({"mac": MAC, "mode": "dhcp", "revert_seconds": 60}))
    nh.main(["apply", d["id"]])
    assert not _vnet(guest).exists()
    nh.net_confirm({"id": d["id"]})
    assert not (guest["cloud"] / n.CLOUD_CFG).exists()


def test_revert_before_apply_cancels_apply(guest):
    r = nh.net_readdress(n.check_readdress(STATIC))
    nh.main(["revert", r["id"]])
    assert ["/usr/bin/systemctl", "stop", f"ou-net-apply-{r['id']}.timer"] in guest["calls"]
    assert nh.main(["apply", r["id"]]) == 0 and not _vnet(guest).exists()


def test_tampered_state_is_not_applied(guest):
    r = nh.net_readdress(n.check_readdress(STATIC))
    sp = guest["state"] / "state.json"
    st = json.loads(sp.read_text())
    st["pending"]["params"]["address"] = "10.64.1.10/24\nDNS=6.6.6.6"
    sp.write_text(json.dumps(st))
    assert nh.main(["apply", r["id"]]) == 1 and not _vnet(guest).exists()


def test_mac_must_match_exactly_one_interface(guest):
    with pytest.raises(nh.Failed):
        nh.net_readdress(n.check_readdress({**STATIC, "mac": "bc:24:11:aa:bb:02"}))


def test_main_usage():
    assert nh.main(["apply"]) == 2 and nh.main(["run", "0123456789abcdef"]) == 2 and nh.main(["apply", "../../etc"]) == 2


def test_helper_dispatch_requires_allowlist(guest):
    req = {"action": "net.readdress", "params": STATIC}
    with pytest.raises(Reject):
        h.handle(req, {"runbooks": {}})
    out = h.handle(req, {"runbooks": {"cfg.hosts": {"enabled": True}}})
    assert out["status"] == "staged"


def test_agent_advertises_and_validates():
    conf = {"listen": {"address": "0.0.0.0", "port": 8443}, "runbooks": {"cfg.hosts": {"enabled": True}}}
    cfg = runbooks.validate_config(json.loads(json.dumps(conf)))
    caps = runbooks.capabilities(cfg)
    assert caps["net.readdress"] == {"enabled": True} and caps["net.readdress.confirm"] == {"enabled": True}
    assert runbooks.check_allowed(cfg, "net.readdress", STATIC)["address"] == "10.64.1.10/24"
    with pytest.raises(Reject):
        runbooks.check_allowed(cfg, "net.readdress", {**STATIC, "gateway": "8.8.8.8"})


# ---------------------------------------------------------------------------------------------------- security review 9, L3
def test_r9_l3_a_change_left_pending_by_a_reboot_is_reverted_at_boot(guest):
    _vnet(guest).write_text("old\n")
    r = nh.net_readdress(n.check_readdress({**STATIC, "address": "10.64.1.20/24"}))
    nh.main(["apply", r["id"]])
    assert "10.64.1.20" in _vnet(guest).read_text()
    # reboot inside the confirm window: the transient revert timer is gone; ou-net-recover.service runs before systemd-networkd
    guest["calls"].clear()
    assert nh.main(["recover"]) == 0
    assert _vnet(guest).read_text() == "old\n"
    st = json.loads((guest["state"] / "state.json").read_text())
    assert "pending" not in st and st["history"][-1]["result"] == "reverted_at_boot" and st["history"][-1]["id"] == r["id"]
    with pytest.raises(nh.Failed):
        nh.net_confirm({"id": r["id"]})                  # the ICS's late confirm learns it was reverted (and moves the VM back)
    assert nh.main(["recover"]) == 0                     # nothing pending: a no-op
    # staged but never applied (apply timer lost too): dropped, the file untouched
    r2 = nh.net_readdress(n.check_readdress(STATIC))
    assert nh.main(["recover"]) == 0 and _vnet(guest).read_text() == "old\n"
    assert nh.main(["apply", r2["id"]]) == 0 and _vnet(guest).read_text() == "old\n"
    # a confirmed change is never touched
    r3 = nh.net_readdress(n.check_readdress(STATIC))
    nh.main(["apply", r3["id"]])
    nh.net_confirm({"id": r3["id"]})
    assert nh.main(["recover"]) == 0 and "Address=10.64.1.10/24" in _vnet(guest).read_text()


def test_r9_l3_recover_unit_runs_before_networkd_and_ships_enabled():
    base = os.path.join(os.path.dirname(__file__), "..", "agent", "deploy")
    unit = open(os.path.join(base, "ou-net-recover.service")).read()
    assert "Before=systemd-networkd.service" in unit and "DefaultDependencies=no" in unit and "nethelper recover" in unit
    assert "User=root" in unit and "WantedBy=sysinit.target" in unit
    deb = open(os.path.join(os.path.dirname(__file__), "..", "..", "blueprints", "build", "guest-image", "agent-deb", "build-deb.sh")).read()
    assert "sysinit.target.wants/ou-net-recover.service" in deb
    assert "ou-net-recover.service" in open(os.path.join(base, "install-agent.sh")).read()
    import ou_agent
    cat = open(os.path.join(os.path.dirname(__file__), "..", "..", "blueprints", "catalog", "components", "monitoring-agent.yaml")).read()
    assert ou_agent.__version__ == "0.10.19" and 'version: "0.10.19-ou38"' in cat
