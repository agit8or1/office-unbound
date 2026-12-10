"""Incoming-mail filtering on the groupware VM (agent 0.10.6, cfg.gromox `filter`): rspamd as the first Postfix milter, ClamAV behind it,
spam filed into Junk by gromox (lda_junk_rules), a virus or a certain spam refused at the door."""
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

from ics.deploy import configure  # noqa: E402
from ics.deploy.catalog import load_catalog  # noqa: E402

from .test_desktop_server import _ctx  # noqa: E402


def _gromox_params(monkeypatch, features, memory_mb=8192):
    monkeypatch.setattr(configure, "dkim_key", lambda rt, dep, t=None: "k")
    ctx = _ctx(monkeypatch, features)
    for v in ctx.plan.get("vms", []):
        v["memory_mb"] = memory_mb
    return next(r["params"] for r in configure.groupware_runbooks(ctx, "gw") if r["runbook"] == "cfg.gromox")


def test_the_filter_is_sent_only_to_agents_that_run_it_and_antivirus_needs_the_memory(monkeypatch):
    assert "filter" not in _gromox_params(monkeypatch, ["brand_fonts", "client_document"])          # older closed schema would refuse it
    g = _gromox_params(monkeypatch, ["brand_fonts", "client_document", "mail_filter"])
    assert g["filter"] == {"antivirus": True} and c.check_gromox(g, {"enabled": True})["filter"] == {"antivirus": True}
    assert configure.mail_filter({"vms": [{"name": "gw", "memory_mb": 2048}]}, "gw") == {"antivirus": False}
    assert configure.mail_filter({"vms": [{"name": "gw", "memory_mb": 3072}]}, "gw") == {"antivirus": True}
    assert "mail_filter" in c.FEATURES["cfg.gromox"] and configure.FILTER_FEATURE == "mail_filter"


@pytest.mark.parametrize("bad", [{}, {"antivirus": "yes"}, {"antivirus": 1}, {"antivirus": True, "reject": 5}])
def test_the_agent_refuses_filter_parameters_outside_its_schema(bad):
    with pytest.raises(Reject):
        c.check_filter(bad)


def _fake(tmp_path, monkeypatch):
    runs = []
    x = types.SimpleNamespace(run=lambda argv, **k: runs.append(argv) or types.SimpleNamespace(returncode=0, stdout="install ok installed"))
    monkeypatch.setattr(h, "RSPAMD_LOCAL", str(tmp_path / "local.d"))
    real = h.atomic_write
    monkeypatch.setattr(h, "atomic_write", lambda p, d, m, *a: real(str(tmp_path / "units" / os.path.basename(p)) if p.startswith("/etc/systemd") else p,
                                                                    d, m, os.getuid(), os.getgid()))
    return runs, x


def test_the_agent_configures_rspamd_and_clamav_and_postfix_scans_before_signing(tmp_path, monkeypatch):
    runs, x = _fake(tmp_path, monkeypatch)
    units, later = h._filter({"antivirus": True}, x)
    assert units == ["rspamd", "clamav-freshclam", "ou-clamd-start.path"] and later == ["clamav-daemon"]
    ld = tmp_path / "local.d"
    actions = (ld / "actions.conf").read_text()
    assert "reject = 15;" in actions and "add_header = 6;" in actions and "greylist = null;" in actions
    assert "enabled = false;" in (ld / "greylist.conf").read_text()
    proxy = (ld / "worker-proxy.inc").read_text()
    assert "milter = yes;" in proxy and 'bind_socket = "127.0.0.1:11332";' in proxy          # local only, never on a public address
    assert '"127.0.0.1:11334"' in (ld / "worker-controller.inc").read_text()
    av = (ld / "antivirus.conf").read_text()
    assert 'servers = "/run/clamav/clamd.ctl";' in av and 'action = "reject";' in av and 'type = "clamav";' in av
    assert "PathExistsGlob=/var/lib/clamav/main.c[vl]d" in (tmp_path / "units" / "ou-clamd-start.path").read_text()
    h._milters({"domain": "e"}, {"antivirus": True}, x)
    pc = runs[-1]
    assert "smtpd_milters=inet:127.0.0.1:11332,inet:127.0.0.1:8891" in pc        # rspamd first, then OpenDKIM
    assert "non_smtpd_milters=inet:127.0.0.1:8891" in pc and "milter_default_action=accept" in pc   # a filter outage never stops mail


def test_rspamd_only_and_off_stop_what_is_not_wanted(tmp_path, monkeypatch):
    runs, x = _fake(tmp_path, monkeypatch)
    h._filter({"antivirus": True}, x)
    units, later = h._filter({"antivirus": False}, x)
    assert units == ["rspamd"] and later == [] and not (tmp_path / "local.d" / "antivirus.conf").exists()
    assert ["systemctl", "disable", "--now", "clamav-daemon"] == [os.path.basename(runs[-3][0]), *runs[-3][1:]]
    runs.clear()
    assert h._filter(None, x) == ([], [])
    assert {a[-1] for a in runs} == {"rspamd", "clamav-daemon", "clamav-freshclam", "ou-clamd-start.path"}
    h._milters(None, None, x)
    assert "smtpd_milters=" in runs[-1] and "non_smtpd_milters=" in runs[-1]


def test_spam_is_filed_into_junk_only_when_filtering():
    p = {"ldap_host": "ldap.e.example", "bind_password": "x", "domain": "e.example"}
    assert "lda_junk_rules=X-Spam=Yes" not in h._gx_files(p, "mail.e.example", "pw", "dc=e")["gromox.cfg"]
    assert "lda_junk_rules=X-Spam=Yes\n" in h._gx_files({**p, "filter": {"antivirus": True}}, "mail.e.example", "pw", "dc=e")["gromox.cfg"]
    # P1.17: a message parked in the delivery retry queue is logged (info level), not silent
    assert "\nlda_log_level=6\n" in h._gx_files(p, "mail.e.example", "pw", "dc=e")["gromox.cfg"]


def test_running_deployments_get_the_filter_with_their_next_change():
    g = load_catalog().components["groupware"]
    assert g.config_revision >= 4
    pk = {a.package: a.version for a in g.artifacts if a.kind == "package"}
    assert pk["rspamd"] == "3.8.1-1ubuntu3" and pk["clamav-daemon"] == pk["clamav-freshclam"] == "1.5.4+dfsg-0ubuntu0.24.04.1"
