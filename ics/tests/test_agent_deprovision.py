"""Deprovisioning runbooks of agent 0.10.12 (roadmap P1.8; ou_agent lcspec.py / lchelper.py): closed schemas, registration, and the root
helper's behaviour against in-memory stand-ins for Keycloak's admin API, OpenCloud's auth-app API, the gromox event bus, redis and MariaDB."""
import json
import os
import socket
import sys
import threading

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import __version__  # noqa: E402
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent import firstboot, lchelper as lc, lcspec, runbooks  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

from ics.deploy import configure  # noqa: E402
from ics.guest import agentcall  # noqa: E402

from .test_desktop_server import _ctx  # noqa: E402

PW = "A" * 24
MAIL = "jane@acme.example"


# ---------------------------------------------------------------- registration and version
def test_registered_everywhere_and_implied_by_the_role_markers():
    assert __version__ == "0.10.28"
    for r in lcspec.LC_RUNBOOKS:
        assert r in c.CFG_RUNBOOKS and r in c.CHECKS and r in h.DISPATCH and r in agentcall.GUEST_RUNBOOKS and r in firstboot.RUNBOOKS
    # VMs created before 0.10.12 get them with the agent update: the allowlist of a role implies them, nothing else does
    assert set(c.with_implied({"cfg.ldap_list": {"enabled": True}})) >= {"cfg.kc_logout"}
    assert "cfg.gw_wipe" not in c.with_implied({"cfg.ldap_list": {"enabled": True}})
    gw = c.with_implied({"cfg.gromox": {"enabled": True}})
    assert {"cfg.gw_sessions", "cfg.gw_devices", "cfg.gw_wipe"} <= set(gw) and "cfg.kc_logout" not in gw
    assert "cfg.oc_revoke" in c.with_implied({"podman.deploy_unit": {"enabled": True}})
    cfg = runbooks.validate_config({"runbooks": {"cfg.hosts": {"enabled": True}, "cfg.gromox": {"enabled": True}}})
    assert "cfg.gw_wipe" in runbooks.capabilities(cfg) and "eas_wipe" in runbooks.capabilities(cfg)["cfg.gromox"]["features"]
    # the wipe contract service ships inside the agent package (build-deb copies deploy/), where cfg.gromox installs it from
    assert os.path.isfile(os.path.join(h.WIPE_SRC, "ou-wipe-api")) and os.path.isfile(os.path.join(h.WIPE_SRC, "ou-wipe-api.service"))


def test_catalog_pin_and_versions_follow_the_agent():
    root = os.path.join(os.path.dirname(__file__), "..", "..")
    assert json.load(open(os.path.join(root, "VERSIONS.json")))["components"]["node_agent"] == __version__
    assert f'version: "{__version__}-ou47"' in open(os.path.join(root, "blueprints/catalog/components/monitoring-agent.yaml")).read()


# ---------------------------------------------------------------- schemas
def _chk(a, p):
    return c.CHECKS[a](p, {"enabled": True})


def test_valid_params_pass_unchanged():
    for a, p in (("cfg.kc_logout", {"realm": "ou", "username": "jane.doe", "admin_password": PW}),
                 ("cfg.oc_revoke", {"uid": "jane"}), ("cfg.gw_sessions", {"mail": MAIL}), ("cfg.gw_devices", {"mail": MAIL}),
                 ("cfg.gw_wipe", {"mail": MAIL, "devices": ["ANDROIDC123", "abc"]})):
        assert _chk(a, dict(p)) == p


@pytest.mark.parametrize("a,p", [
    ("cfg.kc_logout", {"realm": "ou", "username": "jane", "admin_password": "short"}),
    ("cfg.kc_logout", {"realm": "../master", "username": "jane", "admin_password": PW}),
    ("cfg.kc_logout", {"realm": "ou", "username": "*", "admin_password": PW}),
    ("cfg.kc_logout", {"realm": "ou", "username": "jane", "admin_password": PW, "all": True}),
    ("cfg.oc_revoke", {"uid": "jane\n"}), ("cfg.oc_revoke", {"uid": "jane", "token": "x"}), ("cfg.oc_revoke", {}),
    ("cfg.gw_sessions", {"mail": "jane"}), ("cfg.gw_sessions", {"mail": "a@b@acme.example"}), ("cfg.gw_sessions", {"mail": "* *@acme.example"}),
    ("cfg.gw_sessions", {"mail": "jane@acme.example\r\nUSER-KICK x"}),
    ("cfg.gw_devices", {"mail": MAIL, "all": True}),
    ("cfg.gw_wipe", {"mail": MAIL, "devices": []}), ("cfg.gw_wipe", {"mail": MAIL}), ("cfg.gw_wipe", {"mail": MAIL, "devices": "abc"}),
    ("cfg.gw_wipe", {"mail": MAIL, "devices": ["a", "a"]}), ("cfg.gw_wipe", {"mail": MAIL, "devices": ["a|-|b"]}),
    ("cfg.gw_wipe", {"mail": MAIL, "devices": [f"d{i}" for i in range(21)]}),
])
def test_refusals(a, p):
    with pytest.raises(Reject):
        _chk(a, p)


def test_gromox_eas_wipe_parameter_is_closed():
    good = {"token": "t" * 40, "db_password": "p" * 20}
    assert lcspec.check_eas_wipe(dict(good)) == good
    for bad in ({**good, "token": "t" * 20}, {**good, "db_password": "a'b" * 8}, {**good, "port": 1}, {"token": "t" * 40}):
        with pytest.raises(Reject):
            lcspec.check_eas_wipe(bad)


def test_the_ics_sends_eas_wipe_only_to_agents_that_serve_it_and_never_audits_it(monkeypatch):
    g = next(r["params"] for r in configure.groupware_runbooks(_ctx(monkeypatch, ["brand_fonts", "client_document"]), "gw") if r["runbook"] == "cfg.gromox")
    assert "eas_wipe" not in g
    from ics import experimental
    monkeypatch.setattr(experimental, "_enabled", frozenset())   # remote wipe off (the default): an agent that serves it still gets nothing,
    g = next(r["params"] for r in configure.groupware_runbooks(_ctx(monkeypatch, ["brand_fonts", "client_document", "eas_wipe"]), "gw")
             if r["runbook"] == "cfg.gromox")                    # so an agent update never switches ActiveSync provisioning on by itself
    assert "eas_wipe" not in g
    monkeypatch.setattr(experimental, "_enabled", frozenset({"remote-wipe"}))
    g = next(r["params"] for r in configure.groupware_runbooks(_ctx(monkeypatch, ["brand_fonts", "client_document", "eas_wipe"]), "gw")
             if r["runbook"] == "cfg.gromox")
    assert set(g["eas_wipe"]) == {"token", "db_password"} and c.check_gromox(g, {"enabled": True})["eas_wipe"] == g["eas_wipe"]
    red = configure.redact("cfg.gromox", g)
    assert red["eas_wipe"] == {"token": "[redacted]", "db_password": "[redacted]"}
    x = h.Ctx(g)
    assert g["eas_wipe"]["token"] in x.secrets and x.scrub("e " + g["eas_wipe"]["token"]) == "e ***"


# ---------------------------------------------------------------- fake executor
class X(h.Ctx):
    """Ctx whose commands are answered by `handlers` (argv[0] basename -> fn(argv, input) -> (rc, stdout))."""
    def __init__(self, handlers):
        super().__init__({})
        self.handlers, self.calls = handlers, []

    def run(self, argv, input=None, env=None, timeout=300, check=True, what=None):
        self.calls.append(list(argv))
        rc, out = self.handlers[os.path.basename(argv[0])](argv, input)
        r = type("R", (), {"returncode": rc, "stdout": out, "stderr": ""})()
        if check and rc:
            raise h.Failed(f"{what} failed")
        return r


class Redis:
    def __init__(self, data=None):
        self.h = {k: dict(v) for k, v in (data or {}).items()}

    def __call__(self, argv, input):
        a = argv[2:]   # redis-cli --raw <cmd> ...
        if a[0] == "HKEYS":
            return 0, "\n".join(self.h.get(a[1], {})) + "\n"
        if a[0] == "HGET":
            return 0, self.h.get(a[1], {}).get(a[2], "") + "\n"
        if a[0] == "HSET":
            self.h.setdefault(a[1], {})[a[2]] = a[3]
            return 0, "0\n"
        if a[0] == "HDEL":
            return 0, str(int(self.h.get(a[1], {}).pop(a[2], None) is not None)) + "\n"
        raise AssertionError(a)


# ---------------------------------------------------------------- cfg.kc_logout
class KC:
    def __init__(self, users, sessions, consents, sticky=False):
        self.users, self.sessions, self.consents, self.sticky, self.calls = users, sessions, consents, sticky, []

    def __call__(self, method, path, token=None, body=None, form=None, ok=(200, 201, 204)):
        self.calls.append((method, path.split("?")[0]))
        if path.endswith("/token"):
            assert form["password"] == PW and form["client_id"] == "admin-cli"
            return {"access_token": "tok"}
        if method == "GET" and "/users?" in path:
            return self.users
        if method == "GET" and path.endswith("/sessions"):
            return [{}] * self.sessions
        if method == "POST" and path.endswith("/logout"):
            if not self.sticky:
                self.sessions = 0
            return None
        if method == "GET" and path.endswith("/consents"):
            return [{"clientId": x} for x in self.consents]
        if method == "DELETE" and "/consents/" in path:
            self.consents.remove(path.rsplit("/", 1)[1])
            return None
        raise AssertionError((method, path))


def test_kc_logout_ends_sessions_and_offline_tokens(monkeypatch):
    kc = KC([{"id": "u-1", "username": "jane"}, {"id": "u-2", "username": "jane2"}], 2, ["ou-portal", "OpenCloudDesktop"])
    monkeypatch.setattr(h, "_kc", kc)
    monkeypatch.setattr(h, "_kc_ready", lambda deadline=0: None)
    out = lc.kc_logout({"realm": "ou", "username": "jane", "admin_password": PW}, X({}))
    assert out == {"username": "jane", "found": True, "sessions_ended": 2, "consents_revoked": ["ou-portal", "OpenCloudDesktop"], "remaining_sessions": 0}
    assert ("POST", "/admin/realms/ou/users/u-1/logout") in kc.calls and not any("u-2" in p for _, p in kc.calls)
    # idempotent: a second run finds nothing left to end
    out = lc.kc_logout({"realm": "ou", "username": "jane", "admin_password": PW}, X({}))
    assert out["sessions_ended"] == 0 and out["consents_revoked"] == []


def test_kc_logout_unknown_person_and_a_surviving_session(monkeypatch):
    monkeypatch.setattr(h, "_kc_ready", lambda deadline=0: None)
    monkeypatch.setattr(h, "_kc", KC([], 0, []))
    assert lc.kc_logout({"realm": "ou", "username": "jane", "admin_password": PW}, X({}))["found"] is False
    monkeypatch.setattr(h, "_kc", KC([{"id": "u-1", "username": "jane"}], 1, [], sticky=True))
    with pytest.raises(h.Failed, match="still holds 1 session"):
        lc.kc_logout({"realm": "ou", "username": "jane", "admin_password": PW}, X({}))


# ---------------------------------------------------------------- cfg.oc_revoke
@pytest.fixture(autouse=True)
def _no_service_user(monkeypatch):
    monkeypatch.setattr(h, "svc_env", lambda: {"HOME": "/var/lib/ou-svc"})   # podman runs as ou-svc on a VM; here the commands are answered


def _oc(tmp_path, env_lines, create_out=(0, "token: cold blue river stone\n"), exists=0):
    (tmp_path / "ou.env").write_text("\n".join(env_lines) + "\n")
    calls = []

    def podman(argv, input):
        calls.append(argv)
        i = argv.index(h.BIN["podman"])
        sub = argv[i + 1:]
        if sub[:2] == ["container", "exists"]:
            return exists, ""
        if sub[:2] == ["volume", "inspect"]:
            return 0, str(tmp_path) + "\n"
        if sub[0] == "exec":
            assert sub[1:4] == [lc.OC_CONTAINER, lc.OC_ENTRYPOINT, "auth-app"] and "--user-name" in sub
            return create_out
        raise AssertionError(sub)
    return X({"runuser": podman}), calls


class OCApi:
    def __init__(self, ids):
        import time
        from datetime import datetime, timezone
        far = datetime.fromtimestamp(time.time() + 86400 * 30, timezone.utc).isoformat()
        soon = datetime.fromtimestamp(time.time() + lc.OC_TEMP_TTL, timezone.utc).isoformat()
        self.tokens = [{"token": i, "expiration_date": far} for i in ids] + [{"token": "temp", "expiration_date": soon}]
        self.deleted, self.temp_alive = [], True

    def __call__(self, method, path):
        if not self.temp_alive:
            return 401, b""
        if method == "GET":
            return 200, json.dumps(self.tokens).encode()
        tid = path.split("token=")[1]
        self.deleted.append(tid)
        self.tokens = [t for t in self.tokens if t["token"] != tid]
        if tid == "temp":
            self.temp_alive = False
        return 200, b""


def test_oc_revoke_reports_that_the_deployed_opencloud_has_no_app_tokens(tmp_path):
    tpl = open(os.path.join(configure.catalog_dir(), "templates", "files", "opencloud.env")).read()
    x, calls = _oc(tmp_path, [ln for ln in tpl.splitlines()])
    out = lc.oc_revoke({"uid": "jane"}, x)
    assert out["app_tokens_enabled"] is False and out["revoked"] == 0 and "no app token can exist" in out["note"]
    assert not any("exec" in a for a in calls)            # nothing was minted


def test_oc_revoke_deletes_every_token_and_the_temporary_one_last(tmp_path):
    x, _ = _oc(tmp_path, ["OC_URL=https://cloud.acme.example", "OC_ADD_RUN_SERVICES=auth-app", "PROXY_ENABLE_APP_AUTH=true",
                          "PROXY_HTTP_ADDR=127.0.0.1:9200"])
    api = OCApi(["a1", "a2", "a3"])
    out = lc.oc_revoke({"uid": "jane"}, x, http=api)
    assert out["resolved"] is True and out["listed"] == 4 and out["revoked"] == 3 and out["remaining"] == 0 and out["temp_token_dead"]
    assert api.deleted == ["a1", "a2", "a3", "temp"]
    assert "cold blue river stone" in x.secrets and "cold blue river stone" not in json.dumps(out)   # never reported, always scrubbed


def test_oc_revoke_locked_person_unresolvable_and_proxy_without_app_auth(tmp_path):
    x, _ = _oc(tmp_path, ["OC_ADD_RUN_SERVICES=auth-app", "PROXY_ENABLE_APP_AUTH=true"], create_out=(1, ""))
    out = lc.oc_revoke({"uid": "jane"}, x)
    assert out["resolved"] is False and out["revoked"] == 0 and "locked" in out["note"]
    x, _ = _oc(tmp_path, ["OC_ADD_RUN_SERVICES=auth-app"])
    with pytest.raises(h.Failed, match="PROXY_ENABLE_APP_AUTH"):
        lc.oc_revoke({"uid": "jane"}, x)
    x, _ = _oc(tmp_path, [], exists=1)
    with pytest.raises(h.Failed, match="does not run"):
        lc.oc_revoke({"uid": "jane"}, x)


def test_oc_revoke_fails_when_a_token_survives(tmp_path):
    x, _ = _oc(tmp_path, ["OC_ADD_RUN_SERVICES=auth-app", "PROXY_ENABLE_APP_AUTH=true"])
    api = OCApi(["a1"])
    real = api.__call__

    def sticky(method, path):
        if method == "DELETE" and "a1" in path:
            return 200, b""     # claims success but keeps it
        return real(method, path)
    with pytest.raises(h.Failed, match="not fully revoked"):
        lc.oc_revoke({"uid": "jane"}, x, http=sticky)


# ---------------------------------------------------------------- cfg.gw_sessions
def _event_server(path, log):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        f = conn.makefile("rw", newline="")
        f.write("OK\r\n")
        f.flush()
        while True:
            line = f.readline()
            if not line or line.strip() == "QUIT":
                break
            log.append(line.strip())
            f.write("TRUE\r\n")
            f.flush()
        conn.close()
        srv.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return t


def test_gw_sessions_kicks_imap_and_ends_only_this_persons_running_activesync_requests(tmp_path, monkeypatch):
    sock = tmp_path / "event.sock"
    log = []
    _event_server(sock, log)
    monkeypatch.setattr(lc, "EVENT_SOCK", str(sock))
    monkeypatch.setattr(lc.imap_kick, "__defaults__", (str(sock), 1.0))
    r = Redis({lc.PING_HASH: {"DEV1|-|jane@acme.example": json.dumps({"pid:11": 100.5}), "DEV2|-|JANE": json.dumps({"pid:12": 101.0}),
                              "DEV3|-|bob@acme.example": json.dumps({"pid:13": 99.0}), "DEV4|-|jane@acme.example": json.dumps({}),
                              "DEV5|-|janet@acme.example": json.dumps({"pid:14": 99.0})}})
    x = X({"redis-cli": r, "journalctl": lambda a, i: (0, "imap: USER-KICK received for jane@acme.example\n")})
    out = lc.gw_sessions({"mail": MAIL}, x)
    assert log == ["ID ou-ics", "USER-KICK jane@acme.example *"]
    assert out["imap"] == {"kick_sent": True, "acknowledged": True} and out["activesync"]["requests_signalled"] == 2
    p = r.h[lc.PING_HASH]
    for k in ("DEV1|-|jane@acme.example", "DEV2|-|JANE"):
        v = json.loads(p[k])
        assert lc.END_MARK in v and v[lc.END_MARK] > max(t for kk, t in v.items() if kk != lc.END_MARK)   # newer than the running request
    for k in ("DEV3|-|bob@acme.example", "DEV4|-|jane@acme.example", "DEV5|-|janet@acme.example"):
        assert lc.END_MARK not in json.loads(p[k])                     # another person, no running request, a look-alike name


def test_gw_sessions_without_an_acknowledgement_fails_loudly(tmp_path, monkeypatch):
    sock = tmp_path / "event.sock"
    _event_server(sock, [])
    monkeypatch.setattr(lc.imap_kick, "__defaults__", (str(sock), 0.3))
    x = X({"redis-cli": Redis(), "journalctl": lambda a, i: (0, "")})
    with pytest.raises(h.Failed, match="patch 0002"):
        lc.gw_sessions({"mail": MAIL}, x)
    monkeypatch.setattr(lc.imap_kick, "__defaults__", (str(tmp_path / "absent.sock"), 0.3))
    with pytest.raises(h.Failed, match="not reachable"):
        lc.gw_sessions({"mail": MAIL}, x)


# ---------------------------------------------------------------- cfg.gw_devices / cfg.gw_wipe
SYNC_ON = ("<?php\ndefine('PROVISIONING', true);\ndefine('LOOSE_PROVISIONING', true);\n"
           "define('ADMIN_API_POLICY_ENDPOINT', 'http://[::1]:8080/" + "t" * 40 + "/api/v1/service/syncPolicy/');\n"
           "define('ADMIN_API_WIPE_ENDPOINT', 'http://[::1]:8080/" + "t" * 40 + "/api/v1/service/wipe/');\n")
UPSTREAM = ("<?php\ndefine('PROVISIONING', true);\ndefine('LOOSE_PROVISIONING', false);\n"
            "define('ADMIN_API_POLICY_ENDPOINT', 'http://[::1]:8080/api/v1/service/syncPolicy/');\n"
            "define('ADMIN_API_WIPE_ENDPOINT', 'http://[::1]:8080/api/v1/service/wipe/');\n")


class DB:
    """`email` tables user_devices/user_device_history behind _sql: SELECTs answered, writes recorded."""
    def __init__(self, devices):
        self.devices, self.writes = devices, []

    def __call__(self, x, sql, db=None, what=None):
        if sql.startswith("SELECT id FROM users"):
            return "7\n" if "'jane@acme.example'" in sql else ""
        if sql.startswith("SELECT id, device_id, status FROM user_devices"):
            return "".join(f"{i}\t{d}\t{s}\n" for d, (i, s) in self.devices.items())
        if sql.startswith("SELECT UNIX_TIMESTAMP"):
            return "1790000000\tou-ics\t2\n"
        self.writes.append(sql)
        return ""


def _gw(monkeypatch, tmp_path, conf, devices, active="active"):
    cfgp = tmp_path / "config.php"
    cfgp.write_text(conf)
    monkeypatch.setattr(lc, "SYNC_CONFIG", str(cfgp))
    db = DB(devices)
    monkeypatch.setattr(h, "_sql", db)
    r = Redis({lc.DEVICES_HASH: {MAIL: json.dumps({"PHONE1": 1790000100, "TABLET2": 1790000200, "bad|id": 1})},
               lc.PROVCACHE_HASH: {"PHONE1|-|jane@acme.example": "x", "PHONE1|-|jane": "y", "TABLET2|-|jane@acme.example": "z"}})
    x = X({"redis-cli": r, "systemctl": lambda a, i: (0 if active == "active" else 3, active + "\n")})
    return x, db, r


def test_gw_devices_lists_known_devices_and_wipe_readiness(monkeypatch, tmp_path):
    x, db, _ = _gw(monkeypatch, tmp_path, SYNC_ON, {"PHONE1": (3, 1)})
    out = lc.gw_devices({"mail": MAIL}, x)
    assert [d["device"] for d in out["devices"]] == ["PHONE1", "TABLET2"] and out["wipe_available"] is True
    assert out["devices"][0]["status_name"] == "ok" and out["devices"][0]["history"][0]["name"] == "wipe_pending"
    assert db.writes == []                                                # read only
    x, _, _ = _gw(monkeypatch, tmp_path, UPSTREAM, {})
    out = lc.gw_devices({"mail": MAIL}, x)
    assert out["wipe_available"] is False and "not connected" in out["wipe_unavailable_reason"]


def test_gw_wipe_requests_named_devices_only_and_is_idempotent(monkeypatch, tmp_path):
    x, db, r = _gw(monkeypatch, tmp_path, SYNC_ON, {"PHONE1": (3, 1), "OLD9": (4, 4)})
    out = lc.gw_wipe({"mail": MAIL, "devices": ["PHONE1", "OLD9"]}, x)
    assert out["requested"] == ["PHONE1"] and out["already_pending"] == ["OLD9"]
    w = db.writes[0]
    assert "UPDATE user_devices SET status = 2 WHERE id = 3;" in w and "TABLET2" not in w and "id = 4" not in w
    assert "PHONE1|-|jane@acme.example" not in r.h[lc.PROVCACHE_HASH] and "PHONE1|-|jane" not in r.h[lc.PROVCACHE_HASH]
    assert "TABLET2|-|jane@acme.example" in r.h[lc.PROVCACHE_HASH]   # the other device keeps syncing untouched
    x, db, _ = _gw(monkeypatch, tmp_path, SYNC_ON, {})
    lc.gw_wipe({"mail": MAIL, "devices": ["TABLET2"]}, x)            # known to grommunio-sync only: a new row + history
    assert "INSERT INTO user_devices (user_id, device_id, status) VALUES (7, 'TABLET2', 2);" in db.writes[0]


def test_gw_wipe_refusals_change_nothing(monkeypatch, tmp_path):
    x, db, r = _gw(monkeypatch, tmp_path, SYNC_ON, {"PHONE1": (3, 1)})
    with pytest.raises(Reject) as e:
        lc.gw_wipe({"mail": MAIL, "devices": ["PHONE1", "NOPE"]}, x)
    assert e.value.msg == "not a device of this person: NOPE"
    assert db.writes == [] and "PHONE1|-|jane" in r.h[lc.PROVCACHE_HASH]
    for conf, active, msg in ((UPSTREAM, "active", "not connected"), (SYNC_ON.replace("PROVISIONING', true", "PROVISIONING', false", 1), "active", "provisioning is off"),
                              (SYNC_ON, "inactive", "not running")):
        x, db, _ = _gw(monkeypatch, tmp_path, conf, {"PHONE1": (3, 1)}, active)
        with pytest.raises(h.Failed, match=msg):
            lc.gw_wipe({"mail": MAIL, "devices": ["PHONE1"]}, x)
        assert db.writes == []
    x, db, _ = _gw(monkeypatch, tmp_path, SYNC_ON, {})
    with pytest.raises(h.Failed, match="no mailbox"):
        lc.gw_wipe({"mail": "bob@acme.example", "devices": ["PHONE1"]}, x)


# ---------------------------------------------------------------- cfg.gromox eas_wipe: grommunio-sync configuration
def test_sync_config_switches_provisioning_and_the_token_endpoint(monkeypatch, tmp_path):
    p = tmp_path / "config.php"
    p.write_text(UPSTREAM + "define('OTHER', 1);\n")
    monkeypatch.setattr(h, "SYNC_CONFIG", str(p))
    monkeypatch.setattr(h, "_gid", lambda n: os.getgid())
    writes = []

    def aw(path, data, mode, uid=0, gid=0):
        writes.append((mode, gid))
        open(path, "w").write(data)
    monkeypatch.setattr(h, "atomic_write", aw)
    w = {"token": "k" * 40, "db_password": "p" * 20}
    assert h._sync_config(w) is True
    t = p.read_text()
    assert "define('PROVISIONING', true);" in t and "define('LOOSE_PROVISIONING', true);" in t and "define('OTHER', 1);" in t
    assert f"define('ADMIN_API_WIPE_ENDPOINT', 'http://[::1]:8080/{'k' * 40}/api/v1/service/wipe/');" in t
    assert writes[-1][0] == 0o640                                         # the token: root and the ActiveSync pool only
    monkeypatch.setattr(lc, "SYNC_CONFIG", str(p))
    assert lc.wipe_ready(X({"systemctl": lambda a, i: (0, "active\n")}))[0] is True
    os.chmod(p, 0o640)
    assert h._sync_config(w) is False                                     # idempotent
    assert h._sync_config(None) is True
    t = p.read_text()
    assert "define('PROVISIONING', false);" in t and "'http://[::1]:8080/api/v1/service/wipe/'" in t and "k" * 40 not in t


class KCGone(KC):
    """Keycloak drops a directory-federated user whose directory link changed: the search still found it, the next call answers 404."""
    def __init__(self, after):
        super().__init__([{"id": "u-old", "username": "jane"}], 0, [])
        self.after, self.n = after, 0

    def __call__(self, method, path, token=None, body=None, form=None, ok=(200, 201, 204)):
        if method == "GET" and "/users/u-old/sessions" in path:
            assert 404 in ok
            self.calls.append((method, path))
            self.users = self.after
            return None
        return super().__call__(method, path, token, body, form, ok)


def test_kc_logout_a_user_keycloak_drops_meanwhile_has_no_session(monkeypatch):
    monkeypatch.setattr(h, "_kc_ready", lambda deadline=0: None)
    monkeypatch.setattr(h, "_kc", KCGone([]))
    out = lc.kc_logout({"realm": "ou", "username": "jane", "admin_password": PW}, X({}))
    assert out["found"] is False and out["sessions_ended"] == 0 and "no session" in out["note"]
    # re-imported under a new id: that id is logged out as usual
    kc = KCGone([{"id": "u-new", "username": "jane"}])
    kc.sessions = 1
    monkeypatch.setattr(h, "_kc", kc)
    out = lc.kc_logout({"realm": "ou", "username": "jane", "admin_password": PW}, X({}))
    assert out["found"] is True and out["sessions_ended"] == 1 and ("POST", "/admin/realms/ou/users/u-new/logout") in kc.calls


# ---------------------------------------------------------------- cfg.gw_mailboxes / cfg.gw_retire (agent 0.10.15)
class BoxDB:
    """gromox `users` behind _sql: the rows by address, writes recorded and applied (address_status, rename)."""
    def __init__(self, rows):
        self.rows, self.writes = rows, []   # mail -> [id, maildir, status]

    def __call__(self, x, sql, db=None, what=None):
        if sql.startswith("SELECT u.username, u.address_status"):
            return "".join(f"{m}\t{r[2]}\n" for m, r in sorted(self.rows.items()))
        if sql.startswith("SELECT id, maildir FROM users WHERE username = "):
            m = sql.split("'")[1]
            return f"{self.rows[m][0]}\t{self.rows[m][1]}\n" if m in self.rows else ""
        self.writes.append(sql)
        if sql.startswith("UPDATE users SET address_status = 3"):
            for r in self.rows.values():
                if f"id = {r[0]};" in sql:
                    r[2] = 3
        if sql.startswith("UPDATE users SET username = "):
            new, md = sql.split("'")[1], sql.split("'")[3]
            old = next(m for m, r in self.rows.items() if f"id = {r[0]};" in sql)
            self.rows[new] = self.rows.pop(old)
            self.rows[new][1] = md
        return ""


def _retire_env(monkeypatch, tmp_path, rows, person=None, midb="FALSE 11"):
    users, retired = tmp_path / "user", tmp_path / "retired"
    for m in rows:
        (users / m / "exmdb").mkdir(parents=True)
        (users / m / "exmdb" / "exchange.sqlite3").write_text("old mail")
    cfgf = tmp_path / "ldap_adaptor.cfg"
    cfgf.write_text("# generated\nldap_host=ldaps://10.0.0.5\nldap_bind_user=cn=svc-bind,ou=system,dc=acme\nldap_bind_pass=" + PW +
                    "\nldap_search_base=ou=people,dc=acme\n")
    monkeypatch.setattr(lc, "GX_USERS_DIR", str(users))
    monkeypatch.setattr(lc, "RETIRED_DIR", str(retired))
    monkeypatch.setattr(lc, "LDAP_CFG", str(cfgf))
    db = BoxDB({m: [i + 7, str(users / m), 0] for i, m in enumerate(rows)})
    monkeypatch.setattr(h, "_sql", db)
    asked = []
    monkeypatch.setattr(h, "_ldap_people", lambda x, p, base, mail: (asked.append((p, base, mail)), person)[1])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = []

    def serve():
        c, _ = srv.accept()
        c.sendall(b"OK\r\n")   # the real midb greets first (probed on the lab mail server, 2026-12-04); 0.10.15 took this for the answer
        got.append(c.recv(512).decode())
        c.sendall((midb + "\r\n").encode())
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr(lc, "MIDB_ADDR", srv.getsockname())
    x = X({"gromox-mbop": lambda a, i: (0, "")})
    return x, db, asked, got, users, retired


def test_midb_unload_reads_the_greeting_before_the_answer(monkeypatch):
    """Found live on northstar-demo (0.10.15): midb answers every connection with "OK" first; that greeting was read as X-UNLD's reply."""
    for answer, want in (("TRUE 1", "unloaded"), ("FALSE 11", "not_loaded")):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        got = []

        def serve(a=answer):
            c, _ = srv.accept()
            c.sendall(b"OK\r\n")
            got.append(c.recv(512))
            c.sendall(a.encode() + b"\r\n")
            c.close()
        threading.Thread(target=serve, daemon=True).start()
        assert lc.midb_unload("/var/lib/gromox/user/jane@acme.example", addr=srv.getsockname()) == want
        assert got == [b"X-UNLD /var/lib/gromox/user/jane@acme.example\r\n"]
        srv.close()
    # anything but the greeting is refused before a command is sent
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def bad():
        c, _ = srv.accept()
        c.sendall(b"FALSE 1\r\n")
        c.close()
    threading.Thread(target=bad, daemon=True).start()
    with pytest.raises(h.Failed, match="did not greet"):
        lc.midb_unload("/x", addr=srv.getsockname())


def test_gw_mailboxes_lists_the_domain_with_states(monkeypatch, tmp_path):
    x, db, *_ = _retire_env(monkeypatch, tmp_path, [MAIL, "ann@acme.example"])
    db.rows["old+retired-20261204000000@acme.example"] = [9, "/x", 3]
    db.rows["bob@other.example"] = [10, "/y", 0]
    out = lc.gw_mailboxes({"domain": "acme.example"}, x)
    assert out["mailboxes"] == [{"mail": "ann@acme.example", "state": "active"}, {"mail": MAIL, "state": "active"},
                                {"mail": "old+retired-20261204000000@acme.example", "state": "retired"}]
    assert db.writes == [] and out["truncated"] is False


def test_gw_retire_moves_the_store_aside_and_frees_the_address(monkeypatch, tmp_path):
    x, db, asked, got, users, retired = _retire_env(monkeypatch, tmp_path, [MAIL], midb="TRUE 1")
    out = lc.gw_retire({"mail": MAIL}, x, now=1796380200)   # 2026-12-04 10:30:00 UTC
    assert out["retired"] is True and out["kept_as"] == "jane+retired-20261204103000@acme.example" and out["midb"] == "unloaded"
    # the directory was asked with the node's own bind (from ldap_adaptor.cfg), not with anything from the request
    assert asked == [({"ldap_host": "10.0.0.5", "bind_password": PW}, "dc=acme", MAIL)]
    assert got == [f"X-UNLD {users / MAIL}\r\n"]
    assert [a for a in x.calls if a[0].endswith("gromox-mbop")] == [[lc.MBOP, "-d", str(users / MAIL), "unload"]]
    # order: deleted state (no delivery, no sign-in) before the caches are dropped and the store moves; rename last
    assert db.writes[0] == "UPDATE users SET address_status = 3 WHERE id = 7;" and db.writes[1].startswith("UPDATE users SET username = ")
    dest = retired / f"{MAIL}-20261204103000"
    assert out["store"] == str(dest) and (dest / "exmdb" / "exchange.sqlite3").read_text() == "old mail"   # kept, never erased
    assert not (users / MAIL).exists() and MAIL not in db.rows and db.rows[out["kept_as"]][1] == str(dest)
    assert oct(retired.stat().st_mode & 0o777) == "0o700"


def test_gw_retire_refuses_while_a_person_has_the_address_and_changes_nothing(monkeypatch, tmp_path):
    x, db, _, got, users, retired = _retire_env(monkeypatch, tmp_path, [MAIL], person={"uuid": "u", "name": "Jane", "groups": set()})
    with pytest.raises(h.Failed, match="still belongs to a person"):
        lc.gw_retire({"mail": MAIL}, x)
    assert db.writes == [] and (users / MAIL).is_dir() and not retired.exists() and x.calls == []


def test_gw_retire_without_a_mailbox_and_with_a_busy_index(monkeypatch, tmp_path):
    x, db, *_ = _retire_env(monkeypatch, tmp_path, [])
    assert lc.gw_retire({"mail": MAIL}, x)["retired"] is False and db.writes == []
    x, db, _, _, users, retired = _retire_env(monkeypatch, tmp_path / "b", [MAIL], midb="FALSE 12")
    with pytest.raises(h.Failed, match="in use"):
        lc.gw_retire({"mail": MAIL}, x)
    # the address is already closed (deleted state) but the store stays where it was: a second run retires it
    assert db.rows[MAIL][2] == 3 and (users / MAIL).is_dir() and not retired.exists()


def test_gw_retire_refuses_a_store_outside_the_gromox_user_tree_and_without_ldaps(monkeypatch, tmp_path):
    x, db, *_ = _retire_env(monkeypatch, tmp_path, [MAIL])
    db.rows[MAIL][1] = "/etc"
    with pytest.raises(h.Failed, match="not where cfg.gromox puts it"):
        lc.gw_retire({"mail": MAIL}, x)
    assert db.writes == []
    x, db, *_ = _retire_env(monkeypatch, tmp_path / "c", [MAIL])
    (tmp_path / "c" / "ldap_adaptor.cfg").write_text("ldap_host=ldap://10.0.0.5\nldap_bind_pass=x\nldap_search_base=ou=people,dc=acme\n")
    with pytest.raises(h.Failed, match="not LDAPS"):
        lc.gw_retire({"mail": MAIL}, x)
    assert db.writes == []


def test_gw_retire_params_are_one_address():
    assert _chk("cfg.gw_retire", {"mail": MAIL}) == {"mail": MAIL}
    assert _chk("cfg.gw_mailboxes", {"domain": "acme.example"}) == {"domain": "acme.example"}
    for p in ({"mail": "jane"}, {"mail": MAIL, "force": True}, {"mail": "a+retired-1@acme.example"}):
        with pytest.raises(Reject):
            _chk("cfg.gw_retire", p)
    with pytest.raises(Reject):
        _chk("cfg.gw_mailboxes", {"domain": "../x"})
