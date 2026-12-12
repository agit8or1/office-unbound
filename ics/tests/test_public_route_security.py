"""Security audit 2026-12-12: OU-1212-01 (the root routing helper must not let the ICS route arbitrary names) and OU-1212-02 (every routing
change is a transaction: restored and verified on any failure, recovered after an interruption, serialized, audited)."""
import hashlib
import io
import json
import os
import subprocess
import time

import pytest

from ics import public_route_core as core
from tests.test_public_route import ME, MAIN_HTTP, MAIN_SNI, keypair, rejects, tx_for


def world(tmp_path, grant=True):
    d = tmp_path / "ou-public.d"
    d.mkdir()
    s, h = tmp_path / "sni.conf", tmp_path / "http.conf"
    s.write_text(MAIN_SNI.replace("ENTRY", str(d)))
    h.write_text(MAIN_HTTP.replace("ENTRY", str(d)))
    allow = tmp_path / "allow"
    allow.write_text("10.64.0.0/16\n")
    priv, pub = keypair(tmp_path)
    w = {"t": [str(s), str(h)], "d": str(d), "allow": str(allow), "priv": priv, "pub": pub, "grants": str(tmp_path / "grants"),
         "state": str(tmp_path / "state"), "audit": str(tmp_path / "audit.log"), "tmp": tmp_path}
    if grant:
        core.write_grant(w["grants"], "acme", ["10.64.1.0/24"], ["*.acme.test"], "test", ["10.64.0.0/16"], ME)
    return w


def send(w, data, argv=("set", "--socket"), test=("/bin/true",), reload=("/bin/true",), verify=None, restart=None, now=None, uid=ME):
    out = io.StringIO()
    import contextlib
    with contextlib.redirect_stdout(out):
        rc = core.main(list(argv), io.BytesIO(data), w["t"], w["allow"], list(test), list(reload), entry_dir=w["d"], grant_dir=w["grants"],
                       state_dir=w["state"], pubkey_file=w["pub"], audit_file=w["audit"], verify_cmd=list(verify) if verify else None,
                       restart_cmd=list(restart) if restart else None, trusted_uid=uid, now=(lambda: now) if now else time.time)
    return rc, out.getvalue().strip()


def pub_req(w, ip="10.64.1.10", names=("app.acme.test",), **kw):
    return core.sign_request(w["priv"], "publish", slug="acme", ip=ip, names=list(names), **kw)


def files(w):
    return sorted(f for f in os.listdir(w["d"]))


def audit_lines(w):
    return [json.loads(x) for x in open(w["audit"]).read().splitlines()]


# ---------------------------------------------------------------- OU-1212-01: authorization

def test_a_deployment_without_a_root_grant_cannot_be_published_and_the_refusal_says_how_to_grant(tmp_path):
    w = world(tmp_path, grant=False)
    rc, out = send(w, pub_req(w))
    assert rc == 0 and out.startswith("ERROR no routing grant") and "sudo ou-public-route grant acme --gateway 10.64.1.10/32 --name app.acme.test" in out
    assert files(w) == []


@pytest.mark.parametrize("ip,names,why", [
    ("10.64.2.10", ["app.acme.test"], "not a gateway address granted to acme"),            # another tenant's range
    ("10.64.1.10", ["app.other.test"], "not granted to acme: app.other.test"),             # someone else's domain
    ("10.64.1.10", ["acme.test"], "not granted to acme: acme.test"),                       # *.acme.test does not cover the apex
    ("10.64.1.10", ["app.evilacme.test"], "not granted to acme: app.evilacme.test"),       # nor a look-alike suffix
])
def test_the_grant_binds_deployment_gateway_and_names_together(tmp_path, ip, names, why):
    w = world(tmp_path)
    rc, out = send(w, pub_req(w, ip=ip, names=names))
    assert out.startswith("ERROR") and why in out and files(w) == []
    rc, out = send(w, pub_req(w, names=["app.acme.test", "mail.acme.test", "a.b.acme.test"]))
    assert out.startswith("OK published")


def test_a_gateway_change_and_an_unpublish_need_the_grant_too(tmp_path):
    w = world(tmp_path)
    assert send(w, pub_req(w))[1].startswith("OK published")
    _, out = send(w, core.sign_request(w["priv"], "set", slug="acme", ip="10.64.9.9"))
    assert "not a gateway address granted to acme" in out and "10.64.1.10" in open(os.path.join(w["d"], "acme.stream")).read()
    assert send(w, core.sign_request(w["priv"], "set", slug="acme", ip="10.64.1.20"))[1].startswith("OK applied")
    _, out = send(w, core.sign_request(w["priv"], "unpublish", slug="other"))
    assert out.startswith("ERROR no routing grant")
    os.unlink(os.path.join(w["grants"], "acme.json"))                     # root revoked the grant: the ICS cannot even unpublish
    assert send(w, core.sign_request(w["priv"], "unpublish", slug="acme"))[1].startswith("ERROR no routing grant")
    assert "acme.map" in files(w)


def test_the_plain_language_is_refused_on_the_socket_and_from_anyone_but_root(tmp_path):
    w = world(tmp_path)
    _, out = send(w, b"publish acme 10.64.1.10 app.acme.test\n")
    assert out.startswith("ERROR not a signed request")
    rc, _ = send(w, b"publish acme 10.64.1.10 app.acme.test\n", argv=("set",), uid=0 if ME else 1)
    assert rc == 1 and files(w) == []
    rc, _ = send(w, b"publish acme 10.64.1.10 app.acme.test\n", argv=("set",))       # root on the command line (operator) still works
    assert rc == 0 and "acme.map" in files(w)


def test_signatures_expiry_and_replay(tmp_path):
    w = world(tmp_path)
    other, _ = keypair(tmp_path / "x" if (tmp_path / "x").mkdir() is None else tmp_path)
    assert "signature is not valid" in send(w, core.sign_request(other, "unpublish", slug="acme"))[1]
    body = json.loads(pub_req(w))
    body["names"] = ["app.acme.test", "www.acme.test"]                                  # tampered after signing
    assert "signature is not valid" in send(w, json.dumps(body).encode())[1]
    t0 = time.time()
    assert "expired" in send(w, pub_req(w, now=t0 - 200))[1]                            # older than its exp
    assert "not yet valid" in send(w, pub_req(w, now=t0 + 300))[1]                     # from the future
    assert "expired" in send(w, core.sign_request(w["priv"], "unpublish", slug="acme", ttl=600))[1]   # lifetime above 120 s
    req = pub_req(w)
    assert send(w, req)[1].startswith("OK published")
    assert "already used (replay)" in send(w, req)[1]
    body = json.loads(core.sign_request(w["priv"], "unpublish", slug="acme"))
    body["extra"] = 1
    assert "wrong fields" in send(w, json.dumps(body).encode())[1]


@pytest.mark.parametrize("damage", ["group-writable", "symlink", "bad-json", "wrong-slug", "extra-key", "no-gateway"])
def test_an_unsafe_or_malformed_grant_fails_closed(tmp_path, damage):
    w = world(tmp_path)
    g = os.path.join(w["grants"], "acme.json")
    doc = json.load(open(g))
    if damage == "group-writable":
        os.chmod(g, 0o664)
    elif damage == "symlink":
        real = str(tmp_path / "elsewhere.json")
        os.rename(g, real)
        os.symlink(real, g)
    elif damage == "bad-json":
        open(g, "w").write("{")
    else:
        if damage == "wrong-slug":
            doc["slug"] = "other"
        elif damage == "extra-key":
            doc["admin"] = True
        else:
            doc["gateways"] = []
        open(g, "w").write(json.dumps(doc))
    _, out = send(w, pub_req(w))
    assert out.startswith("ERROR") and files(w) == []


def test_an_unsafe_public_key_fails_closed(tmp_path):
    w = world(tmp_path)
    os.chmod(w["pub"], 0o666)
    assert "routing public key" in send(w, pub_req(w))[1] and files(w) == []


def test_grant_administration_is_root_only_and_imports_what_the_host_routes(tmp_path, capsys):
    w = world(tmp_path, grant=False)
    assert send(w, b"", argv=("grant", "acme", "--gateway", "10.64.1.0/24"), uid=0 if ME else 1)[0] == 1
    assert send(w, b"", argv=("grant", "acme", "--gateway", "10.64.1.0/24", "--name", "*.acme.test"))[0] == 0
    assert send(w, b"", argv=("grant", "bad", "--gateway", "8.8.8.0/24"))[0] == 1                 # outside the allow file
    assert send(w, b"", argv=("grant", "bad", "--gateway", "10.64.1.0/24", "--name", "*.*.test"))[0] == 1
    assert send(w, pub_req(w))[1].startswith("OK published")
    assert send(w, b"", argv=("revoke", "acme"))[0] == 0
    core.import_existing(w["grants"], w["t"], w["d"], ["10.64.0.0/16", "192.168.22.0/24"], ME)
    g = json.load(open(os.path.join(w["grants"], "acme.json")))
    assert g["gateways"] == ["10.64.1.10/32"] and g["names"] == ["app.acme.test"] and g["granted_by"] == "install.sh import-existing"
    h = json.load(open(os.path.join(w["grants"], "handmade.json")))                   # the hand-written tagged line of MAIN_SNI
    assert h["gateways"] == ["192.168.22.125/32"] and h["names"] == []
    ev = [(e.get("op"), e["outcome"]) for e in audit_lines(w)]
    assert ("grant", "granted") in ev and ("revoke", "revoked") in ev


def test_every_decision_is_audited_with_a_hash_chain(tmp_path):
    w = world(tmp_path)
    send(w, pub_req(w, ip="10.64.2.10"))
    send(w, pub_req(w))
    recs = audit_lines(w)
    assert [r["outcome"] for r in recs] == ["refused", "allowed"]
    assert recs[0]["slug"] == "acme" and "not a gateway address" in recs[0]["reason"] and recs[1]["names"] == ["app.acme.test"]
    lines = open(w["audit"]).read().splitlines()
    assert recs[0]["prev"] == "0" * 64 and recs[1]["prev"] == hashlib.sha256(lines[0].encode()).hexdigest()
    assert all("sig" not in r for r in recs) and "nonce" in recs[1]


# ---------------------------------------------------------------- OU-1212-02: transactions

def test_a_failed_reload_restores_the_previous_files_and_verifies_nginx(tmp_path):
    w = world(tmp_path)
    log = tmp_path / "log"
    _, out = send(w, pub_req(w), reload=("/bin/sh", "-c", f"echo r >> {log}; ! [ -f {w['d']}/acme.map ]"))
    assert out.startswith("ERROR the nginx reload failed") and "previous files were restored and nginx verified" in out
    assert files(w) == [] and log.read_text() == "r\nr\n"                       # the failed reload, then the one after the restore
    assert not os.path.exists(os.path.join(w["state"], "journal.json"))
    assert [r["outcome"] for r in audit_lines(w)] == ["recovered", "refused"]


def test_nginx_not_active_after_the_reload_is_a_failure_and_a_restart_is_tried_on_restore(tmp_path):
    w = world(tmp_path)
    flag = tmp_path / "restarted"
    verify = ("/bin/sh", "-c", f"[ -f {flag} ]")
    _, out = send(w, pub_req(w), verify=verify, restart=("/bin/sh", "-c", f"touch {flag}"))
    assert "nginx is not active after the reload" in out and files(w) == [] and flag.exists()


def test_a_hung_nginx_test_times_out_and_restores(tmp_path, monkeypatch):
    w = world(tmp_path)
    real = subprocess.run

    def slow(cmd, **kw):
        if os.path.exists(os.path.join(w["d"], "acme.map")):
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        return real(cmd, **kw)
    monkeypatch.setattr(core.subprocess, "run", slow)
    _, out = send(w, pub_req(w))
    assert "timed out" in out and "restored" in out and files(w) == []


def test_an_exception_halfway_through_the_writes_restores_what_was_written(tmp_path, monkeypatch):
    w = world(tmp_path)
    real, n = core._put, []

    def flaky(path, data, mode=0o644):
        if path.startswith(w["d"]) and data is not None:
            n.append(path)
            if len(n) == 2:
                raise OSError(28, "No space left on device")
        return real(path, data, mode)
    monkeypatch.setattr(core, "_put", flaky)
    _, out = send(w, pub_req(w))
    assert "No space left on device" in out and "restored" in out and files(w) == []


def test_a_restore_that_fails_is_critical_keeps_the_journal_and_blocks_every_later_change(tmp_path):
    w = world(tmp_path)
    _, out = send(w, pub_req(w), test=("/bin/false",))
    assert out.startswith("ERROR CRITICAL") and os.path.exists(os.path.join(w["state"], "journal.json"))
    assert audit_lines(w)[-1]["outcome"] == "critical"
    _, out = send(w, core.sign_request(w["priv"], "unpublish", slug="acme"), test=("/bin/false",))   # still broken: refused, journal kept
    assert out.startswith("ERROR CRITICAL") and os.path.exists(os.path.join(w["state"], "journal.json"))
    # once nginx accepts the old files again, the next request recovers first and then proceeds
    _, out = send(w, pub_req(w))
    assert out.startswith("OK published") and not os.path.exists(os.path.join(w["state"], "journal.json"))


def test_an_interrupted_change_is_undone_at_the_next_start(tmp_path):
    w = world(tmp_path)
    assert send(w, pub_req(w))[1].startswith("OK published")
    m = os.path.join(w["d"], "acme.map")
    good = open(m, "rb").read()
    tx = tx_for(tmp_path)
    core._put(os.path.join(tx.state_dir, "journal.json"),
              json.dumps({"v": 1, "started": 1, "files": {m: core._b64(good)}}).encode(), 0o600)
    open(m, "w").write("half written by a crashed run\n")              # the crash left a candidate behind
    _, out = send(w, core.sign_request(w["priv"], "set", slug="acme", ip="10.64.1.10"))
    assert out.startswith("OK") and open(m, "rb").read() == good
    assert "recovered" in [r["outcome"] for r in audit_lines(w)]


def test_an_unreadable_journal_falls_back_to_the_last_known_good_copy_or_fails_closed(tmp_path):
    w = world(tmp_path)
    assert send(w, pub_req(w))[1].startswith("OK published")
    m = os.path.join(w["d"], "acme.map")
    good = open(m).read()
    st = w["state"]
    open(os.path.join(st, "journal.json"), "w").write("{not json")
    open(m, "w").write("garbage\n")
    assert send(w, core.sign_request(w["priv"], "set", slug="acme", ip="10.64.1.10"))[1].startswith("OK")
    assert open(m).read() == good                                         # restored from last-good.json
    open(os.path.join(st, "journal.json"), "w").write("{not json")
    os.unlink(os.path.join(st, "last-good.json"))
    _, out = send(w, core.sign_request(w["priv"], "set", slug="acme", ip="10.64.1.10"))
    assert "CRITICAL" in out and "unreadable" in out


def test_changes_are_serialized_by_one_lock(tmp_path):
    tx = tx_for(tmp_path)
    with core._Lock(tx):
        with pytest.raises(core.Refused, match="another public entry change is still running"):
            with core._Lock(tx, wait=0.3):
                pass
    with core._Lock(tx, wait=0.3):     # released: the next change gets it
        pass


def test_a_state_directory_others_can_read_fails_closed(tmp_path):
    w = world(tmp_path)
    os.makedirs(w["state"], mode=0o700, exist_ok=True)
    os.chmod(w["state"], 0o755)
    _, out = send(w, pub_req(w))
    assert "state directory" in out and files(w) == []


def test_the_installer_creates_the_key_grants_state_and_imports_existing_routes():
    base = os.path.join(os.path.dirname(__file__), "..", "deploy")
    s = open(os.path.join(base, "install.sh")).read()
    for needle in ("public-route-signer.key", "chown root:ics /etc/office-unbound/public-route-signer.key; chmod 0640",
                   "install -d -o root -g root -m 0755 /etc/office-unbound/route-grants", "install -d -o root -g root -m 0700 /var/lib/ou-public-route",
                   "ou-public-route\" import-existing", "ln -sfn \"$DST/deploy/public-entry/ou-public-route\" /usr/local/sbin/ou-public-route"):
        assert needle in s, needle
    wrapper = open(os.path.join(base, "public-entry", "ou-public-route")).read()
    for needle in ('GRANTS = "/etc/office-unbound/route-grants"', 'PUBKEY = "/etc/office-unbound/public-route-signer.pub"',
                   'STATE = "/var/lib/ou-public-route"', "verify_cmd=VERIFY", "restart_cmd=RESTART"):
        assert needle in wrapper, needle
    assert "python3-cryptography)" in open(os.path.join(base, "bootstrap.sh")).read()


def test_the_unit_and_the_client_wait_for_a_worst_case_transaction():
    """Lock wait + test/reload/verify + a full restore (test, reload, verify, restart, verify) must finish before systemd kills the helper,
    and the console waits as long as the helper may run, so a slow nginx is restored, never cut off half way (OU-1212-02)."""
    import inspect
    import re as _re
    from ics.network import publicroute
    unit = open(os.path.join(os.path.dirname(__file__), "..", "deploy", "ou-public-route@.service")).read()
    runtime = int(_re.search(r"^RuntimeMaxSec=(\d+)$", unit, _re.M).group(1))
    tx = core.Tx("/x", [], [])
    worst = inspect.signature(core._Lock.__init__).parameters["wait"].default + 8 * tx.timeout
    assert worst < runtime
    for f in (publicroute.set_gateway, publicroute.publish, publicroute.unpublish):
        assert inspect.signature(f).parameters["timeout"].default >= runtime


def test_a_second_request_queues_on_the_lock_instead_of_being_reset():
    """Live 2026-12-12: with MaxConnections=1, a request arriving while the previous helper instance was still exiting was reset by
    systemd. Several connections may now wait; the helper's flock serializes them (test_changes_are_serialized_by_one_lock)."""
    import re as _re
    sock = open(os.path.join(os.path.dirname(__file__), "..", "deploy", "ou-public-route.socket")).read()
    n = int(_re.search(r"^MaxConnections=(\d+)$", sock, _re.M).group(1))
    assert 2 <= n <= 8 and "SocketGroup=ics" in sock and "SocketMode=0660" in sock and "Accept=yes" in sock
