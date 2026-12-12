"""ou-public-route (ics/public_route_core.py, client ics/network/publicroute.py): after a deployment's gateway VM moved onto its tenant network,
this host's public entry follows it with no hand edit (owner 2026-12-10). The helper's closed request language, the tagged-line-only rewrite,
apply + rollback against temporary files, and the client against a fake socket helper."""
import io
import os
import socket
import threading

import pytest

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ics import public_route_core as core
from ics.network import publicroute

ME = os.getuid()   # the tests own their temporary "root" files: the helper trusts this uid instead of 0


def keypair(tmp_path):
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    pub = tmp_path / "signer.pub"
    pub.write_bytes(k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw))
    pub.chmod(0o644)
    return priv, str(pub)


def rejects(text, *paths):
    """An `nginx -t` stand-in that fails while `text` is in one of `paths` (the candidate), and passes on the restored files."""
    return ("/bin/sh", "-c", f"! grep -qsF '{text}' " + " ".join(paths))


def tx_for(tmp_path, test=("/bin/true",), reload=("/bin/true",), verify=None, restart=None, audit=None):
    st = tmp_path / "state"
    st.mkdir(mode=0o700, exist_ok=True)
    return core.Tx(str(st), list(test), list(reload), list(verify) if verify else None, list(restart) if restart else None,
                   audit=audit, trusted_uid=ME)

ALLOW = ["10.64.0.0/16"]
SNI = """stream {
    map $ssl_preread_server_name $ou_public {
        app.example.test 127.0.0.1:4451;
    }
    server { listen 127.0.0.1:4451 proxy_protocol; proxy_pass 192.168.22.125:443; proxy_timeout 3600s; }   # ou-gateway:prod
    server { listen 127.0.0.1:4452 proxy_protocol; proxy_pass 192.168.22.130:443; proxy_timeout 3600s; }   # ou-gateway:other
    server { listen 127.0.0.1:4459 proxy_protocol; return ""; }
}
"""
HTTP = """server {
    listen 192.168.22.167:80;
    location / {
        proxy_pass http://192.168.22.125:80;   # ou-gateway:prod
        proxy_set_header Host $host;
    }
}
"""


@pytest.mark.parametrize("req,why", [
    (b"prod 10.64.1.10 extra", "expected one line"),
    (b"prod\n10.64.1.10", "expected one line"),
    (b"Prod 10.64.1.10", "not a deployment name"),
    (b"prod; 10.64.1.10", "not a deployment name"),
    (b"prod 10.64.1.10:443", "not an IPv4 address"),
    (b"prod 10.64.1.10;evil", "not an IPv4 address"),
    (b"prod 192.168.22.50", "not inside the allowed gateway ranges"),    # the office LAN is never a target
    (b"prod 127.0.0.1", "not inside the allowed gateway ranges"),
    (b"prod \xff", "not plain ASCII"),
    (b"p" * 5000, "larger than"),
])
def test_the_request_language_is_closed(req, why):
    with pytest.raises(core.Refused, match=why):
        core.parse(req, ALLOW)


def test_only_lines_tagged_for_the_deployment_change_and_only_their_address():
    out, n = core.rewrite(SNI, "prod", "10.64.1.10")
    assert n == 1
    assert "proxy_pass 10.64.1.10:443; proxy_timeout 3600s; }   # ou-gateway:prod" in out
    assert "proxy_pass 192.168.22.130:443" in out                       # another deployment's line is untouched
    assert out.replace("10.64.1.10:443", "192.168.22.125:443") == SNI    # nothing else differs
    out, n = core.rewrite(HTTP, "prod", "10.64.1.10")
    assert n == 1 and "proxy_pass http://10.64.1.10:80;   # ou-gateway:prod" in out
    assert core.rewrite(SNI, "pro", "10.64.1.10")[1] == 0                 # a prefix of a tag is not the tag


def _files(tmp_path):
    a, b = tmp_path / "sni.conf", tmp_path / "http.conf"
    a.write_text(SNI)
    b.write_text(HTTP)
    return [str(a), str(b)]


def test_apply_rewrites_both_files_tests_and_reloads(tmp_path):
    t = _files(tmp_path)
    log = tmp_path / "log"
    tx = tx_for(tmp_path, ["/bin/sh", "-c", f"echo test >> {log}"], ["/bin/sh", "-c", f"echo reload >> {log}"])
    msg = core.apply("prod", "10.64.1.10", t, tx)
    assert msg == "applied: prod -> 10.64.1.10 (2 file(s))"
    assert log.read_text() == "test\nreload\n"
    assert "10.64.1.10:443" in open(t[0]).read() and "http://10.64.1.10:80" in open(t[1]).read()
    assert not os.path.exists(os.path.join(tx.state_dir, "journal.json"))                 # committed: no journal left
    assert core.apply("prod", "10.64.1.10", t, tx_for(tmp_path, ["/bin/false"], ["/bin/false"])).startswith("unchanged")   # idempotent


def test_nginx_refusal_restores_both_files_and_does_not_reload(tmp_path):
    t = _files(tmp_path)
    log = tmp_path / "log"
    with pytest.raises(core.Refused, match="previous files were restored"):
        core.apply("prod", "10.64.1.10", t, tx_for(tmp_path, rejects("10.64.1.10", *t), ["/bin/sh", "-c", f"echo reload >> {log}"]))
    assert open(t[0]).read() == SNI and open(t[1]).read() == HTTP


def test_a_host_without_a_tagged_entry_is_left_alone(tmp_path):
    t = _files(tmp_path)
    assert core.apply("nobody", "10.64.1.10", t, tx_for(tmp_path, ["/bin/false"], ["/bin/false"])).startswith("skipped")
    assert open(t[0]).read() == SNI


def test_main_answers_one_line_on_the_socket(tmp_path, capsys):
    t = _files(tmp_path)
    allow = tmp_path / "allow"
    allow.write_text("# pool\n10.64.0.0/16\n")
    priv, pub = keypair(tmp_path)
    gd = tmp_path / "grants"
    core.write_grant(str(gd), "prod", ["10.64.0.0/16"], [], "test", ["10.64.0.0/16"], ME)
    kw = dict(grant_dir=str(gd), state_dir=str(tmp_path / "state"), pubkey_file=pub, audit_file=str(tmp_path / "audit"), trusted_uid=ME)
    sign = lambda ip: core.sign_request(priv, "set", slug="prod", ip=ip)   # noqa: E731
    assert core.main(["set", "--socket"], io.BytesIO(sign("192.168.22.9")), t, str(allow), ["/bin/true"], ["/bin/true"], **kw) == 0
    assert capsys.readouterr().out.startswith("ERROR 192.168.22.9 is not inside")
    assert core.main(["set", "--socket"], io.BytesIO(sign("10.64.1.10")), t, str(allow), ["/bin/true"], ["/bin/true"], **kw) == 0
    assert capsys.readouterr().out == "OK applied: prod -> 10.64.1.10 (2 file(s))\n"
    assert core.main(["rm", "-rf"], io.BytesIO(b""), t, str(allow), ["/bin/true"], ["/bin/true"], **kw) == 2


def _fake_helper(path, answer):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    got = []

    def serve():
        c, _ = srv.accept()
        with c:
            data = b""
            while chunk := c.recv(1024):
                data += chunk
            got.append(data)
            c.sendall(answer)
        srv.close()
    threading.Thread(target=serve, daemon=True).start()
    return got


def test_client_sends_one_line_and_reads_the_answer(tmp_path):
    p = str(tmp_path / "s.sock")
    priv, pub = keypair(tmp_path)
    kf = tmp_path / "signer.key"
    kf.write_bytes(priv)
    got = _fake_helper(p, b"OK applied: prod -> 10.64.1.10 (2 file(s))\n")
    assert publicroute.set_gateway("prod", "10.64.1.10", sock_path=p, key_file=str(kf)) == "applied: prod -> 10.64.1.10 (2 file(s))"
    req, nonce, exp = core.verify_request(got[0], open(pub, "rb").read(), ALLOW, __import__("time").time())   # a valid signed request
    assert req == ("set", "prod", "10.64.1.10") and got[0].endswith(b"\n") and got[0].count(b"\n") == 1
    p2 = str(tmp_path / "t.sock")
    _fake_helper(p2, b"ERROR refused\n")
    with pytest.raises(publicroute.PublicRouteError, match="refused"):
        publicroute.set_gateway("prod", "10.64.1.10", sock_path=p2, key_file=str(kf))
    with pytest.raises(publicroute.PublicRouteError, match="ou-public-route.socket installed"):
        publicroute.set_gateway("prod", "10.64.1.10", sock_path=str(tmp_path / "missing.sock"), key_file=str(kf))
    with pytest.raises(ValueError):
        publicroute.set_gateway("prod", "not-an-ip", sock_path=p, key_file=str(kf))
    with pytest.raises(publicroute.PublicRouteError, match="signing key"):
        publicroute.set_gateway("prod", "10.64.1.10", sock_path=p, key_file=str(tmp_path / "no.key"))


def test_the_shipped_examples_route_no_deployment_by_hand():
    """Since 0.13.64 every deployment comes from a generated file (publish); the examples hold only the console and the includes."""
    root = os.path.join(os.path.dirname(__file__), "..", "deploy", "public-entry")
    for f in ("ou-public-sni.conf", "ou-public-http.conf"):
        assert "ou-gateway:" not in open(os.path.join(root, f)).read().replace("# ou-gateway:<slug>", "")


# ---------------------------------------------------------------- publish / unpublish (0.13.64, PA-03: new deployments need no hand edit)
MAIN_SNI = """stream {
    map $ssl_preread_server_name $ou_public {
        hostnames;
        include ENTRY/*.map;
        console.example.test 127.0.0.1:4443;
        old.example.test 127.0.0.1:4451;
        default "";
    }
    geo $ou_lan { default 0; 10.0.0.0/8 1; }
    include ENTRY/*.stream;
    server { listen 127.0.0.1:4451 proxy_protocol; proxy_pass 192.168.22.125:443; }   # ou-gateway:handmade
    server { listen 127.0.0.1:4459 proxy_protocol; return ""; }
}
"""
MAIN_HTTP = """server {
    listen 192.168.22.167:80 default_server;
    server_name _;
    return 444;
}
include ENTRY/*.http;
server {
    listen 192.168.22.167:80;
    server_name console.example.test;
    location / { return 301 https://$host$request_uri; }
}
"""
NAMES = ["app.acme.test", "auth.acme.test", "mail.acme.test"]


def entry(tmp_path, sni=MAIN_SNI, http=MAIN_HTTP):
    d = tmp_path / "ou-public.d"
    d.mkdir()
    s, h = tmp_path / "sni.conf", tmp_path / "http.conf"
    s.write_text(sni.replace("ENTRY", str(d)))
    h.write_text(http.replace("ENTRY", str(d)))
    allow = tmp_path / "allow"
    allow.write_text("10.64.0.0/16\n192.168.22.0/24\n")
    gd = tmp_path / "grants"
    for slug in ("acme", "beta", "evil", "fresh", "other"):   # wide grants: these tests are about the files, not the authorization
        core.write_grant(str(gd), slug, ["10.64.0.0/16"], ["*.acme.test", "*.beta.test", "*.fresh.test", "*.example.test"], "test",
                         ["10.64.0.0/16"], ME)
    return [str(s), str(h)], str(d), str(allow)


KEYS: dict = {}


def call(t, d, allow, line, test=("/bin/true",), reload=("/bin/true",), verify=None, sign=True, now=None):
    """One request the way the ICS sends it: signed with the routing key (or the plain line, as root on the command line)."""
    base = os.path.dirname(d)
    if base not in KEYS:
        KEYS[base] = keypair(__import__("pathlib").Path(base))
    priv, pub = KEYS[base]
    w = line.split(" ")
    if w[0] == "publish":
        data = core.sign_request(priv, "publish", now=now, slug=w[1], ip=w[2], names=w[3:])
    elif w[0] == "unpublish":
        data = core.sign_request(priv, "unpublish", now=now, slug=w[1])
    else:
        data = core.sign_request(priv, "set", now=now, slug=w[0], ip=w[1])
    out = io.StringIO()
    import contextlib
    with contextlib.redirect_stdout(out):
        rc = core.main(["set", "--socket"] if sign else ["set"], io.BytesIO(data if sign else line.encode()), t, allow, list(test),
                       list(reload), entry_dir=d, grant_dir=os.path.join(base, "grants"), state_dir=os.path.join(base, "state"),
                       pubkey_file=pub, audit_file=os.path.join(base, "audit.log"), verify_cmd=list(verify) if verify else None,
                       trusted_uid=ME, now=(lambda: now) if now else __import__("time").time)
    if sign:
        assert rc == 0
    return out.getvalue().strip()


@pytest.mark.parametrize("req,why", [
    (b"publish acme 10.64.1.10", "expected: publish"),
    (b"publish acme 10.64.1.10 app.acme.test app.acme.test", "different names"),
    (b"publish acme 10.64.1.10 *.acme.test", "not a host name"),
    (b"publish acme 10.64.1.10 app.acme.test;evil", "not a host name"),
    (b"publish acme 10.64.1.10 APP.acme.test", "not a host name"),
    (b"publish acme 8.8.8.8 app.acme.test", "not inside the allowed"),
    (b"publish publish 10.64.1.10 app.acme.test", "expected: publish"),
    (b"unpublish", "expected: unpublish"),
    (b"unpublish acme extra", "expected: unpublish"),
    (b"publish 10.64.1.10", "expected: publish"),
    (b"publish acme 10.64.1.10 " + b" ".join(b"n%d.acme.test" % i for i in range(41)), "different names"),
])
def test_publish_language_is_closed(req, why):
    with pytest.raises(core.Refused, match=why):
        core.parse_request(req, ALLOW)


def test_publish_writes_three_generated_files_and_set_follows_them(tmp_path):
    t, d, allow = entry(tmp_path)
    r = call(t, d, allow, "publish acme 10.64.1.10 " + " ".join(NAMES))
    assert r == "OK published: acme -> 10.64.1.10 (3 names, local port 4460)"
    m, st, h = (open(os.path.join(d, "acme" + e)).read() for e in (".map", ".stream", ".http"))
    assert all(f"{n} 127.0.0.1:4460;" in m for n in NAMES)
    assert "listen 127.0.0.1:4460 proxy_protocol; proxy_pass 10.64.1.10:443;" in st and st.rstrip().endswith("# ou-gateway:acme")
    assert "listen 192.168.22.167:80;" in h and "server_name app.acme.test auth.acme.test mail.acme.test;" in h
    assert "proxy_pass http://10.64.1.10:80;   # ou-gateway:acme" in h
    assert call(t, d, allow, "publish acme 10.64.1.10 " + " ".join(reversed(NAMES))).startswith("OK unchanged")
    # a later move of the gateway (the `set` request) rewrites the generated files too, and keeps the port
    assert call(t, d, allow, "acme 10.64.2.20") == "OK applied: acme -> 10.64.2.20 (2 file(s))"
    assert "proxy_pass 10.64.2.20:443" in open(os.path.join(d, "acme.stream")).read()
    # publishing again with another address keeps the port
    assert call(t, d, allow, "publish acme 10.64.3.30 " + " ".join(NAMES)).endswith("local port 4460)")
    # a second deployment gets the next port
    assert call(t, d, allow, "publish beta 10.64.4.40 app.beta.test").endswith("local port 4461)")


def test_names_already_routed_are_refused(tmp_path):
    t, d, allow = entry(tmp_path)
    assert "already routed" in call(t, d, allow, "publish acme 10.64.1.10 console.example.test")   # the console's own name
    assert "already routed" in call(t, d, allow, "publish acme 10.64.1.10 old.example.test")       # a hand-written deployment
    call(t, d, allow, "publish acme 10.64.1.10 app.acme.test")
    r = call(t, d, allow, "publish evil 10.64.9.9 app.acme.test")                                  # another deployment's name
    assert r.startswith("ERROR") and "app.acme.test" in r
    assert not os.path.exists(os.path.join(d, "evil.map"))


def test_nginx_refusal_restores_the_previous_generated_files(tmp_path):
    t, d, allow = entry(tmp_path)
    call(t, d, allow, "publish acme 10.64.1.10 app.acme.test")
    before = {e: open(os.path.join(d, "acme" + e)).read() for e in (".map", ".stream", ".http")}
    r = call(t, d, allow, "publish acme 10.64.1.11 app.acme.test auth.acme.test", test=rejects("10.64.1.11", d + "/acme.stream"))
    assert r.startswith("ERROR nginx rejected")
    assert {e: open(os.path.join(d, "acme" + e)).read() for e in (".map", ".stream", ".http")} == before
    r = call(t, d, allow, "publish fresh 10.64.1.12 app.fresh.test", test=rejects("10.64.1.12", d + "/fresh.stream"))
    assert r.startswith("ERROR") and not [f for f in os.listdir(d) if f.startswith("fresh.") and not f.endswith(".prev")]


def test_unpublish_removes_the_files(tmp_path):
    t, d, allow = entry(tmp_path)
    call(t, d, allow, "publish acme 10.64.1.10 app.acme.test")
    assert call(t, d, allow, "unpublish acme") == "OK unpublished: acme"
    assert not [f for f in os.listdir(d) if f.startswith("acme.")]          # no .prev copies of a removed deployment either
    assert call(t, d, allow, "unpublish acme").startswith("OK unchanged")
    assert call(t, d, allow, "publish other 10.64.1.10 app.acme.test").startswith("OK published")   # the names are free again


def test_a_host_without_the_includes_is_left_alone(tmp_path):
    t, d, allow = entry(tmp_path, sni=SNI, http=HTTP)
    assert call(t, d, allow, "publish acme 10.64.1.10 app.acme.test").startswith("OK skipped")
    assert not os.listdir(d)


def test_the_shipped_examples_include_the_generated_entries():
    base = os.path.join(os.path.dirname(__file__), "..", "deploy", "public-entry")
    sni = open(os.path.join(base, "ou-public-sni.conf")).read()
    http = open(os.path.join(base, "ou-public-http.conf")).read()
    assert "include /etc/nginx/ou-public.d/*.map;" in sni and "include /etc/nginx/ou-public.d/*.stream;" in sni
    assert "include /etc/nginx/ou-public.d/*.http;" in http
    wrapper = open(os.path.join(base, "ou-public-route")).read()
    assert 'ENTRY_DIR = "/etc/nginx/ou-public.d"' in wrapper


def test_this_hosts_own_addresses_are_refused(monkeypatch):
    monkeypatch.setattr(core, "_is_local", lambda ip: ip == "192.168.22.167")
    with pytest.raises(core.Refused, match="address of this host"):
        core.parse_request(b"publish acme 192.168.22.167 app.acme.test", ["192.168.22.0/24"])
    with pytest.raises(core.Refused, match="address of this host"):
        core.parse_request(b"acme 192.168.22.167", ["192.168.22.0/24"])
    assert core.parse_request(b"acme 192.168.22.125", ["192.168.22.0/24"]) == ("set", "acme", "192.168.22.125")


def test_is_local_knows_loopback_and_a_foreign_address():
    assert core._is_local("127.0.0.1") and not core._is_local("192.0.2.77")


def test_publish_needs_a_port_80_address_to_copy(tmp_path):
    t, d, allow = entry(tmp_path, http=MAIN_HTTP.replace("listen 192.168.22.167:80 default_server;", "listen 80 default_server;")
                        .replace("listen 192.168.22.167:80;", "listen 80;"))
    r = call(t, d, allow, "publish acme 10.64.1.10 app.acme.test")
    assert r.startswith("ERROR") and "every address" in r and not os.listdir(d)


class _Ctx:
    def __init__(self, op, target="acme-prod-id"):
        self.step = {"op": op, "target": target, "params": {}}
        self.slug, self.plan, self.logs = "acme", {"vms": []}, []

    def log(self, m):
        self.logs.append(m)


def test_publish_step_sends_the_gateway_names_and_address(monkeypatch):
    from ics.deploy import configure
    sent = []
    monkeypatch.setattr(configure, "edge_served_names", lambda plan, vm, t: ["auth.acme.test", "app.acme.test"])
    monkeypatch.setattr(publicroute, "gateway_address", lambda ctx, vm: "192.168.22.140")
    monkeypatch.setattr(publicroute, "_signed", lambda kf, op, **f: (op, f))
    monkeypatch.setattr(publicroute, "_ask", lambda line, p, t: sent.append(line) or "published: acme")
    ctx = _Ctx("publish")
    out = publicroute.h_public_entry(ctx)
    assert sent == [("publish", {"slug": "acme", "ip": "192.168.22.140", "names": ["app.acme.test", "auth.acme.test"]})]
    assert out["result"] == "published: acme" and out["names"] == ["auth.acme.test", "app.acme.test"]
    publicroute.h_public_entry(_Ctx("unpublish"))
    assert sent[-1] == ("unpublish", {"slug": "acme"})


def test_a_refused_publish_is_logged_and_never_fails_the_deployment(monkeypatch):
    from ics.deploy import configure
    monkeypatch.setattr(configure, "edge_served_names", lambda plan, vm, t: ["app.acme.test"])
    monkeypatch.setattr(publicroute, "gateway_address", lambda ctx, vm: "192.168.22.140")
    monkeypatch.setattr(publicroute, "_signed", lambda kf, op, **f: b"x")

    def refuse(line, p, t):
        raise publicroute.PublicRouteError("the public entry helper refused or failed: ERROR already routed: app.acme.test")
    monkeypatch.setattr(publicroute, "_ask", refuse)
    ctx = _Ctx("publish")
    out = publicroute.h_public_entry(ctx)
    assert out["result"] == "not updated" and "already routed" in out["error"] and "NOT updated" in ctx.logs[-1]
    # the route action after a move stays strict: a failure there fails the step (the gateway has moved, traffic must follow)
    ctx = _Ctx("route")
    ctx.step["params"] = {"address": "10.64.1.10/24"}
    with pytest.raises(publicroute.PublicRouteError):
        publicroute.h_public_entry(ctx)


def test_destroy_unpublishes_first():
    from ics.deploy.state import destroy_steps
    plan = {"vms": [{"name": "a-files", "components": ["files"], "tenant": None},
                    {"name": "a-id", "components": ["identity", "edge"], "tenant": None}]}
    steps = destroy_steps(plan)
    assert steps[0]["key"] == "public.unpublish:a-id" and steps[0]["op"] == "unpublish"
    assert all("public.unpublish:a-id" in s["depends_on"] for s in steps if s["key"].startswith("vm.stop:"))


def test_bootstrap_public_entry_renders_the_same_layout_as_the_examples():
    """bootstrap.sh --public-entry generates the SNI router and port 80 with the include lines the helper needs, never replaces a file a
    person wrote, moves the console behind the router with the PROXY protocol, and opens 80/443 to nginx."""
    b = open(os.path.join(os.path.dirname(__file__), "..", "deploy", "bootstrap.sh")).read()
    fn = b[b.index("public_entry() {"):b.index("\n}\n\n# ---", b.index("public_entry() {"))]
    for needle in ("include /etc/nginx/ou-public.d/*.map;", "include /etc/nginx/ou-public.d/*.stream;", "include /etc/nginx/ou-public.d/*.http;",
                   "listen $LISTEN_IP:443;", "ssl_preread on;", "proxy_protocol on;", "listen $LISTEN_IP:80 default_server;", "return 444;",
                   "exists and was not written by bootstrap.sh: left as it is", "include /etc/nginx/ou-public-sni.conf;"):
        assert needle in fn, needle
    assert 'CONSOLE_LISTEN="127.0.0.1:4443 ssl http2 proxy_protocol"' in b and "real_ip_header proxy_protocol;" in b
    assert "tcp dport { 80, 443 } accept" in b and "PKGS+=(libnginx-mod-stream)" in b
    assert '--public-entry needs the TLS console' in b
