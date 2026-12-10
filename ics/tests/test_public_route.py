"""ou-public-route (ics/public_route_core.py, client ics/network/publicroute.py): after a deployment's gateway VM moved onto its tenant network,
this host's public entry follows it with no hand edit (owner 2026-12-10). The helper's closed request language, the tagged-line-only rewrite,
apply + rollback against temporary files, and the client against a fake socket helper."""
import io
import os
import socket
import threading

import pytest

from ics import public_route_core as core
from ics.network import publicroute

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
    (b"p" * 300, "larger than"),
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
    msg = core.apply("prod", "10.64.1.10", t, ["/bin/sh", "-c", f"echo test >> {log}"], ["/bin/sh", "-c", f"echo reload >> {log}"])
    assert msg == "applied: prod -> 10.64.1.10 (2 file(s))"
    assert log.read_text() == "test\nreload\n"
    assert "10.64.1.10:443" in open(t[0]).read() and "http://10.64.1.10:80" in open(t[1]).read()
    assert open(t[0] + ".prev").read() == SNI and open(t[1] + ".prev").read() == HTTP
    assert core.apply("prod", "10.64.1.10", t, ["/bin/false"], ["/bin/false"]).startswith("unchanged")   # idempotent: a retried step


def test_nginx_refusal_restores_both_files_and_does_not_reload(tmp_path):
    t = _files(tmp_path)
    log = tmp_path / "log"
    with pytest.raises(core.Refused, match="previous files were restored"):
        core.apply("prod", "10.64.1.10", t, ["/bin/sh", "-c", "echo bad config >&2; exit 1"], ["/bin/sh", "-c", f"echo reload >> {log}"])
    assert open(t[0]).read() == SNI and open(t[1]).read() == HTTP and not log.exists()


def test_a_host_without_a_tagged_entry_is_left_alone(tmp_path):
    t = _files(tmp_path)
    assert core.apply("nobody", "10.64.1.10", t, ["/bin/false"], ["/bin/false"]).startswith("skipped")
    assert open(t[0]).read() == SNI and not os.path.exists(t[0] + ".prev")


def test_main_answers_one_line_on_the_socket(tmp_path, capsys):
    t = _files(tmp_path)
    allow = tmp_path / "allow"
    allow.write_text("# pool\n10.64.0.0/16\n")
    assert core.main(["set", "--socket"], io.BytesIO(b"prod 192.168.22.9\n"), t, str(allow), ["/bin/true"], ["/bin/true"]) == 0
    assert capsys.readouterr().out.startswith("ERROR 192.168.22.9 is not inside")
    assert core.main(["set", "--socket"], io.BytesIO(b"prod 10.64.1.10\n"), t, str(allow), ["/bin/true"], ["/bin/true"]) == 0
    assert capsys.readouterr().out == "OK applied: prod -> 10.64.1.10 (2 file(s))\n"
    assert core.main(["rm", "-rf"], io.BytesIO(b""), t, str(allow), ["/bin/true"], ["/bin/true"]) == 2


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
    got = _fake_helper(p, b"OK applied: prod -> 10.64.1.10 (2 file(s))\n")
    assert publicroute.set_gateway("prod", "10.64.1.10", sock_path=p) == "applied: prod -> 10.64.1.10 (2 file(s))"
    assert got == [b"prod 10.64.1.10\n"]
    p2 = str(tmp_path / "t.sock")
    _fake_helper(p2, b"ERROR refused\n")
    with pytest.raises(publicroute.PublicRouteError, match="refused"):
        publicroute.set_gateway("prod", "10.64.1.10", sock_path=p2)
    with pytest.raises(publicroute.PublicRouteError, match="ou-public-route.socket installed"):
        publicroute.set_gateway("prod", "10.64.1.10", sock_path=str(tmp_path / "missing.sock"))
    with pytest.raises(ValueError):
        publicroute.set_gateway("prod", "not-an-ip", sock_path=p)


def test_the_shipped_examples_tag_the_gateway_lines():
    root = os.path.join(os.path.dirname(__file__), "..", "deploy", "public-entry")
    sni = open(os.path.join(root, "ou-public-sni.conf")).read()
    http = open(os.path.join(root, "ou-public-http.conf")).read()
    assert core.rewrite(sni, "officeunbound8", "10.64.1.10")[1] == 1 and core.rewrite(http, "officeunbound8", "10.64.1.10")[1] == 1
