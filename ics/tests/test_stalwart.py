"""Local TLS integration tests, no live credentials or external network."""
import json
import unittest
from urllib.parse import urlsplit
from uuid import uuid4

from ics import checks, experimental, stalwart
from .lab_mock import HttpsMock


class InventoryTests(unittest.TestCase):
    def setUp(self):
        previous = [f["name"] for f in experimental.state() if f["enabled"]]
        self.addCleanup(experimental.configure, previous)
        experimental.configure(["stalwart"])
        self.web = HttpsMock()
        self.addCleanup(self.web.stop)
        self.cfg = dict(host="127.0.0.1", port=urlsplit(self.web.base).port,
                        domains=["EXAMPLE.org"], fingerprint_sha256=self.web.fp)

    def probe(self, payload, status=200, allow=True):
        self.web.routes[("POST", "/jmap/")] = (status, payload)
        cfg = checks.validate_config("stalwart_inventory", self.cfg)
        return checks.run_check("stalwart_inventory", cfg, "test-only", allow_loopback=allow)

    def reply(self, aliases):
        rows = [{"name": "example.org", "aliases": aliases}]
        return json.dumps({"methodResponses": [["x:Domain/get", {"list": rows}, "inventory"]]}).encode()

    def test_disabled(self):
        experimental.configure([])
        self.assertEqual(self.probe(self.reply([])).status, "critical")
        self.assertFalse(self.web.seen)

    def test_inventory(self):
        outcome = self.probe(self.reply([]))
        self.assertEqual(outcome.status, "ok", outcome)
        [(method, path, headers, body)] = self.web.seen
        self.assertEqual(headers["Authorization"], "Bearer test-only")
        self.assertEqual(json.loads(body), stalwart.request_body())

    def test_foreign_alias_redacted(self):
        out = self.probe(self.reply(["foreign.example"]))
        self.assertEqual(out.status, "critical")
        self.assertNotIn("foreign.example", str(out))

    def test_untrusted(self):
        self.cfg["fingerprint_sha256"] = "11" * 32
        self.assertEqual(self.probe(self.reply([])).status, "critical")
        self.assertFalse(self.web.seen)

    def test_guard(self):
        self.assertEqual(self.probe(self.reply([]), allow=False).status, "critical")
        self.assertFalse(self.web.seen)

    def test_http_errors(self):
        for code in (301, 403, 500):
            out = self.probe(b"test-only", code)
            self.assertEqual(out.status, "critical")
            self.assertNotIn("test-only", str(out))

    def test_invalid_body(self):
        for body in (b"{}", b"not json", b"x" * (checks.MAX_BODY + 1)):
            self.assertEqual(self.probe(body).status, "critical")

    def test_preview(self):
        org, dep = uuid4(), uuid4()
        first = stalwart.preview(org, dep, "Example.org")
        self.assertFalse(first["cutover_allowed"])
        self.assertEqual(first["domains"], ["example.org"])
        self.assertNotEqual(first["instance_key"], stalwart.preview(uuid4(), dep, "example.org")["instance_key"])
        with self.assertRaises(ValueError):
            stalwart.preview(org, dep, "a.example/path")


class ReconciliationTests(unittest.TestCase):
    def reply(self, *names):
        data = {"state": "rev-1", "list": [{"name": name} for name in names]}
        return {"methodResponses": [["x:Domain/get", data, "inventory"]]}

    def test_reconcile_and_retry(self):
        from unittest.mock import Mock
        created = {"created": {"primary": {"id": "one"}}}
        result = {"methodResponses": [["x:Domain/set", created, "provision"]]}
        populated = self.reply("example.org")
        send = Mock(side_effect=[self.reply(), result, populated, populated])
        self.assertEqual(stalwart.reconcile_primary("example.org", send), "created")
        self.assertEqual(stalwart.reconcile_primary("example.org", send), "already_present")
        calls = [c.args[0]["methodCalls"][0] for c in send.call_args_list]
        self.assertEqual([c[0] for c in calls], ["x:Domain/get", "x:Domain/set", "x:Domain/get", "x:Domain/get"])
        self.assertEqual(calls[1][1]["ifInState"], "rev-1")

    def test_conflict(self):
        from unittest.mock import Mock
        send = Mock(return_value=self.reply("other.org"))
        with self.assertRaises(ValueError):
            stalwart.reconcile_primary("example.org", send)
        self.assertEqual(send.call_count, 1)

    def test_stale_state(self):
        from unittest.mock import Mock
        send = Mock(side_effect=[self.reply(), {"methodResponses": [["error", {"type": "stateMismatch"}, "provision"]]}])
        with self.assertRaises(ValueError):
            stalwart.reconcile_primary("example.org", send)
        self.assertEqual(send.call_count, 2)
