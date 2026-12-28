import json
import unittest
from unittest.mock import patch

import stalwart_preflight as pilot


class Preflight(unittest.TestCase):
    def probe(self, rows, status=200):
        with patch.object(pilot.getpass, "getpass", return_value="dummy"), patch.object(
            pilot.http.client, "HTTPSConnection"
        ) as factory:
            conn = factory.return_value
            response = conn.getresponse.return_value
            response.status = status
            response.read.return_value = json.dumps({
                "methodResponses": [["x:Domain/get", {"list": rows}, "inventory"]]
            }).encode()
            result = pilot.check("mail.example.org", ["Example.org"])
            method, path, body, _ = conn.request.call_args.args
            self.assertEqual((method, path), ("POST", "/jmap/"))
            self.assertEqual(json.loads(body)["methodCalls"][0][0], "x:Domain/get")
            conn.close.assert_called_once()
            return result

    def test_match(self):
        self.assertTrue(self.probe([{"name": "example.org"}]))

    def test_foreign_alias(self):
        self.assertFalse(self.probe([{"name": "example.org", "aliases": ["other.org"]}]))

    def test_foreign_domain(self):
        self.assertFalse(self.probe([{"name": "example.org"}, {"name": "other.org"}]))

    def test_redirect(self):
        self.assertFalse(self.probe([], 307))

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            self.probe([{"name": "example.org"}] * 2)

    def test_invalid_host(self):
        with self.assertRaises(ValueError):
            pilot.check("mail.example.org@other.org", ["example.org"])

    def test_error(self):
        with self.assertRaises(ValueError):
            pilot.inventory({"methodResponses": [["error", {}, "inventory"]]})
