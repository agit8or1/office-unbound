"""Offline checks on what the release decision can send to stdout and disk."""
import importlib.util
import json
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("decision", ROOT / "scripts/release_decision.py")
rd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rd)


class DecisionPrivacyTests(unittest.TestCase):
    def test_open_alerts_block_without_reproducing_alerts(self):
        with patch.object(rd, "_run", return_value="100\n2\n") as command:
            result = rd.credential_alert_control()
        args = command.call_args.args
        self.assertIn("--paginate", args)
        self.assertIn("--jq", args)
        self.assertIn("length", args[args.index("--jq") + 1])
        self.assertTrue(any("secret-scanning/alerts?state=open" in arg for arg in args))
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["evidence"], [{"open_alerts": 102}])
        self.assertTrue(result["failures"])

    def test_only_a_verified_zero_can_pass(self):
        with patch.object(rd, "_run", return_value="0\n"):
            self.assertEqual(rd.credential_alert_control()["status"], "pass")
        for output in ("", "[]", "0\n-1", "null", "0\nunexpected output"):
            with self.subTest(output=output), patch.object(rd, "_run", return_value=output):
                with self.assertRaises(rd.Unavailable):
                    rd.credential_alert_control()

    def test_failed_command_does_not_echo_its_response(self):
        for output in (("private response", ""), ("", "private response")):
            with patch.object(rd.subprocess, "run", return_value=CompletedProcess([], 1, *output)):
                with self.assertRaises(rd.Unavailable) as failure:
                    rd.gh_json("example")
                self.assertNotIn("private response", str(failure.exception))

    def test_manual_evidence_does_not_copy_arbitrary_payloads(self):
        evidence = {"commit": "abc", "result": "pass", "log": "gate.log", "log_sha256": "d" * 64,
                    "steps": [{"step": "ics-pytest", "status": "pass"}], "details": "private response"}
        control = rd.manual_controls({"full-local-gate": evidence}, "abc", {"gate.log": "d" * 64}.get)[0]
        self.assertEqual(control["status"], "pass")
        self.assertNotIn("private response", json.dumps(control))
