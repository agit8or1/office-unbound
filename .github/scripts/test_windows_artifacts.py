"""Check the Windows installer job's cache boundary and workflow run selection."""
import json
import re
import subprocess
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / "workflows" / "desktop-windows.yml"


class WindowsArtifacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = WORKFLOW.read_text(encoding="utf-8")
        cls.job = text.split("\n  windows:\n", 1)[1].split("\n  bundle:\n", 1)[0]

    def test_no_shared_caches_in_artifact_consumer(self):
        self.assertIn("gh run download", self.job)
        self.assertNotRegex(self.job, r"(?im)^\s*(?:-\s*)?uses:\s*['\"]?actions/cache[/@]")
        self.assertNotRegex(self.job, r"(?im)^\s*cache:")
        self.assertIn("actions/setup-node@", self.job)
        self.assertIn("package-manager-cache: false", self.job)

    def test_run_selection(self):
        cases = [("pull_request", "desktop-pr"), ("workflow_dispatch", "other"),
                 ("pull_request_target", "main"), ("push", "desktop-build"),
                 ("workflow_dispatch", "desktop-qa"), ("workflow_dispatch", "main")]
        runs = [dict(databaseId=i, event=event, headBranch=branch)
                for i, (event, branch) in enumerate(cases, 1)]
        for step, expected in (("engine", ["4"]), ("prev", ["4", "5", "6"])):
            with self.subTest(step=step):
                body = self.job.split(f"id: {step}\n", 1)[1].split("\n      - ", 1)[0]
                self.assertIn("--status success", body)
                query = re.search(r" -q '([^']+)'", body)
                self.assertIsNotNone(query)
                result = subprocess.run(["jq", "-r", query[1]], input=json.dumps(runs),
                                        text=True, capture_output=True, check=True, timeout=5)
                self.assertEqual(result.stdout.splitlines(), expected)


if __name__ == "__main__":
    unittest.main()
