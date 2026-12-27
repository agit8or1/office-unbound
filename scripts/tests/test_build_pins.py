"""Offline regressions for the dependency pins used in the build jobs."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "blueprints/build/oci/idfiles/01-fetch-verify.sh"
WORKFLOWS = ROOT / ".github/workflows"


class BuildPinTests(unittest.TestCase):
    def test_workflow_pins(self):
        backend = (WORKFLOWS / "backend.yml").read_text()
        self.assertNotIn("pip install --upgrade pip", backend)
        self.assertIn("pip install --require-hashes --no-deps -r requirements-dev.lock", backend)
        windows = (WORKFLOWS / "desktop-windows.yml").read_text()
        self.assertRegex(windows, r"choco install nsis --version=\d+\.\d+\.\d+ ")

    def run_builder(self, altered):
        # Serve matching metadata even for an altered file. Only the local
        # pins can reject a coordinated change to the file and its checksums.
        script = BUILDER.read_text()
        for name in ("KC", "OC"):
            fixture = hashlib.sha256(name.encode()).hexdigest()
            script, count = re.subn(rf"{name}_SHA256=[a-f0-9]{{64}}", f"{name}_SHA256={fixture}", script)
            self.assertEqual(count, 1)
        commands = r"""
curl() {
  case "$*" in
    *" -o kc.tgz "*) printf 'KC%s' "$KC_EXTRA" > kc.tgz ;;
    *" -o opencloud "*) printf 'OC%s' "$OC_EXTRA" > opencloud ;;
    *".tar.gz.sha256") sha256sum kc.tgz | cut -d' ' -f1 ;;
    *".tar.gz.sha1") sha1sum kc.tgz | cut -d' ' -f1 ;;
    *"linux-amd64.sha256") sha256sum opencloud ;;
    *"api.github.com/"*) printf '{"assets":[{"name":"opencloud-%s-linux-amd64","digest":"sha256:%s"}]}' "$OC" "$(sha256sum opencloud | cut -d' ' -f1)" ;;
    *) return 9 ;;
  esac
}
tar() { touch extracted; }
chown() { :; }
"""
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(PATH=os.defpath, W=tmp, KC_EXTRA="!" if altered == "KC" else "",
                       OC_EXTRA="!" if altered == "OC" else "")
            run = subprocess.run(["bash"], input=commands + script, cwd=tmp, env=env,
                                 capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 4 if altered else 0, run.stderr)
            if altered:
                product = "keycloak" if altered == "KC" else "opencloud"
                self.assertIn(f"REFUSED: {product} checksums disagree", run.stderr)
            self.assertEqual((Path(tmp) / "extracted").exists(), not altered)

    def test_matching_releases(self):
        self.run_builder(None)

    def test_changed_keycloak(self):
        self.run_builder("KC")

    def test_changed_opencloud(self):
        self.run_builder("OC")


if __name__ == "__main__":
    unittest.main()
