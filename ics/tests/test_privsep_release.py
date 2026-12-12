"""OA-1 privilege separation, release publishing rules (ics/deploy/privsep/sudoers/ou-priv-release, 2026-12-12): exact-argument sudo rules for
the two release tools that verify their own input, nothing that runs code from a checkout as root; registered in apply/revert/in-machine test;
the key manifest lists the secrets added since the first audit (routing key, beta bundle key, routing helper state)."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PRIV = Path(__file__).resolve().parents[1] / "deploy" / "privsep"
RULES = (PRIV / "sudoers" / "ou-priv-release").read_text()


def _alias(name):
    m = re.search(rf"^Cmnd_Alias {name} = (\S+) \^(.+)\$$", RULES, re.M)
    assert m, name
    return m.group(1), re.compile("^" + m.group(2) + "$")


def test_only_exact_commands_never_all_never_a_checkout():
    body = "\n".join(ln for ln in RULES.splitlines() if not ln.startswith("#"))
    assert "ALL=(root) NOPASSWD: OU_BUNDLE_SIGN, OU_ARTIFACT_PUBLISH" in body
    assert "NOPASSWD: ALL" not in body and "NOPASSWD:ALL" not in body
    assert "install.sh" not in body and "make-bundle" not in body and "python" not in body
    assert "env_reset, !setenv, !env_editor" in body


@pytest.mark.parametrize("args,ok", [
    ("sign /var/lib/office-unbound/bundles/0.13.76/ou-release-0.13.76.json", True),
    ("sign /var/lib/office-unbound/bundles/0.13.76/../../../../etc/shadow", False),
    ("sign /var/lib/office-unbound/bundles/0.13.76/ou-release-0.13.76.json extra", False),
    ("keygen", False),
    ("sign /tmp/ou-release-0.13.76.json", False),
])
def test_bundle_signing_takes_one_manifest_path(args, ok):
    prog, rx = _alias("OU_BUNDLE_SIGN")
    assert prog == "/usr/local/sbin/ou-bundle-sign" and bool(rx.fullmatch(args)) is ok


@pytest.mark.parametrize("args,ok", [
    ("apt --src /var/lib/office-unbound/pkgbuild/repo --channels dev", True),
    ("apt --src /var/lib/office-unbound/pkgbuild/repo --channels dev,stable", True),
    ("apt --src /tmp/evil --channels dev", False),
    ("apt --src /var/lib/office-unbound/pkgbuild/repo --channels dev --force", False),
    ("image --src /var/lib/office-unbound/pkgbuild/repo --channels dev", False),
])
def test_artifact_publishing_takes_the_pipeline_tree_only(args, ok):
    prog, rx = _alias("OU_ARTIFACT_PUBLISH")
    assert prog == "/usr/local/sbin/ou-artifact-publish" and bool(rx.fullmatch(args)) is ok


def test_registered_with_apply_revert_and_the_machine_test():
    for f in ("apply-privsep.sh", "revert-privsep.sh", "tests/in-machine-test.sh"):
        assert "ou-priv-release" in (PRIV / f).read_text(), f


def test_the_key_manifest_lists_the_new_secrets():
    m = (PRIV / "tests" / "keys.manifest").read_text()
    assert "/etc/office-unbound/public-route-signer.key|ics|" in m
    assert "/var/lib/ou-public-route||" in m
    assert "/var/lib/ou-release/beta/ou-release-beta.key|ou-release|" in m


@pytest.mark.skipif(not shutil.which("visudo") and not os.path.exists("/usr/sbin/visudo"), reason="visudo not installed")
def test_sudo_accepts_the_file(tmp_path):
    f = tmp_path / "ou-priv-release"
    f.write_text(RULES.replace("@OPERATOR@", "administrator"))
    r = subprocess.run([shutil.which("visudo") or "/usr/sbin/visudo", "-c", "-f", str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
