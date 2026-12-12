"""Release bundle (PA-01, owner 2026-12-11 "use a beta key"): ou-bundle-import trusts nothing before the beta-key signature of the manifest,
binds every file by size and sha256, unpacks only plain files, and the signer/importer agree on the key and its domain."""
import base64
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]


def load(path: Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


imp = load(ROOT / "ics" / "deploy" / "artifacts" / "ou-bundle-import", "ou_bundle_import")
signer = load(ROOT / "blueprints" / "build" / "bundle" / "ou-bundle-sign", "ou_bundle_sign")
mk = load(ROOT / "blueprints" / "build" / "bundle" / "make-bundle.py", "make_bundle")


def keys(tmp_path, key):
    d = tmp_path / "keys"
    d.mkdir()
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    (d / "ou-release-beta.pub").write_text(base64.b64encode(raw).decode() + "\n")
    (d / "ou-release-beta.FINGERPRINT").write_text(hashlib.sha256(raw).hexdigest() + "\n")
    return str(d)


def manifest(**over):
    m = {"schema": "ou-release-bundle-v1", "key": "beta", "version": "0.13.64", "channel": "dev",
         "files": [{"name": "apt-dev-0123456789abcdef.tar", "kind": "apt", "sha256": "a" * 64, "size": 10, "tag": "v0.13.64"},
                   {"name": "oci-ou_office-0ea6d453e8d8.tar", "kind": "oci", "sha256": "b" * 64, "size": 10, "tag": "v0.13.63",
                    "repo": "ou/office", "digest": "sha256:" + "c" * 64}]}
    m.update(over)
    return json.dumps(m).encode()


def sig(key, data):
    return base64.b64encode(key.sign(b"ou-release-bundle-beta-v1\n" + data))


def test_a_manifest_signed_with_the_beta_key_is_accepted(tmp_path):
    k = Ed25519PrivateKey.generate()
    m = imp.verify_manifest(manifest(), sig(k, manifest()), "0.13.64", keys(tmp_path, k))
    assert [f["kind"] for f in m["files"]] == ["apt", "oci"]


@pytest.mark.parametrize("case", ["other key", "tampered", "no domain", "other version", "not beta", "fingerprint"])
def test_anything_else_is_refused_before_a_file_is_touched(tmp_path, case):
    k, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    kd = keys(tmp_path, k)
    data, s, ver = manifest(), sig(k, manifest()), "0.13.64"
    if case == "other key":
        s = sig(other, data)
    elif case == "tampered":
        data = data.replace(b'"size": 10', b'"size": 11', 1)
    elif case == "no domain":
        s = base64.b64encode(k.sign(data))
    elif case == "other version":
        ver = "0.13.65"
    elif case == "not beta":
        data = manifest(key="stable"); s = sig(k, data)
    elif case == "fingerprint":
        Path(kd, "ou-release-beta.FINGERPRINT").write_text("0" * 64)
    with pytest.raises(imp.Refused):
        imp.verify_manifest(data, s, ver, kd)


@pytest.mark.parametrize("bad", [
    {"name": "../etc/passwd.tar"}, {"name": "apt-x.tar", "kind": "oci"}, {"size": 4 << 30}, {"size": 0}, {"tag": "main"},
    {"sha256": "zz"}, {"name": "evil-x.tar", "kind": "evil"},
])
def test_bad_file_entries_are_refused(tmp_path, bad):
    k = Ed25519PrivateKey.generate()
    m = json.loads(manifest())
    m["files"][0].update(bad)
    data = json.dumps(m).encode()
    with pytest.raises(imp.Refused):
        imp.verify_manifest(data, sig(k, data), "0.13.64", keys(tmp_path, k))


def test_bad_image_entries_are_refused(tmp_path):
    k = Ed25519PrivateKey.generate()
    m = json.loads(manifest())
    m["files"][1]["repo"] = "evil/../x"
    data = json.dumps(m).encode()
    with pytest.raises(imp.Refused, match="bad image entry"):
        imp.verify_manifest(data, sig(k, data), "0.13.64", keys(tmp_path, k))


def _tar(tmp_path, build):
    p = tmp_path / "a.tar"
    with tarfile.open(p, "w") as t:
        build(t)
    return str(p)


def _file(t, name, data=b"x"):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    t.addfile(ti, io.BytesIO(data))


@pytest.mark.parametrize("member", ["../escape", "/abs/path", "a/../../escape", "symlink", "dir-only"])
def test_archives_unpack_only_plain_files_below_their_root(tmp_path, member):
    def build(t):
        _file(t, "ok/file")
        if member == "symlink":
            ti = tarfile.TarInfo("ok/link"); ti.type = tarfile.SYMTYPE; ti.linkname = "/etc/shadow"; t.addfile(ti)
        elif member == "dir-only":
            ti = tarfile.TarInfo("ok/dir"); ti.type = tarfile.DIRTYPE; t.addfile(ti)
        else:
            _file(t, member)
    with pytest.raises(imp.Refused):
        imp.safe_extract(_tar(tmp_path, build), str(tmp_path / "out"))
    assert not (tmp_path / "escape").exists()


def test_a_plain_archive_unpacks(tmp_path):
    out = tmp_path / "out"
    imp.safe_extract(_tar(tmp_path, lambda t: _file(t, "v2/ou/x/blobs/sha256:" + "a" * 64, b"blob")), str(out))
    assert (out / "v2/ou/x/blobs" / ("sha256:" + "a" * 64)).read_bytes() == b"blob"


def test_the_committed_beta_key_and_both_programs_agree():
    kd = ROOT / "blueprints" / "build" / "keys"
    raw = base64.b64decode((kd / "ou-release-beta.pub").read_text().strip())
    assert len(raw) == 32 and hashlib.sha256(raw).hexdigest() == (kd / "ou-release-beta.FINGERPRINT").read_text().strip()
    assert signer.DOMAIN == imp.DOMAIN == b"ou-release-bundle-beta-v1\n" and signer.SCHEMA == imp.SCHEMA == mk.SCHEMA
    assert "beta" in signer.KEY and imp.KEYS.endswith("blueprints/build/keys")
    for f in ("ou-golden-release.pub.pem", "ou-test-attestor.pub", "ou-image-dev.pub.pem", "ou-release-dev.pub.asc"):
        assert (kd / f).read_text().strip(), f


def test_bundle_archives_are_reproducible(tmp_path):
    src = tmp_path / "src"
    (src / "d").mkdir(parents=True)
    (src / "d" / "b").write_bytes(b"2")
    (src / "a").write_bytes(b"1")
    mk.deterministic_tar(str(tmp_path / "1.tar"), mk.tree(str(src), "x"))
    os.utime(src / "a", (1, 1))
    mk.deterministic_tar(str(tmp_path / "2.tar"), list(reversed(mk.tree(str(src), "x"))))
    assert mk.sha256_file(str(tmp_path / "1.tar")) == mk.sha256_file(str(tmp_path / "2.tar"))


def test_release_script_uploads_the_manifest_last_and_checks_references_first():
    """scripts/release-bundle.sh: an installer must never see a manifest that names a file not yet on GitHub."""
    import pathlib, subprocess
    p = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "release-bundle.sh"
    s = p.read_text()
    assert subprocess.run(["bash", "-n", str(p)]).returncode == 0
    assert s.index("referenced files present") < s.index('gh release upload "$TAG" --repo "$REPO" "${NEW[@]}"') \
        < s.index('"ou-release-$V.json" "ou-release-$V.json.sig"')
    assert "verify_manifest(" in s and "exists already" in s and "set -euo pipefail" in s
    r = subprocess.run(["bash", str(p), "1.2"], capture_output=True, text=True)
    assert r.returncode == 2 and "X.Y.Z" in r.stderr


# ---------------------------------------------------------------- SBOMs in the bundle (PA-01)
def test_a_manifest_with_an_sbom_archive_is_accepted_and_the_importer_never_fetches_it(tmp_path):
    k = Ed25519PrivateKey.generate()
    sb = [{"name": "sbom-0.13.64.tar", "kind": "sbom", "sha256": "d" * 64, "size": 10, "tag": "v0.13.64"}]
    data = manifest(sboms=sb)
    m = imp.verify_manifest(data, sig(k, data), "0.13.64", keys(tmp_path, k))
    assert [f["kind"] for f in m["files"]] == ["apt", "oci"] and m["sboms"] == sb   # import iterates files only


def test_apt_sbom_comes_from_the_signed_packages_index(tmp_path):
    d = tmp_path / "dists" / "dev" / "main" / "binary-amd64"
    d.mkdir(parents=True)
    (d / "Packages").write_text("Package: ou-node-agent\nVersion: 0.10.30-ou49\nArchitecture: all\nMaintainer: Office Unbound\n"
                                "Description: agent\n multi-line\nSHA256: " + "e" * 64 + "\n\n"
                                "Package: gromox\nVersion: 3.13+ou2\nArchitecture: amd64\nSHA256: " + "f" * 64 + "\n")
    doc = mk.apt_sbom(str(tmp_path), "dev", "apt-dev-x.tar")
    assert doc["bomFormat"] == "CycloneDX" and doc["metadata"]["timestamp"] == mk.CDX_TIME
    assert [(c["name"], c["version"]) for c in doc["components"]] == [("gromox", "3.13+ou2"), ("ou-node-agent", "0.10.30-ou49")]
    assert doc["components"][0]["purl"] == "pkg:deb/officeunbound/gromox@3.13%2Bou2?arch=amd64&distro=dev"
    assert doc["components"][1]["hashes"] == [{"alg": "SHA-256", "content": "e" * 64}]
    assert mk.apt_sbom(str(tmp_path), "dev", "apt-dev-x.tar") == doc                     # reproducible


def test_sbom_normalisation_drops_run_dependent_fields():
    doc = mk.normalise_cdx({"bomFormat": "CycloneDX", "serialNumber": "urn:uuid:x", "metadata": {"timestamp": "2026-12-12T01:02:03Z"}}, "a.tar")
    assert "serialNumber" not in doc and doc["metadata"]["timestamp"] == mk.CDX_TIME
    assert {"name": "io.officeunbound.bundle-artifact", "value": "a.tar"} in doc["metadata"]["properties"]


def test_syft_is_the_pinned_build_tool():
    env = mk.tools_env()
    assert env["SYFT_URL"].startswith("https://github.com/anchore/syft/releases/download/v") and len(env["SYFT_SHA256"]) == 64


def test_release_script_checks_the_sbom_archive_too():
    import pathlib
    s = (pathlib.Path(__file__).resolve().parents[2] / "scripts" / "release-bundle.sh").read_text()
    assert 'mj["files"] + mj.get("sboms", [])' in s
