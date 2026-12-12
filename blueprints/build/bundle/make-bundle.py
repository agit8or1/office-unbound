#!/opt/office-unbound/ics/.venv/bin/python -I
"""Build the release bundle for one version (PA-01, ADR-0020 step 1; owner 2026-12-11 "make sure install is simple").

A fresh ICS needs what deployments install: the golden VM image, the signed apt repository and the container images the catalog pins. This
collects them from THIS host's artifact service EXACTLY as they are (the packages keep their channel signatures, the images their cosign
signature attachments, the golden release its signed manifest and test attestation), packs each into one file named by its content, and writes
the bundle manifest `ou-release-<version>.json`, which binds every file by size and sha256 and is signed by the beta bundle key
(ou-bundle-sign). Nothing inside is re-signed: the importer (ics/deploy/artifacts/ou-bundle-import) verifies the manifest first, then every file,
then hands each piece to ou-artifact-publish, which verifies the channel signatures again.

Files already attached to an earlier release (same name and sha256, found in --previous manifests) are not uploaded again: the manifest points at
the release that holds them ("tag").

  sudo /opt/office-unbound/ics/.venv/bin/python -I make-bundle.py --version 0.13.65 --out /var/lib/office-unbound/bundles/0.13.65 \
       [--previous /var/lib/office-unbound/bundles/0.13.64/ou-release-0.13.64.json ...]
Then: sudo ou-bundle-sign sign <out>/ou-release-<version>.json, and upload the files listed in <out>/UPLOAD.

SBOMs (PA-01): `sbom-<version>.tar` holds one CycloneDX document per bundled artifact: the golden image's own SBOM (made by its build,
recipe.sh), one for the apt repository built from its signed Packages index (every package with version, architecture and sha256), and one per
container image made by the pinned, checksum-verified syft (blueprints/build/tools.env) from the exact digest in this host's registry. It is
listed under the manifest's own `sboms` key (signed with everything else), not under `files`: installing never downloads it, and an older
importer ignores it."""
import argparse
import subprocess
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import ssl
import sys
import tarfile
import urllib.parse
import urllib.request

SCHEMA = "ou-release-bundle-v1"
REPO_URL = "https://github.com/agit8or1/office-unbound"
ART = "/var/lib/office-unbound/artifacts"
GOLDEN = "/var/lib/office-unbound/golden-releases"
ACCEPT = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def sha256_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def deterministic_tar(out: str, members: list[tuple[str, str]]) -> None:
    """(path in archive, file on disk): regular files only, fixed owner/mode/mtime, sorted, so the same content gives the same sha256."""
    with tarfile.open(out + ".part", "w", format=tarfile.PAX_FORMAT) as t:
        for arc, src in sorted(members):
            ti = tarfile.TarInfo(arc)
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = os.path.getsize(src), 0o644, 0, 0, 0, "root", "root"
            with open(src, "rb") as f:
                t.addfile(ti, f)
    os.replace(out + ".part", out)


def tree(root: str, prefix: str) -> list[tuple[str, str]]:
    out = []
    for d, _, files in os.walk(root, followlinks=False):
        for f in files:
            p = os.path.join(d, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            out.append((prefix + "/" + os.path.relpath(p, root), p))
    return out


class Registry:
    def __init__(self, base: str, ca: str):
        self.base, self.ctx = base.rstrip("/"), ssl.create_default_context(cafile=ca)

    def open(self, path: str, accept: str = "*/*"):
        return urllib.request.urlopen(urllib.request.Request(self.base + path, headers={"Accept": accept}), context=self.ctx, timeout=300)

    def get(self, path: str, accept: str = "*/*") -> tuple[bytes, str]:
        with self.open(path, accept) as r:
            return r.read(), r.headers.get("Content-Type", "")


def export_image(reg: Registry, repo: str, digest: str, work: str) -> list[tuple[str, str]]:
    """A static registry tree (v2/<repo>/manifests/<ref>, v2/<repo>/blobs/<digest>) of the image and its signature attachment: the importer reads
    it through file:// with ou-artifact-publish's normal registry client."""
    base = os.path.join(work, "v2", repo)
    os.makedirs(os.path.join(base, "manifests"), exist_ok=True)
    os.makedirs(os.path.join(base, "blobs"), exist_ok=True)
    files = []

    def put(rel: str, data: bytes):
        p = os.path.join(base, rel)
        with open(p, "wb") as f:
            f.write(data)
        files.append((f"v2/{repo}/{rel}", p))

    m, _ = reg.get(f"/v2/{repo}/manifests/{digest}", ACCEPT)
    if "sha256:" + hashlib.sha256(m).hexdigest() != digest:
        raise SystemExit(f"{repo}: the registry served another manifest than {digest}")
    put(f"manifests/{digest}", m)
    sig_tag = "sha256-" + digest.split(":")[1] + ".sig"
    s, _ = reg.get(f"/v2/{repo}/manifests/{sig_tag}", "application/vnd.oci.image.manifest.v1+json")
    put(f"manifests/{sig_tag}", s)
    mj, sj = json.loads(m), json.loads(s)
    for d in sorted({mj["config"]["digest"], *(x["digest"] for x in mj["layers"]), sj["config"]["digest"], *(x["digest"] for x in sj["layers"])}):
        p = os.path.join(base, "blobs", d)
        h = hashlib.sha256()
        with reg.open(f"/v2/{repo}/blobs/{d}") as r, open(p, "wb") as f:
            for b in iter(lambda: r.read(1 << 20), b""):
                h.update(b)
                f.write(b)
        if "sha256:" + h.hexdigest() != d:
            raise SystemExit(f"{repo}: blob {d[:19]} does not hash to its digest")
        files.append((f"v2/{repo}/blobs/{d}", p))
    return files


TOOLS = "/var/lib/office-unbound/bundles/.tools"
CDX_TIME = "1970-01-01T00:00:00Z"   # fixed: a release SBOM must not differ only by the wall clock


def tools_env() -> dict:
    here = os.path.dirname(os.path.abspath(__file__))
    return dict(line.strip().split("=", 1) for line in open(os.path.join(here, "..", "tools.env")) if "=" in line and not line.startswith("#"))


def syft() -> str:
    """The pinned syft (tools.env URL + sha256), downloaded once into TOOLS and checked before every use."""
    env = tools_env()
    os.makedirs(TOOLS, mode=0o700, exist_ok=True)
    tgz, exe = os.path.join(TOOLS, os.path.basename(env["SYFT_URL"])), os.path.join(TOOLS, "syft-" + env["SYFT_SHA256"][:16])
    if not os.path.exists(tgz) or sha256_file(tgz) != env["SYFT_SHA256"]:
        if not env["SYFT_URL"].startswith("https://github.com/anchore/syft/releases/download/"):
            raise SystemExit("tools.env SYFT_URL is not an anchore/syft GitHub release")
        with urllib.request.urlopen(env["SYFT_URL"], timeout=300) as r, open(tgz + ".part", "wb") as f:   # noqa: S310 - fixed https URL
            shutil.copyfileobj(r, f, 1 << 20)
        os.replace(tgz + ".part", tgz)
    if sha256_file(tgz) != env["SYFT_SHA256"]:
        os.remove(tgz)
        raise SystemExit("REFUSED: syft download does not match SYFT_SHA256 in tools.env")
    if not os.path.exists(exe):
        with tarfile.open(tgz) as t, t.extractfile("syft") as src, open(exe + ".part", "wb") as dst:
            shutil.copyfileobj(src, dst)
        os.chmod(exe + ".part", 0o700)
        os.replace(exe + ".part", exe)
    return exe


def normalise_cdx(doc: dict, name: str) -> dict:
    """Drop the two run-dependent CycloneDX fields (random serialNumber, wall-clock timestamp), as the golden build does."""
    doc.pop("serialNumber", None)
    doc.setdefault("metadata", {})["timestamp"] = CDX_TIME
    doc["metadata"].setdefault("properties", []).append({"name": "io.officeunbound.bundle-artifact", "value": name})
    return doc


def image_sbom(exe: str, registry_host: str, ca: str, repo: str, digest: str) -> dict:
    env = {"PATH": "/usr/bin:/bin", "HOME": TOOLS, "SYFT_CHECK_FOR_APP_UPDATE": "false", "SYFT_REGISTRY_CA_CERT": ca}
    r = subprocess.run([exe, "scan", f"registry:{registry_host}/{repo}@{digest}", "-o", "cyclonedx-json", "-q"],
                       capture_output=True, text=True, env=env, timeout=1800)
    if r.returncode != 0:
        raise SystemExit(f"syft {repo}@{digest[:19]}: {r.stderr.strip()[-300:]}")
    doc = json.loads(r.stdout.replace(registry_host + "/", ""))   # the public SBOM names the image by repository, never this host's address
    if registry_host in json.dumps(doc):
        raise SystemExit(f"syft {repo}@{digest[:19]}: the SBOM still names the build host's registry")
    if not doc.get("components"):
        raise SystemExit(f"syft {repo}@{digest[:19]}: no component inventory")
    return doc


def apt_sbom(root: str, channel: str, name: str) -> dict:
    """CycloneDX from the signed repository's own Packages index (no guessing: name, version, architecture, sha256 as apt verifies them)."""
    comps = []
    for dirpath, _dirs, fnames in os.walk(os.path.join(root, "dists", channel)):
        if "Packages" not in fnames:
            continue
        for stanza in open(os.path.join(dirpath, "Packages"), encoding="utf-8").read().split("\n\n"):
            f = {}
            for line in stanza.splitlines():
                if line[:1] not in (" ", "\t") and ":" in line:
                    k, v = line.split(":", 1)
                    f[k] = v.strip()
            if not f.get("Package") or not f.get("Version"):
                continue
            arch = f.get("Architecture", "all")
            c = {"type": "application", "name": f["Package"], "version": f["Version"],
                 "purl": f"pkg:deb/officeunbound/{f['Package']}@{urllib.parse.quote(f['Version'], safe='')}?arch={arch}&distro={channel}",
                 "bom-ref": f"{f['Package']}@{f['Version']}:{arch}"}
            if f.get("SHA256"):
                c["hashes"] = [{"alg": "SHA-256", "content": f["SHA256"]}]
            if f.get("Maintainer"):
                c["supplier"] = {"name": f["Maintainer"]}
            comps.append(c)
    uniq = {c["bom-ref"]: c for c in comps}
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": CDX_TIME, "component": {"type": "application", "name": name, "version": channel},
                         "tools": {"components": [{"type": "application", "name": "make-bundle.py (Packages index)"}]}},
            "components": [uniq[k] for k in sorted(uniq)]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--previous", action="append", default=[])
    ap.add_argument("--channel", default="dev")
    ap.add_argument("--no-sbom", action="store_true", help="leave the SBOM out (tests only)")
    a = ap.parse_args()
    if not VERSION.fullmatch(a.version):
        raise SystemExit("--version X.Y.Z")
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "ics"))
    from ics.deploy.catalog import load_catalog
    env = dict(line.strip().split("=", 1) for line in open("/etc/office-unbound/ics.env") if line.startswith("OU_ARTIFACT_") and "=" in line)
    reg = Registry("https://" + env["OU_ARTIFACT_BASE"].split("//")[-1], env["OU_ARTIFACT_CA_FILE"])
    cat = load_catalog()
    os.makedirs(a.out, exist_ok=True)
    work = os.path.join(a.out, ".work")
    hosted = {}
    for p in a.previous:
        pm = json.load(open(p))
        for f in pm["files"] + pm.get("sboms", []):
            hosted[(f["name"], f["sha256"])] = f["tag"]
    files, images = [], []

    sboms: list = []
    sbom_dir = os.path.join(work, "sbom")
    os.makedirs(sbom_dir, exist_ok=True)

    def sbom_put(fname: str, doc: dict):
        with open(os.path.join(sbom_dir, fname), "w") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
            f.write("\n")

    def add(kind: str, name: str, members: list[tuple[str, str]], into: list | None = None, **extra):
        out = os.path.join(a.out, name)
        deterministic_tar(out, members)
        sha = sha256_file(out)
        tag = hosted.get((name, sha), f"v{a.version}")
        (files if into is None else into).append({"name": name, "kind": kind, "sha256": sha, "size": os.path.getsize(out), "tag": tag, **extra})
        print(f"{kind:7} {name} {os.path.getsize(out) / 1e6:9.1f} MB  {'(already on ' + tag + ')' if tag != 'v' + a.version else 'new'}", flush=True)
        if tag != f"v{a.version}":
            os.remove(out)   # identical bytes are already attached to that release; keep only what this release uploads

    # golden image: the newest signed release directory for the default OS
    os_id = cat.meta.default_os_image
    rels = sorted(d for d in os.listdir(GOLDEN) if d.startswith(os_id + "-"))
    if not rels:
        raise SystemExit(f"no golden release for {os_id} in {GOLDEN}")
    g = rels[-1]
    add("golden", f"golden-{g}.tar", tree(os.path.join(GOLDEN, g), g), release=g)
    if not a.no_sbom:
        gs = [n for n in os.listdir(os.path.join(GOLDEN, g)) if n.endswith(".sbom.cdx.json")]
        if len(gs) != 1:
            raise SystemExit(f"golden release {g} has {len(gs)} SBOM files, expected 1")
        sbom_put(f"golden-{g}.cdx.json", normalise_cdx(json.load(open(os.path.join(GOLDEN, g, gs[0]))), f"golden-{g}.tar"))
    # apt: the live (current) signed repository, verbatim
    cur = os.path.realpath(os.path.join(ART, "apt", "current"))
    inrel = sha256_file(os.path.join(cur, "dists", a.channel, "InRelease"))[:16]
    add("apt", f"apt-{a.channel}-{inrel}.tar", tree(cur, "apt"), channel=a.channel)
    if not a.no_sbom:
        sbom_put(f"apt-{a.channel}-{inrel}.cdx.json", apt_sbom(cur, a.channel, f"apt-{a.channel}-{inrel}.tar"))
        exe = syft()
    # images: every distinct digest the catalog pins
    seen = set()
    for comp in sorted(cat.components.values(), key=lambda c: c.name):
        for art in comp.artifacts:
            if art.kind != "oci" or art.digest in seen:
                continue
            seen.add(art.digest)
            repo = art.image.split("/", 1)[1]
            wd = os.path.join(work, repo.replace("/", "_") + "-" + art.digest[7:19])
            members = export_image(reg, repo, art.digest, wd)
            add("oci", f"oci-{repo.replace('/', '_')}-{art.digest[7:19]}.tar", members, repo=repo, digest=art.digest)
            images.append({"repo": repo, "digest": art.digest})
            if not a.no_sbom:
                n = f"oci-{repo.replace('/', '_')}-{art.digest[7:19]}"
                sbom_put(n + ".cdx.json", normalise_cdx(image_sbom(exe, reg.base.split("//", 1)[1], env["OU_ARTIFACT_CA_FILE"], repo, art.digest), n + ".tar"))
                print(f"sbom    {n}.cdx.json", flush=True)
    if not a.no_sbom:
        add("sbom", f"sbom-{a.version}.tar", tree(sbom_dir, "sbom"), into=sboms)
    manifest = {"schema": SCHEMA, "key": "beta", "version": a.version, "channel": a.channel,
                "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": REPO_URL, "catalog_sha256": cat.digest,
                "files": sorted(files, key=lambda f: f["name"])}
    if sboms:
        manifest["sboms"] = sboms
    mp = os.path.join(a.out, f"ou-release-{a.version}.json")
    with open(mp, "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
        f.write("\n")
    with open(os.path.join(a.out, "UPLOAD"), "w") as f:
        for x in manifest["files"] + manifest.get("sboms", []):
            if x["tag"] == f"v{a.version}":
                f.write(x["name"] + "\n")
    shutil.rmtree(work, ignore_errors=True)
    total = sum(x["size"] for x in files)
    new = sum(x["size"] for x in files if x["tag"] == f"v{a.version}")
    print(f"manifest {mp}: {len(files)} files, {total / 1e9:.2f} GB in all, {new / 1e9:.2f} GB new to upload")
    return 0


if __name__ == "__main__":
    sys.exit(main())
