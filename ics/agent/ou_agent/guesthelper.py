"""Node-side executors for the guest runbooks. Started ONLY by the fixed template units ou-rb-podman@<rid>.service (User=ou-svc, no root)
and ou-rb-pkg@<rid>.service (root), which the agent may start through polkit. Usage: python3 -m ou_agent.guesthelper {podman|pkg} <rid>
The helper never trusts the spool file: it re-validates against the root-owned /etc/ou-agent/agent.json with the same code the agent used.
All commands are argv lists with absolute paths (no shell). Output: JSON result file in /run/ou-rb-<family>/<rid>.json."""
import json
import os
import re
import subprocess
import sys
import tempfile
import time

from . import guestspec as g
from .cfgspec import with_implied
from .proto import Reject

CONFIG = "/etc/ou-agent/agent.json"
SPOOL_DIR = "/run/ou-agent-spool"
RESULT_ROOT = "/run"
PODMAN, SYSTEMCTL, APT_GET, DPKG_QUERY, GPG = "/usr/bin/podman", "/usr/bin/systemctl", "/usr/bin/apt-get", "/usr/bin/dpkg-query", "/usr/bin/gpg"
APT_CACHE, DPKG = "/usr/bin/apt-cache", "/usr/bin/dpkg"
JOURNALCTL = "/usr/bin/journalctl"
APT_DIR = "/etc/ou-agent/apt"                 # root-owned: sources.list + keyrings/ + pinned-fingerprints
APT_STATE = "/var/lib/ou-pkg"
OU_KEYRING = "signed-by=/etc/ou-agent/apt/keyrings/ou-repo.asc"      # the Office Unbound repo line (guest/cloudinit.py); everything else is a distro archive
RID_RE = re.compile(r"^r[0-9a-f]{16}$")
MAX_OUT = 4000


def home():
    return g.SERVICE_HOME


def user_env():
    uid = os.getuid()
    return {"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": home(), "XDG_RUNTIME_DIR": f"/run/user/{uid}",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus"}


def run(argv, env=None, timeout=120):
    return subprocess.run(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout,
                          env=env if env is not None else user_env())


def tail(s):
    return (s or "").strip()[-MAX_OUT:]


def dirs():
    cfgdir = os.path.join(home(), ".config/containers/systemd")
    data = os.path.join(home(), ".local/share/ou-agent")
    return cfgdir, os.path.join(data, "units"), os.path.join(data, "verified")


def quadlet_available():
    return any(os.path.exists(p) for p in ("/usr/lib/systemd/system-generators/podman-system-generator", "/usr/libexec/podman/quadlet"))


def unit_dir(mode):
    return dirs()[0] if mode == "quadlet" else os.path.join(home(), ".config/systemd/user")


def atomic_write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def user_systemctl(*a, timeout=120):
    return run([SYSTEMCTL, "--user", "--no-ask-password", *a], timeout=timeout)


TOKEN_RE = re.compile(r"[A-Za-z0-9_+/=-]{24,}")   # anything shaped like a generated secret, key or token never leaves the node in a log excerpt
LOG_LINES, LOG_CHARS = 25, 1500


def unit_log(base):
    """The failed unit's last journal lines (the service user's own journal), for the step error: without them a failed start reads
    "control process exited" and nothing else. Printable ASCII only; long token-like strings are replaced by ***."""
    r = run([JOURNALCTL, "--user", "-u", base + ".service", "-n", str(LOG_LINES), "-o", "cat", "--no-pager", "-q"], timeout=20)
    lines = ["".join(ch if 32 <= ord(ch) < 127 else "?" for ch in ln) for ln in (r.stdout or "").splitlines()]
    return " | ".join(TOKEN_RE.sub("***", ln).strip() for ln in lines if ln.strip())[-LOG_CHARS:]


def unit_state(base):
    r = user_systemctl("show", "--property=ActiveState,SubState,NRestarts,Result", base + ".service", timeout=15)
    return dict(line.partition("=")[::2] for line in r.stdout.splitlines())


# ---------------------------------------------------------------- podman.pull_verified
def _http_get(url, limit, accept=None):
    import urllib.request
    req = urllib.request.Request(url, headers={"Accept": accept} if accept else {})
    with urllib.request.urlopen(req, timeout=30) as r:   # noqa: S310 (scheme is chosen by us: https, or http for an operator-listed registry)
        body = r.read(limit + 1)
    if len(body) > limit:
        raise ValueError("response too large")
    return body


def verify_sigstore_attachment(reg, repo, digest, pubkey_pem, insecure):
    """Python verification of a cosign-format signature attached to the registry (tag sha256-<hex>.sig), for podman builds whose
    containers/image has sigstore support patched out (Debian 12: "Debian-local change: sigstore disabled"). Same guarantee as the
    `sigstoreSigned` policy: the image manifest is fetched BY DIGEST and re-hashed, the signature payload must name exactly this
    digest and this repository, and the ECDSA signature must verify against the ONE pinned public key. Returns (ok, reason)."""
    import base64
    import hashlib
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    base = f"{'http' if reg in insecure else 'https'}://{reg}/v2/{repo}"
    try:
        manifest = _http_get(f"{base}/manifests/{digest}", 1 << 20,
                             "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
        if "sha256:" + hashlib.sha256(manifest).hexdigest() != digest:
            return False, "the registry served a manifest that does not hash to the pinned digest"
        sigman = json.loads(_http_get(f"{base}/manifests/sha256-{digest.split(':')[1]}.sig", 1 << 20,
                                      "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"))
        pub = serialization.load_pem_public_key(pubkey_pem.encode())
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            return False, "the pinned signing key is not an ECDSA key"
        for layer in sigman.get("layers", []):
            sig = (layer.get("annotations") or {}).get("dev.cosignproject.cosign/signature")
            if layer.get("mediaType") != "application/vnd.dev.cosign.simplesigning.v1+json" or not sig:
                continue
            payload = _http_get(f"{base}/blobs/{layer['digest']}", 1 << 16)
            if "sha256:" + hashlib.sha256(payload).hexdigest() != layer["digest"]:
                continue
            try:
                pub.verify(base64.b64decode(sig, validate=True), payload, ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature, ValueError):
                continue
            crit = json.loads(payload).get("critical", {})
            ref = str((crit.get("identity") or {}).get("docker-reference", ""))
            if (crit.get("type") == "cosign container image signature" and (crit.get("image") or {}).get("docker-manifest-digest") == digest
                    and (ref == f"{reg}/{repo}" or ref.startswith(f"{reg}/{repo}:"))):
                return True, "signature verified"
        return False, "no valid signature by the pinned key for this digest and repository"
    except (OSError, ValueError, KeyError, TypeError) as e:   # network, JSON, key problems: all are a refusal, never an accept
        return False, f"signature could not be verified ({type(e).__name__})"


def _record_pulled(p, digest, how):
    insp = run([PODMAN, "image", "inspect", "--format", "{{.Digest}}", p["image"]], timeout=30)
    got = insp.stdout.strip()
    if insp.returncode != 0 or got != digest:
        return {"verified": False, "image": p["image"], "error": "pulled digest does not match the pinned digest"}
    atomic_write(os.path.join(dirs()[2], digest.split(":")[1] + ".json"), json.dumps({"image": p["image"], "ts": int(time.time())}), 0o600)
    return {"verified": True, "image": p["image"], "digest": got, "policy": how}


def pull_verified(p, cfg):
    rb = cfg["runbooks"]["podman.pull_verified"]
    reg, repo, digest = g.parse_image(p["image"], rb["registries"])
    # --signature-policy: the ROOT-owned policy (default reject; sigstoreSigned with the pinned key for the allowlisted registries). The
    # service user's own ~/.config/containers/policy.json is never consulted for this pull.
    r = run([PODMAN, "pull", "--quiet", "--signature-policy", g.POLICY_FILE, p["image"]], timeout=600)
    if r.returncode != 0 and "sigstore disabled" in (r.stderr or ""):
        # this podman cannot evaluate sigstoreSigned (Debian 12): verify here with the same rules, then pull by digest under a pull-only policy
        ok, why = verify_sigstore_attachment(reg, repo, digest, open(g.PUBKEY_FILE).read(), rb.get("insecure", []))
        if not ok:
            return {"verified": False, "image": p["image"], "error": why}
        r = run([PODMAN, "pull", "--quiet", "--signature-policy", g.PULLONLY_POLICY_FILE, p["image"]], timeout=600)
        if r.returncode != 0:
            return {"verified": False, "image": p["image"], "error": tail(r.stderr)[-600:]}
        return _record_pulled(p, digest, "python-sigstore")
    if r.returncode != 0:
        return {"verified": False, "image": p["image"], "error": tail(r.stderr)[-600:]}
    return _record_pulled(p, digest, "sigstoreSigned")


# ---------------------------------------------------------------- podman.deploy_unit / remove / status
def deploy_unit(p, cfg):
    s = g.check_deploy(p, cfg["runbooks"]["podman.deploy_unit"])
    cfgdir, unitdir, verdir = dirs()
    digest = s["image"].partition("@")[2].split(":")[1]
    if not os.path.exists(os.path.join(verdir, digest + ".json")):
        raise Reject("image_not_verified", "image was not pulled with podman.pull_verified on this node")
    if run([PODMAN, "image", "exists", s["image"]]).returncode != 0:
        raise Reject("image_missing", "verified image is not in local storage; pull it again")
    mode = "quadlet" if quadlet_available() else "service"   # Debian 12 (podman 4.3.1) has no Quadlet: plain user unit running `podman run`
    files = g.render(s) if mode == "quadlet" else g.render_service(s)
    names = g.resource_names(s)
    changed = False
    for fn, text in files.items():
        path = os.path.join(unit_dir(mode), fn)
        try:
            same = open(path).read() == text
        except FileNotFoundError:
            same = False
        if not same:
            atomic_write(path, text)
            changed = True
    base = names["base"]
    manifest = {"component": s["component"], "name": s["name"], "image": s["image"], "files": sorted(files),
                "volumes": sorted(names["volumes"].values()), "network": names["network"], "type": s["type"],
                "spec_sha256": g.spec_hash(s), "mode": mode, "deployed_at": int(time.time())}
    atomic_write(os.path.join(unitdir, base + ".json"), json.dumps(manifest), 0o600)
    r = user_systemctl("daemon-reload")
    if r.returncode != 0:
        return {"unit": base, "started": False, "error": tail(r.stderr)}
    if mode == "service":   # Quadlet units are wanted through the generator; a plain unit must be enabled to survive a reboot
        user_systemctl("enable", base + ".service")
    r = user_systemctl("restart" if changed else "start", base + ".service", timeout=150)
    st = {}
    for _ in range(30):
        st = unit_state(base)
        if st.get("ActiveState") in ("active", "failed"):
            break
        time.sleep(1)
    out = {"unit": base, "started": st.get("ActiveState") == "active", "active_state": st.get("ActiveState"), "sub_state": st.get("SubState"),
           "changed": changed, "spec_sha256": manifest["spec_sha256"]}
    if r.returncode != 0:
        out["error"] = tail(r.stderr)[-400:]
    if not out["started"]:
        out["log"] = unit_log(base)
    return out


def _manifests(component=None):
    _, unitdir, _ = dirs()
    out = []
    try:
        names = sorted(os.listdir(unitdir))
    except FileNotFoundError:
        return out
    for fn in names:
        if fn.endswith(".json"):
            try:
                m = json.load(open(os.path.join(unitdir, fn)))
            except ValueError:
                continue
            if component is None or m.get("component") == component:
                out.append(m)
    return out


def remove_unit(p, cfg):
    cfgdir, unitdir, _ = dirs()
    base = g.unit_base(p["component"], p["name"])
    mpath = os.path.join(unitdir, base + ".json")
    try:
        m = json.load(open(mpath))
    except FileNotFoundError:
        return {"unit": base, "removed": False, "reason": "unknown unit"}
    user_systemctl("stop", base + ".service", timeout=100)
    others = [x for x in _manifests(p["component"]) if x["name"] != p["name"]]
    for fn in m["files"]:
        shared = any(fn in o["files"] for o in others)   # volume/network files used by a sibling unit stay
        if fn in (base + ".container", base + ".service") or (p["purge_volumes"] and fn.endswith(".volume") and not shared) or (fn.endswith(".network") and not others):
            try:
                os.unlink(os.path.join(unit_dir(m.get("mode", "quadlet")), fn))
            except FileNotFoundError:
                pass
    os.unlink(mpath)
    user_systemctl("daemon-reload")
    run([PODMAN, "rm", "--force", "--ignore", base])
    purged = []
    if p["purge_volumes"]:
        for v in m["volumes"]:
            if not any(v in o["volumes"] for o in others) and run([PODMAN, "volume", "rm", "--force", v]).returncode == 0:
                purged.append(v)
    return {"unit": base, "removed": True, "purged_volumes": purged}


def restart_unit(p, cfg):
    """Restart one container unit that podman.deploy_unit installed (its manifest must exist: no other user unit can be named)."""
    known = {g.unit_base(m["component"], m["name"]) for m in _manifests()}
    if p["unit"] not in known:
        raise Reject("not_found", "no container unit of that name was deployed on this node")
    r = user_systemctl("restart", p["unit"] + ".service", timeout=150)
    st = unit_state(p["unit"])
    out = {"unit": p["unit"], "returncode": r.returncode, "active_state": st.get("ActiveState"), "sub_state": st.get("SubState"),
           "restarts": int(st.get("NRestarts") or 0)}
    if r.returncode != 0 or st.get("ActiveState") != "active":
        out["log"] = unit_log(p["unit"])
    return out


def status(p, cfg):
    units = []
    for m in _manifests(p.get("component")):
        base = g.unit_base(m["component"], m["name"])
        st = unit_state(base)
        health = run([PODMAN, "inspect", "--format", "{{.State.Status}}|{{.ImageDigest}}", base], timeout=20)
        cs, _, dg = health.stdout.strip().partition("|") if health.returncode == 0 else ("absent", "", "")
        units.append({"unit": base, "component": m["component"], "name": m["name"], "image": m["image"], "type": m["type"],
                      "active_state": st.get("ActiveState"), "sub_state": st.get("SubState"), "restarts": int(st.get("NRestarts") or 0),
                      "container_state": cs, "running_digest": dg, "digest_matches": dg == m["image"].partition("@")[2] if dg else None,
                      "spec_sha256": m["spec_sha256"]})
    return {"units": units}


def facts(p, cfg):
    osr = {}
    try:
        for line in open("/etc/os-release"):
            k, _, v = line.strip().partition("=")
            if k in ("ID", "VERSION_ID", "PRETTY_NAME"):
                osr[k.lower()] = v.strip('"')
    except OSError:
        pass
    mem = {}
    for line in open("/proc/meminfo"):
        k, _, v = line.partition(":")
        if k in ("MemTotal", "MemAvailable"):
            mem[k] = int(v.split()[0]) * 1024
    disks = {}
    for path in ("/", home()):
        try:
            st = os.statvfs(path)
            disks[path] = {"total_bytes": st.f_blocks * st.f_frsize, "free_bytes": st.f_bavail * st.f_frsize}
        except OSError:
            pass
    pv = run([PODMAN, "version", "--format", "{{.Client.Version}}"], timeout=20)
    rl = run([PODMAN, "info", "--format", "{{.Host.Security.Rootless}}"], timeout=30)
    from . import __version__
    return {"os": osr, "kernel": os.uname().release, "hostname": os.uname().nodename, "arch": os.uname().machine, "cpus": os.cpu_count(),
            "mem_total_bytes": mem.get("MemTotal"), "mem_available_bytes": mem.get("MemAvailable"), "disks": disks,
            "podman_version": pv.stdout.strip() or None, "podman_rootless": rl.stdout.strip() == "true",
            "uptime_seconds": int(float(open("/proc/uptime").read().split()[0])), "agent_version": __version__,
            "units": status({}, cfg)["units"]}


# ---------------------------------------------------------------- pkg.install_pinned (root)
def _apt_opts():
    extra = os.path.join(APT_DIR, "apt-extra.conf")   # ADR-0015: artifact CA scoped to the artifact hosts (root-owned, written at bootstrap)
    return (["-c", extra] if os.path.isfile(extra) else []) + ["-o", f"Dir::Etc::sourcelist={APT_DIR}/sources.list", "-o", "Dir::Etc::sourceparts=/nonexistent",
            "-o", f"Dir::State::lists={APT_STATE}/lists", "-o", "Acquire::AllowInsecureRepositories=false",
            "-o", "Acquire::AllowDowngradeToInsecureRepositories=false", "-o", "APT::Get::AllowUnauthenticated=false",
            "-o", "Acquire::AllowReleaseInfoChange::Suite=false", "-o", "Acquire::AllowReleaseInfoChange::Codename=false"]   # review 7 H-2: a changed Suite/Codename is an ERROR, not a warning
    # (only those two: distro archives legitimately change Version/Label at point releases and are verified by their own keyrings)


def _keyring_fingerprints():
    pinned = {l.strip().upper() for l in open(os.path.join(APT_DIR, "pinned-fingerprints")) if l.strip() and not l.startswith("#")}
    found = set()
    kd = os.path.join(APT_DIR, "keyrings")
    with tempfile.TemporaryDirectory() as gh_:   # throw-away GNUPGHOME: nothing persists, no agent/keyboxd state is shared
        os.chmod(gh_, 0o700)
        for fn in sorted(os.listdir(kd)):
            r = run([GPG, "--batch", "--no-default-keyring", "--homedir", gh_, "--show-keys", "--with-colons", os.path.join(kd, fn)],
                    env={"PATH": "/usr/bin:/bin", "LANG": "C"})
            found |= {l.split(":")[9].upper() for l in r.stdout.splitlines() if l.startswith("fpr:")}
    return pinned, found


def _check_sources():
    """Review 3 M4 (defence in depth): every non-comment line must be a plain `deb [signed-by=<keyring>] <uri> <suite> <components>` and
    must never carry `trusted=` / other options - a line injected into this root-trusted file cannot bypass signature verification."""
    for ln in open(os.path.join(APT_DIR, "sources.list")).read().split("\n"):
        if not ln.strip() or ln.startswith("#"):
            continue
        if not re.fullmatch(r"deb \[signed-by=[A-Za-z0-9/._-]+\] [A-Za-z0-9.:/_~-]+ [a-z0-9-]+( [a-z0-9-]+){1,8}", ln):
            raise Reject("sources_invalid", "apt sources.list contains a line that is not a plain signed-by source")


def _check_channel_release(lists=None):
    """Review 7 H-2: apt only WARNS about "Conflicting distribution" on first contact, so we check ourselves: every Release the update fetched for a
    suite named in sources.list must say Suite and Codename equal to that suite (the signer sets both; a dev Release served as stable fails here and,
    with one signing key per channel, already fails the signature)."""
    lists = lists or APT_STATE + "/lists"
    suites = []
    for ln in open(os.path.join(APT_DIR, "sources.list")).read().split("\n"):
        # only the Office Unbound repository carries our channel contract (Suite == Codename == channel). Distro suites (noble-updates has Codename=noble) are
        # verified by their own archive keyring: applying the check to them refused EVERY distro package install (found by the artifacts-core lab run)
        if ln.strip() and not ln.startswith("#") and OU_KEYRING in ln:
            suites.append(ln.split()[3])
    for s in suites:
        files = [f for f in os.listdir(lists) if f.endswith("_dists_%s_InRelease" % s)]
        if not files:
            raise Reject("release_missing", "no InRelease was fetched for suite %s" % s)
        for f in files:
            hdr = {}
            for ln in open(os.path.join(lists, f), errors="replace").read().split("\n"):
                if ln.startswith("-----BEGIN PGP SIGNATURE"):
                    break
                m = re.match(r"^(Suite|Codename):\s*(\S+)\s*$", ln)
                if m:
                    hdr[m.group(1)] = m.group(2)
            if hdr.get("Suite") != s or hdr.get("Codename") != s:
                raise Reject("release_channel_mismatch", "the Release for %s says Suite=%s Codename=%s: channel confusion refused" % (s, hdr.get("Suite"), hdr.get("Codename")))


def _apt_run(argv, env, timeout, what):
    """Run apt; on a timeout return a message carrying the tail of apt's own progress output (the Get/Ign/Err lines name the source that
    stalled) instead of a bare exception name (real VM e2e-fo2, 2026-11-19: "pkg.install_pinned failed: TimeoutExpired", nothing else)."""
    try:
        return run(argv, env=env, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raw = e.stdout or b""
        txt = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        lines = ["".join(ch if 32 <= ord(ch) < 127 else "?" for ch in ln).strip() for ln in txt.replace("\r", "\n").splitlines()]
        return f"{what} timed out after {timeout} s; last output: " + (" | ".join(ln for ln in lines if ln)[-600:] or "(none)")


DPKG_CONTEXT = 6   # lines kept before each "dpkg: error processing": the failing maintainer script's or kernel hook's own output


def dpkg_problems(out: str) -> str:
    """dpkg's own error lines from apt's output (apt runs dpkg on a pty, so they arrive on STDOUT; stderr has only "E: Sub-process
    /usr/bin/dpkg returned an error code (1)"), with the few lines before each "dpkg: error processing" (what the failing script itself
    printed: a kernel hook's "No space left on device", a run-parts exit code). Demo 2026-12-09: node agent 0.10.23 named the package
    (linux-image-6.8.0-155-generic, after an automatic kernel update) but not the reason. Printable ASCII, at most 1200 characters."""
    lines = ["".join(ch if 32 <= ord(ch) < 127 else "?" for ch in raw).rstrip() for raw in (out or "").replace("\r", "\n").splitlines()]
    keep, after = [], False
    for i, ln in enumerate(lines):
        if not ln.strip():
            after = False
            continue
        if ln.startswith("dpkg: ") or "returned error exit status" in ln or ln.startswith("Errors were encountered while processing"):
            if ln.startswith("dpkg: error processing"):
                for prev in lines[max(0, i - DPKG_CONTEXT):i]:
                    if prev.strip() and not prev.startswith(("dpkg: ", "Errors were encountered")) and not (prev.startswith(" ") and after):
                        keep.append(prev.strip())
            keep.append(ln.strip())
            after = ln.startswith("Errors were encountered while processing")
        elif after and ln.startswith(" "):   # the package names listed under "Errors were encountered while processing:"
            keep.append(ln.strip())
    return " | ".join(dict.fromkeys(keep))[-1200:]


APT_UPDATE_ATTEMPTS = 3      # a stalled mirror is the usual cause: real VMs e2e-fo2 (2026-11-19) and beta-rc2 (2026-12-01) each lost a whole
APT_UPDATE_TIMEOUT = 300     # deployment to one `apt update` pass that stopped progressing; a new pass reuses the lists already fetched


def _apt_update(env):
    """`apt update` with apt's own per-file retries, and up to APT_UPDATE_ATTEMPTS passes when a pass times out or fails (a failed pass
    keeps what it fetched, so the next one only fetches the rest). Returns the CompletedProcess, or an error message naming every pass."""
    errs = []
    for n in range(1, APT_UPDATE_ATTEMPTS + 1):
        u = _apt_run([APT_GET, "-q", *_apt_opts(), "-o", "Acquire::Retries=3", "update"], env, APT_UPDATE_TIMEOUT, "apt update")
        if not isinstance(u, str) and u.returncode == 0:
            return u
        errs.append(f"pass {n}: " + (u if isinstance(u, str) else "apt update failed: " + tail(u.stderr)[-300:]))
    return "; ".join(errs)[-1200:]


def _ou_repo_urls():
    return {ln.split()[2] for ln in open(os.path.join(APT_DIR, "sources.list")).read().split("\n")
            if ln.strip() and not ln.startswith("#") and OU_KEYRING in ln}


def _floor_candidate(name, floor, env):
    """`match: floor` (distro archive packages): the archive's current candidate, refused unless it is at least `floor` and is served by a
    distribution archive line (never by our own repository: those packages are pinned exactly). Returns "=<version>" or an error message."""
    r = run([APT_CACHE, "-q", *_apt_opts(), "policy", name], env=env, timeout=60)
    cand, table, cur = None, {}, None
    for ln in (r.stdout or "").splitlines():
        if ln.strip().startswith("Candidate:"):
            cand = ln.split(":", 1)[1].strip()
            continue
        m = re.match(r"^ {5}(?:\*\*\* )?(\S+) -?\d+$", ln) or re.match(r"^ \*\*\* (\S+) -?\d+$", ln)
        if m:
            cur = m.group(1)
            table.setdefault(cur, set())
            continue
        m = re.match(r"^ {8}-?\d+ (\S+) ", ln)
        if m and cur is not None:
            table[cur].add(m.group(1))
    if r.returncode != 0 or not cand or cand == "(none)" or not g.PKGVER_RE.fullmatch(cand):
        return f"{name}: no installable version in the configured archives"
    srcs = {u for u in table.get(cand, set()) if u.startswith("http")}
    if not srcs or srcs <= _ou_repo_urls():
        return f"{name} {cand}: a floor-matched package must come from a distribution archive"
    if run([DPKG, "--compare-versions", cand, "ge", floor], env=env, timeout=20).returncode != 0:
        return f"{name}: the archive offers {cand}, older than the catalog floor {floor}"
    return "=" + cand


def _already_installed(packages, env):
    """When every requested package is fully installed at exactly the pinned version, the result without running apt; else None. A
    reinstall changes nothing, and apt would also try to finish any OTHER package left unconfigured (demo 2026-12-09: an automatic kernel
    update whose install script failed made every chat configuration update fail although chat's packages were already in place)."""
    res = []
    for x in packages:
        if x.get("match", "exact") != "exact":
            return None
        q = run([DPKG_QUERY, "-W", "-f=${Status}|${Version}", x["name"]], env=env, timeout=20)
        status, _, ver = (q.stdout or "").strip().partition("|")
        if q.returncode != 0 or status != "install ok installed" or ver != x["version"]:
            return None
        res.append({"name": x["name"], "wanted": x["version"], "floor": None, "installed": ver, "ok": True})
    return res


def install_pinned(p, cfg):
    _check_sources()
    pinned, found = _keyring_fingerprints()
    if not found or not found <= pinned:    # every key in the allowlisted keyring dir must be pinned; an extra/replaced key stops the install
        raise Reject("repo_key_mismatch", "repository keyring does not match the pinned fingerprints")
    os.makedirs(APT_STATE + "/lists/partial", exist_ok=True)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "DEBIAN_FRONTEND": "noninteractive"}
    done = _already_installed(p["packages"], env)
    if done is not None:
        return {"installed": done, "ok": True, "unchanged": True}
    u = _apt_update(env)
    if isinstance(u, str):
        return {"installed": [], "ok": False, "error": u}
    _check_channel_release()
    want = {}
    for x in p["packages"]:
        if x.get("match", "exact") == "floor":
            v = _floor_candidate(x["name"], x["version"], env)
            if not v.startswith("="):
                return {"installed": [], "ok": False, "error": v}
            want[x["name"]] = v[1:]
        else:
            want[x["name"]] = x["version"]
    specs = [f"{n}={v}" for n, v in want.items()]
    r = _apt_run([APT_GET, "-q", "-y", "--no-install-recommends", *_apt_opts(), "install", *specs], env, 900, "apt install")
    if isinstance(r, str):
        return {"installed": [], "ok": False, "error": r}
    res = []
    for x in p["packages"]:
        q = run([DPKG_QUERY, "-W", "-f=${Version}", x["name"]], env=env, timeout=20)
        w = want[x["name"]]
        res.append({"name": x["name"], "wanted": w, "floor": x["version"] if w != x["version"] else None,
                    "installed": q.stdout.strip() or None, "ok": q.stdout.strip() == w})
    out = {"installed": res, "ok": r.returncode == 0 and all(x["ok"] for x in res)}
    if r.returncode != 0:
        why = dpkg_problems(r.stdout)
        out["error"] = ((why + " | ") if why else "") + tail(r.stderr)[-400:]
    return out


# ---------------------------------------------------------------- pkg.security_status (root, READ-ONLY)
# One fixed profile per request (guestspec.SECURITY_PROFILES). Nothing here runs apt update, installs, restarts, downloads or executes anything
# a request supplies: dpkg-query and apt-cache read the state the last pkg.install_pinned left; php-fpm<branch> -t only parses its own
# configuration. The ICS compares the report with its version-controlled baseline (ics/ics/security/php.py); the node decides nothing.
PHP_PKG_RE = re.compile(r"^php(\d+\.\d+)(?:-([a-z0-9]+))?$")
PHPAPI_RE = re.compile(r"phpapi-(\d{8})")
MAPI_PKG = "ou-gromox-php-mapi"
SEC_MAX_PACKAGES = 64
ETC_PHP = "/etc/php"
PROC = "/proc"


def _policy(names, env):
    """`apt-cache policy` for several packages: {name: {installed, candidate, table: {version: {source, ...}}}} (sources as apt prints
    them: archive URLs, or /var/lib/dpkg/status for a version no configured archive serves)."""
    if not names:
        return {}
    r = run([APT_CACHE, "-q", *_apt_opts(), "policy", *names], env=env, timeout=60)
    out, pkg, ver = {}, None, None
    for ln in (r.stdout or "").splitlines():
        m = re.match(r"^([a-z0-9][a-z0-9+.-]*)(?::[a-z0-9]+)?:$", ln)
        if m:
            pkg, ver = m.group(1), None
            out[pkg] = {"installed": None, "candidate": None, "table": {}}
            continue
        if pkg is None:
            continue
        st = ln.strip()
        if st.startswith(("Installed:", "Candidate:")):
            k, _, v = st.partition(":")
            v = v.strip()
            out[pkg][k.lower()] = v if v != "(none)" and g.PKGVER_RE.fullmatch(v) else None
            continue
        m = re.match(r"^ {5}(?:\*\*\* )?(\S+) -?\d+$", ln) or re.match(r"^ \*\*\* (\S+) -?\d+$", ln)
        if m:
            ver = m.group(1)
            out[pkg]["table"].setdefault(ver, set())
            continue
        m = re.match(r"^ {8}-?\d+ (\S+)", ln)
        if m and ver is not None:
            out[pkg]["table"][ver].add(m.group(1))
    return out


def _origin(sources, ou_urls):
    """Where a version comes from: distro (a configured distribution archive), ou (only our own repository), mixed, or local (no configured
    archive serves it: installed by hand, from a removed source, or superseded by a newer update the archive now carries)."""
    http = {u for u in sources if u.startswith("http")}
    if not http:
        return "local"
    if http <= ou_urls:
        return "ou"
    return "mixed" if http & ou_urls else "distro"


def _lists_age(now=None):
    newest = None
    d = os.path.join(APT_STATE, "lists")
    try:
        for fn in os.listdir(d):
            if fn.endswith(("_Packages", "_InRelease", "_Packages.lz4", "_Packages.xz")):
                t = os.stat(os.path.join(d, fn)).st_mtime
                newest = t if newest is None else max(newest, t)
    except OSError:
        return None
    return None if newest is None else max(0, int((now or time.time()) - newest))


def _fpm_processes(branch):
    """(running php-fpm<branch> processes, those whose binary was replaced on disk since they started: still the OLD code in memory)."""
    want = f"/usr/sbin/php-fpm{branch}"
    n = stale = 0
    try:
        pids = [x for x in os.listdir(PROC) if x.isdigit()]
    except OSError:
        return 0, 0
    for pid in pids:
        try:
            exe = os.readlink(os.path.join(PROC, pid, "exe"))
        except OSError:
            continue
        if exe == want or exe == want + " (deleted)":
            n += 1
            stale += exe.endswith(" (deleted)")
    return n, stale


def _os_release():
    osr = {}
    try:
        for line in open("/etc/os-release"):
            k, _, v = line.strip().partition("=")
            if k in ("ID", "VERSION_ID"):
                osr[k.lower()] = v.strip('"')[:20]
    except OSError:
        pass
    return osr


def _repo_state():
    try:
        _check_sources()
        pinned, found = _keyring_fingerprints()
        if not found or not found <= pinned:
            raise Reject("repo_key_mismatch", "repository keyring does not match the pinned fingerprints")
    except Reject as r:
        return {"ok": False, "code": r.code, "message": r.msg[:200]}
    except OSError:
        return {"ok": False, "code": "repo_unreadable", "message": "the agent's apt sources or keyrings cannot be read"}
    return {"ok": True}


def _php_rows(env):
    q = run([DPKG_QUERY, "-W", "-f=${Package}\t${Status}\t${Version}\t${Provides}\t${Depends}\n"], env=env, timeout=60)
    rows = {}
    for ln in (q.stdout or "").splitlines():
        parts = ln.split("\t")
        if len(parts) != 5:
            continue
        name, status, ver, prov, dep = parts
        if (PHP_PKG_RE.fullmatch(name) or name == MAPI_PKG) and status.split()[-1:] != ["not-installed"]:
            rows[name] = {"status": status[:40], "version": ver if g.PKGVER_RE.fullmatch(ver) else None, "provides": prov, "depends": dep}
    return rows


def _php_packages(rows, names, env):
    """Per package: installed and candidate with their origins; and the PHP APIs each branch's cli/fpm provides."""
    pol = _policy(names, env)
    try:
        ou = _ou_repo_urls()
    except OSError:
        ou = set()
    pkgs, provided = [], {}
    for n in names:
        r, po = rows[n], pol.get(n, {"installed": None, "candidate": None, "table": {}})
        inst, cand = r["version"], po["candidate"]
        pkgs.append({"name": n, "status": r["status"], "installed": inst, "candidate": cand,
                     "installed_from": _origin(po["table"].get(inst, set()), ou) if inst else None,
                     "candidate_from": _origin(po["table"].get(cand, set()), ou) if cand else None})
        m = PHP_PKG_RE.fullmatch(n)
        if m and r["status"].endswith(" installed") and m.group(2) in ("cli", "fpm"):
            provided.setdefault(m.group(1), set()).update(PHPAPI_RE.findall(r["provides"]))
    return pkgs, provided


def _fpm_config_test(b, env):
    binary = f"/usr/sbin/php-fpm{b}"
    if not os.path.isfile(binary):
        return None
    try:
        ct = run([binary, "-t"], env=env, timeout=30)
    except subprocess.TimeoutExpired:
        return "failed: timed out"
    return "ok" if ct.returncode == 0 else "failed: " + tail(ct.stderr or ct.stdout)[-200:]


def _fpm_units(env):
    try:
        fpm_dirs = sorted(d for d in os.listdir(ETC_PHP) if re.fullmatch(r"\d+\.\d+", d) and os.path.isdir(os.path.join(ETC_PHP, d, "fpm")))
    except OSError:
        fpm_dirs = []
    out = []
    for b in fpm_dirs:
        unit = f"php{b}-fpm.service"
        act = run([SYSTEMCTL, "is-active", unit], env=env, timeout=20).stdout.strip()[:20]
        procs, stale = _fpm_processes(b)
        try:
            pools = sorted(f[:-5] for f in os.listdir(os.path.join(ETC_PHP, b, "fpm", "pool.d")) if f.endswith(".conf"))[:16]
        except OSError:
            pools = []
        out.append({"branch": b, "unit": unit, "active": act, "processes": procs, "stale_processes": stale,
                    "config_test": _fpm_config_test(b, env), "pools": pools,
                    "sockets": sorted(s for s in pools if os.path.exists(f"/run/php-fpm/php-{s}-fpm.sock"))})
    return out


def security_status(p, cfg):
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"}
    rows = _php_rows(env)
    names = sorted(rows)[:SEC_MAX_PACKAGES]
    pkgs, provided = _php_packages(rows, names, env)
    out = {"profile": p["profile"], "os": _os_release(), "packages": pkgs, "lists_age_seconds": _lists_age(), "fpm": _fpm_units(env),
           "mapi": None, "repo": _repo_state(), "truncated": len(rows) > SEC_MAX_PACKAGES,
           "branches": sorted({PHP_PKG_RE.fullmatch(x["name"]).group(1) for x in pkgs
                               if PHP_PKG_RE.fullmatch(x["name"]) and x["status"].endswith(" installed")})}
    if MAPI_PKG in rows:
        need = PHPAPI_RE.findall(rows[MAPI_PKG]["depends"])
        out["mapi"] = {"installed": rows[MAPI_PKG]["version"], "requires": need[0] if need else None,
                       "provided": {b: sorted(v) for b, v in sorted(provided.items())},
                       "module": bool(need) and os.path.isfile(f"/usr/lib/php/{need[0]}/mapi.so")}
    return out


REPAIR_TIMEOUT = 900
REPAIR_LIST_MAX = 50
_SETTLED = ("installed", "config-files", "not-installed")


def unsettled(env):
    """Packages dpkg has not finished: [(name, state)] for every state other than installed / config-files / not-installed
    (unpacked, half-configured, half-installed, triggers-awaited, triggers-pending)."""
    q = run([DPKG_QUERY, "-W", "-f=${Package}\t${Status}\n"], env=env, timeout=60)
    out = []
    for ln in (q.stdout or "").splitlines():
        name, _, status = ln.partition("\t")
        state = status.split()[-1] if status.split() else ""
        if name and state and state not in _SETTLED:
            out.append({"name": g.PKGNAME_RE.fullmatch(name) and name or "?", "state": state[:30]})
    return out


def repair(p, cfg):
    """pkg.repair (P5.4): `dpkg --configure -a` when (and only when) dpkg has unfinished packages; keeps the installed configuration files
    (--force-confdef --force-confold, never a prompt). Reports the packages before and after and, on failure, dpkg's own error lines."""
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "DEBIAN_FRONTEND": "noninteractive"}
    before = unsettled(env)
    if not before:
        return {"ok": True, "unchanged": True, "before": [], "after": []}
    r = _apt_run([DPKG, "--force-confdef", "--force-confold", "--configure", "-a"], env, REPAIR_TIMEOUT, "dpkg --configure -a")
    after = unsettled(env)
    out = {"ok": not isinstance(r, str) and r.returncode == 0 and not after, "unchanged": False,
           "before": before[:REPAIR_LIST_MAX], "after": after[:REPAIR_LIST_MAX]}
    if isinstance(r, str):
        out["error"] = r
    elif r.returncode != 0 or after:
        why = dpkg_problems((r.stdout or "") + "\n" + (r.stderr or ""))
        out["error"] = (why or tail(r.stderr)[-400:] or "packages are still unfinished")[:1200]
    return out


DISPATCH = {"pkg.repair": repair, "podman.pull_verified": pull_verified, "podman.deploy_unit": deploy_unit, "podman.remove_unit": remove_unit,
            "podman.status": status, "guest.facts": facts, "pkg.install_pinned": install_pinned, "podman.restart_unit": restart_unit,
            "pkg.security_status": security_status}


def main(argv):
    if len(argv) != 2 or argv[0] not in ("podman", "pkg") or not RID_RE.fullmatch(argv[1]):
        print("usage: guesthelper {podman|pkg} <rid>", file=sys.stderr)
        return 2
    fam, rid = argv
    fd = os.open(os.path.join(SPOOL_DIR, rid + ".json"), os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        req = json.loads(f.read(16384))
    with open(CONFIG) as f:
        cfg = json.load(f)
    cfg = {**cfg, "runbooks": with_implied(cfg.get("runbooks", {}))}   # the same allowlist the agent server advertises (cfgspec.IMPLIED)
    result = {"rid": rid, "ts": int(time.time())}
    try:
        action = req["action"]
        if g.FAMILY_OF.get(action) != fam or action not in cfg["runbooks"]:
            raise Reject("not_allowed", "action not allowed for this helper")
        params = g.CHECKS[action](req["params"], cfg["runbooks"][action])
        result["result"] = DISPATCH[action](params, cfg)
    except Reject as r:
        result["rejected"] = {"code": r.code, "message": r.msg}
    except Exception as e:  # noqa: BLE001
        result["error"] = type(e).__name__
    out = os.path.join(RESULT_ROOT, f"ou-rb-{fam}", rid + ".json")
    atomic_write(out, json.dumps(result), 0o644)
    for fn in os.listdir(os.path.dirname(out)):   # prune results older than 10 minutes (the agent cannot delete files it does not own)
        p = os.path.join(os.path.dirname(out), fn)
        try:
            if fn.endswith(".json") and fn != rid + ".json" and time.time() - os.stat(p).st_mtime > 600:
                os.unlink(p)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
