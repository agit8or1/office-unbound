"""ou-ics-upgrade (owner decision 2026-12-13, "option 2"): root steps on the ICS host only with the owner's signed approval.

Real ssh-keygen signatures (a throwaway key stands in for the owner's), real git for the fetch refusals. Nothing here runs as root."""
import datetime as dt
import importlib.machinery
import importlib.util
import os
import re
import shutil
import shlex
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "ics/deploy/privsep/ou-ics-upgrade"
SUDOERS = ROOT / "ics/deploy/privsep/sudoers/ou-priv-upgrade"
SETUP = ROOT / "ics/deploy/privsep/install-upgrade-helper.sh"
pytestmark = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")


def _load():
    loader = importlib.machinery.SourceFileLoader("ou_ics_upgrade", str(HELPER))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ou_ics_upgrade", loader))
    loader.exec_module(mod)
    return mod


up = _load()
NOW = dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.timezone.utc)
COMMIT = "3e06f926" + "a" * 32


def line(version="0.14.3", commit=COMMIT, steps="install", expires="2026-12-20T12:00:00Z", nonce="0123456789abcdef"):
    return f"office-unbound ics-upgrade v1 version={version} commit={commit} steps={steps} expires={expires} nonce={nonce}"


def keypair(tmp_path, name="owner"):
    k = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(k)], check=True)
    return k


def signers(tmp_path, key, namespace=up.NAMESPACE):
    f = tmp_path / "approvers"
    f.write_text(f'owner namespaces="{namespace}" {(key.parent / (key.name + ".pub")).read_text()}')
    return str(f)


def sign(key, data: bytes, namespace=up.NAMESPACE) -> bytes:
    return subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace], input=data, capture_output=True, check=True).stdout


# ---- signature -------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("ending", ["\n", "", "\r\n"])
def test_the_owners_signature_verifies_whatever_line_ending_was_signed(tmp_path, ending):
    k = keypair(tmp_path)
    ln = line()
    assert up.verify((ln + "\n").encode(), sign(k, (ln + ending).encode()), signers(tmp_path, k)) == ln


def test_a_signature_by_any_other_key_is_refused(tmp_path):
    owner, other = keypair(tmp_path), keypair(tmp_path, "operator")   # e.g. a key the operator account made itself
    with pytest.raises(up.Refused, match="does not verify"):
        up.verify(line().encode(), sign(other, (line() + "\n").encode()), signers(tmp_path, owner))


def test_a_signature_for_another_namespace_is_refused(tmp_path):
    k = keypair(tmp_path)
    with pytest.raises(up.Refused, match="does not verify"):
        up.verify(line().encode(), sign(k, (line() + "\n").encode(), namespace="git"), signers(tmp_path, k))


def test_changing_any_signed_field_breaks_the_signature(tmp_path):
    k = keypair(tmp_path)
    sig = sign(k, (line() + "\n").encode())
    for changed in (line(commit="b" * 40), line(steps="install,restart-nginx"), line(expires="2026-12-26T12:00:00Z"), line(version="0.14.4")):
        with pytest.raises(up.Refused):
            up.verify(changed.encode(), sig, signers(tmp_path, k))


def test_multi_line_approvals_and_non_signatures_are_refused(tmp_path):
    k = keypair(tmp_path)
    with pytest.raises(up.Refused, match="one line"):
        up.verify((line() + "\nsteps=bundle").encode(), sign(k, line().encode()), signers(tmp_path, k))
    with pytest.raises(up.Refused, match="not an SSH signature"):
        up.verify(line().encode(), b"garbage", signers(tmp_path, k))


# ---- approval line -----------------------------------------------------------------------------------------------------------------

def test_a_valid_line_parses_and_steps_run_in_the_fixed_order():
    a = up.parse(line(steps="restart-postgresql,install,bundle"), "0.14.3", NOW)
    assert a["steps"] == ["bundle", "install", "restart-postgresql"] and a["commit"] == COMMIT and a["nonce"] == "0123456789abcdef"


@pytest.mark.parametrize("bad, why", [
    (line(version="0.14.2"), "not 0.14.3"),
    (line(steps="install,install"), "distinct"),
    (line(steps="install,shell"), "among"),
    (line(expires="2026-12-13T11:59:59Z"), "expired"),
    (line(expires="2026-12-28T12:00:01Z"), "14 days"),
    (line(commit="abc123"), "format"),
    (line(nonce="short"), "format"),
    (line() + " extra=1", "format"),
    ("office-unbound ics-upgrade v2" + line()[len("office-unbound ics-upgrade v1"):], "format"),
])
def test_anything_else_is_refused(bad, why):
    with pytest.raises(up.Refused, match=why):
        up.parse(bad, "0.14.3", NOW)


def test_an_approval_works_once(tmp_path):
    up.consume_nonce("0123456789abcdef", state=str(tmp_path / "s"))
    with pytest.raises(up.Refused, match="used already"):
        up.consume_nonce("0123456789abcdef", state=str(tmp_path / "s"))
    up.consume_nonce("fedcba9876543210", state=str(tmp_path / "s"))       # another approval still works
    assert oct((tmp_path / "s").stat().st_mode & 0o777) == "0o700"


def test_files_in_the_operators_drop_directory_are_read_safely(tmp_path):
    (tmp_path / "real").write_text(line())
    os.symlink(tmp_path / "real", tmp_path / "link")
    with pytest.raises(OSError):
        up.read_small(str(tmp_path / "link"))                              # no symlinks (e.g. to a root-only file)
    (tmp_path / "big").write_bytes(b"x" * (up.MAX_FILE + 1))
    with pytest.raises(up.Refused, match="small regular file"):
        up.read_small(str(tmp_path / "big"))
    assert up.read_small(str(tmp_path / "real")) == line().encode()


# ---- code source ------------------------------------------------------------------------------------------------------------------

def test_the_code_is_never_taken_from_a_local_checkout(tmp_path):
    """Only https is allowed for the fetch: the operator's own checkout (a path or file:// URL) is refused by git itself."""
    repo = tmp_path / "operator-checkout"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "VERSION").write_text("0.14.3\n")
    subprocess.run(["git", "-C", str(repo), "add", "VERSION"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"], check=True)
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    for url in (str(repo), f"file://{repo}"):
        with open(tmp_path / "log", "w") as log, pytest.raises(up.Refused, match="step failed"):
            up.fetch(commit, "0.14.3", log, state=str(tmp_path / f"st{len(url)}"), url=url)
        assert "transport" in (tmp_path / "log").read_text() and "not allowed" in (tmp_path / "log").read_text()


def test_the_helper_never_trusts_the_callers_environment_or_paths():
    src = HELPER.read_text()
    assert src.startswith("#!/usr/bin/python3 -I\n")                      # isolated: no PYTHONPATH, no user site, no cwd on sys.path
    assert "os.environ" not in src and "env=CLEAN_ENV" in src             # every child runs with the fixed clean environment
    assert up.REPO_URL == "https://github.com/agit8or1/office-unbound.git" and up.ALLOWED_SIGNERS.startswith("/etc/office-unbound/")
    assert "/home/" not in src                                            # nothing from the operator's home


# ---- sudoers and setup ----------------------------------------------------------------------------------------------------------

def test_the_sudoers_rule_allows_exactly_check_or_run_with_a_version():
    txt = SUDOERS.read_text()
    m = re.search(r"/usr/local/sbin/ou-ics-upgrade \^(.+)\$", txt)
    rx = re.compile("^" + m.group(1) + "$")
    assert rx.match("run 0.14.3") and rx.match("check 10.2.300")
    for bad in ("run 0.14.3 extra", "run ../../etc", "install 0.14.3", "run 0.14", "run 0.14.3;id", "run  0.14.3"):
        assert not rx.match(bad), bad
    assert "env_reset" in txt and "!setenv" in txt and "NOPASSWD: OU_ICS_UPGRADE" in txt and "ALL=(root)" in txt


@pytest.mark.skipif(shutil.which("visudo") is None and not os.path.exists("/usr/sbin/visudo"), reason="visudo not installed")
def test_the_sudoers_rule_validates(tmp_path):
    f = tmp_path / "rule"
    f.write_text(SUDOERS.read_text().replace("@OPERATOR@", "administrator"))
    visudo = shutil.which("visudo") or "/usr/sbin/visudo"
    assert subprocess.run([visudo, "-cf", str(f)], capture_output=True).returncode == 0


def test_setup_takes_only_a_public_key_and_restricts_it_to_the_namespace():
    s = SETUP.read_text()
    assert 'namespaces="office-unbound-ics-upgrade"' in s and "visudo -cf" in s and "-m 0440" in s
    assert "PRIVATE" not in s.upper().replace("PRIVATE KEY", "")          # never asks for a private key or a password
    r = subprocess.run(["bash", str(SETUP), "ssh-ed25519 AAAA"], capture_output=True, text=True)
    assert r.returncode != 0                                                # not root here (and the key is malformed): refused


def test_main_refuses_bad_arguments_and_non_root():
    assert up.main(["ou-ics-upgrade", "run", "0.14.3; id"]) == 2
    assert up.main(["ou-ics-upgrade", "exec", "0.14.3"]) == 2
    if os.geteuid() != 0:
        assert up.main(["ou-ics-upgrade", "check", "0.14.3"]) == 2


def test_setup_accepts_a_real_public_key_and_its_signers_line_verifies(tmp_path):
    """The key check and the allowed_signers line exactly as install-upgrade-helper.sh builds them, run with a real key."""
    k = keypair(tmp_path)
    pub = (tmp_path / "owner.pub").read_text().strip()
    s = SETUP.read_text()
    check = next(x for x in s.splitlines() if x.startswith('[[ "$KEY" =~'))
    signers_cmd = next(x for x in s.splitlines() if x.startswith("printf 'owner namespaces="))
    script = f'set -euo pipefail\nKEY="$1"; tmp="$2"\n{check}\n  || exit 3\n{signers_cmd}\n'
    for bad in ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== x", "ssh-ed25519 short", pub + "\nssh-ed25519 AAAA second-line"):
        assert subprocess.run(["bash", "-c", script, "x", bad, str(tmp_path)], capture_output=True).returncode != 0, bad
    assert subprocess.run(["bash", "-c", script, "x", pub, str(tmp_path)], capture_output=True).returncode == 0
    approvers = str(tmp_path / "approvers")
    assert up.verify(line().encode(), sign(k, (line() + "\n").encode()), approvers) == line()


# ---- one-command approval (owner 2026-12-17 "simplify ALL processes"): approve-ics-upgrade.sh -> paste -> apply-ics-approval.sh

APPROVE = ROOT / "scripts/approve-ics-upgrade.sh"
APPLY = ROOT / "scripts/apply-ics-approval.sh"
TAG_OBJ = "b" * 40


def _fake_github(tmp_path):
    """A curl stand-in answering the two read-only GitHub lookups (annotated tag -> commit); no network in tests."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "curl").write_text(
        "#!/bin/sh\nfor a; do u=$a; done\ncase $u in\n"
        f"  */git/ref/tags/v0.14.5) printf '{{\"ref\": \"refs/tags/v0.14.5\", \"object\": {{\"sha\": \"{TAG_OBJ}\", \"type\": \"tag\"}}}}' ;;\n"
        f"  */git/tags/{TAG_OBJ}) printf '{{\"sha\": \"{TAG_OBJ}\", \"object\": {{\"sha\": \"{COMMIT}\", \"type\": \"commit\"}}}}' ;;\n"
        "  */releases?per_page=1) printf '[{\"tag_name\": \"v0.14.5\", \"name\": \"Office Unbound 0.14.5\"}]' ;;\n"
        "  *) exit 22 ;;\nesac\n")
    (bin_ / "curl").chmod(0o755)
    return {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}


def test_approve_script_signs_a_line_the_helper_accepts(tmp_path):
    key = keypair(tmp_path)
    env = {**_fake_github(tmp_path), "OU_KEY": str(key)}
    r = subprocess.run(["sh", str(APPROVE), "0.14.5"], env=env, capture_output=True, text=True, timeout=60, check=True)
    lines = r.stdout.splitlines()
    assert lines[0].startswith(f"office-unbound ics-upgrade v1 version=0.14.5 commit={COMMIT} steps=bundle,install expires=")
    sig = "\n".join(lines[1:]) + "\n"
    assert sig.startswith("-----BEGIN SSH SIGNATURE-----") and sig.rstrip().endswith("-----END SSH SIGNATURE-----")
    got = up.verify(lines[0].encode() + b"\n", sig.encode(), signers(tmp_path, key))
    a = up.parse(got, "0.14.5", dt.datetime.now(dt.timezone.utc))
    assert a["commit"] == COMMIT and a["steps"] == ["bundle", "install"]
    assert "PRIVATE" not in r.stdout + r.stderr                         # only the line and the signature are printed


@pytest.mark.parametrize("args, why", [(["0.14"], "not a version"), (["0.14.5", "install;reboot"], "steps must be"),
                                       (["0.14.6"], "not found on GitHub")])
def test_approve_script_refuses_bad_input(tmp_path, args, why):
    env = {**_fake_github(tmp_path), "OU_KEY": str(keypair(tmp_path))}
    r = subprocess.run(["sh", str(APPROVE), *args], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and why in r.stderr


def test_apply_script_files_the_pasted_block_and_calls_only_the_helper(tmp_path):
    """The pasted block (CRLF from a Windows terminal) is split into approval.txt / approval.sig; then check and run, nothing else."""
    src = APPLY.read_text().replace("/var/lib/office-unbound/approvals", str(tmp_path / "approvals"))
    script = tmp_path / "apply.sh"
    script.write_text(src)
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "sudo").write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {tmp_path}/sudo.log\n")
    (bin_ / "sudo").chmod(0o755)
    block = (line(version="0.14.5") + "\r\n-----BEGIN SSH SIGNATURE-----\r\nU1NIU0lH\r\n-----END SSH SIGNATURE-----\r\n")
    subprocess.run(["sh", str(script)], input=block, env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}, text=True, check=True,
                   capture_output=True, timeout=30)
    d = tmp_path / "approvals/0.14.5"
    assert (d / "approval.txt").read_text() == line(version="0.14.5") + "\n"
    assert (d / "approval.sig").read_text() == "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"
    assert (tmp_path / "sudo.log").read_text().splitlines() == ["-n /usr/local/sbin/ou-ics-upgrade check 0.14.5",
                                                               "-n /usr/local/sbin/ou-ics-upgrade run 0.14.5"]


# ---- one-command setup (P2.20): approve-ics-upgrade.sh setup -> ONE root command on the ICS that fetches the release itself

def _setup_cmd(tmp_path, comment="me@pc", *args):
    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key)], check=True)
    r = subprocess.run(["sh", str(APPROVE), "setup", *args], env={**_fake_github(tmp_path), "OU_KEY": str(key)}, capture_output=True,
                       text=True, timeout=60, check=True)
    assert len(r.stdout.splitlines()) == 1 and "PRIVATE" not in r.stdout + r.stderr       # one command, only the public key
    return key, r.stdout.strip()


def test_setup_prints_one_root_command_for_the_release_commit_and_the_public_key(tmp_path):
    key, cmd = _setup_cmd(tmp_path)
    argv = shlex.split(cmd)
    assert argv[:3] == ["sudo", "sh", "-c"] and len(argv) == 4
    inner = argv[3]
    assert f"git fetch -q --depth 1 https://github.com/agit8or1/office-unbound.git {COMMIT}" in inner
    assert f'test "$(git rev-parse HEAD)" = {COMMIT}' in inner                     # git's own object id check, before anything runs
    pub = " ".join(key.with_suffix(".pub").read_text().split()[:3])
    assert f'bash ics/deploy/privsep/install-upgrade-helper.sh "{pub}"' in inner and inner.endswith('rm -rf "$d"; exit $r')


def test_setup_drops_unsafe_comment_characters_and_names_a_given_release(tmp_path):
    _, cmd = _setup_cmd(tmp_path, "me\"$(reboot)`id`;'x@pc", "0.14.5")
    tail = shlex.split(cmd)[3].rsplit("install-upgrade-helper.sh ", 1)[1]
    assert tail.startswith('"ssh-ed25519 AAAA') and tail.split('"')[1].endswith(" merebootidx@pc")   # only [A-Za-z0-9@._-] kept
    assert tail.split('"', 2)[2] == '; r=$?; cd / && rm -rf "$d"; exit $r'


def test_setup_command_fetches_by_commit_and_hands_the_key_as_one_argument(tmp_path):
    """The printed command, run without sudo against a local repository (no network in tests), with the installer replaced by echo."""
    repo = tmp_path / "repo"
    (repo / "ics/deploy/privsep").mkdir(parents=True)
    (repo / "ics/deploy/privsep/install-upgrade-helper.sh").write_text("exit 0\n")
    g = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*g[:3], "init", "-q"], check=True)
    subprocess.run([*g, "add", "."], check=True)
    subprocess.run([*g, "commit", "-qm", "r"], check=True)
    subprocess.run([*g[:3], "config", "uploadpack.allowAnySHA1InWant", "true"], check=True)
    sha = subprocess.run([*g[:3], "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    _, cmd = _setup_cmd(tmp_path)
    inner = (shlex.split(cmd)[3].replace("https://github.com/agit8or1/office-unbound.git", f"file://{repo}").replace(COMMIT, sha)
             .replace("bash ics/deploy/privsep/install-upgrade-helper.sh", 'printf "RUN %s|" ics/deploy/privsep/install-upgrade-helper.sh'))
    r = subprocess.run(["sh", "-c", inner], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("RUN ics/deploy/privsep/install-upgrade-helper.sh|RUN ssh-ed25519 AAAA") and r.stdout.count("RUN") == 2
    bad = inner.replace(sha, "0" * 40)                                              # a commit that is not there: nothing runs
    r = subprocess.run(["sh", "-c", bad], capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "RUN" not in r.stdout


# ---- automatic updates (owner decision 2026-12-23 "fully automatic, no signing"): ONE signed consent, then a root timer ----------

CONSENT = "office-unbound ics-auto-upgrade v1 enable nonce=00112233445566778899aabbccddeeff"


def _consent_dir(tmp_path, key, text=CONSENT):
    d = tmp_path / "auto"
    d.mkdir(exist_ok=True)
    (d / "consent.txt").write_text(text + "\n")
    (d / "consent.sig").write_bytes(sign(key, (text + "\n").encode()))
    return str(d)


def test_the_owners_signed_consent_switches_automatic_updates_on(tmp_path):
    k = keypair(tmp_path)
    flag = tmp_path / "ics-upgrade-auto"
    assert up.enable_auto(_consent_dir(tmp_path, k), signers(tmp_path, k), str(flag)) == CONSENT
    assert flag.read_text().startswith(CONSENT + "\nenabled ") and oct(flag.stat().st_mode & 0o777) == "0o644"


@pytest.mark.parametrize("what", ["approval line", "other key", "other namespace"])
def test_nothing_else_counts_as_consent(tmp_path, what):
    k, other = keypair(tmp_path), keypair(tmp_path, "intruder")
    flag = tmp_path / "flag"
    if what == "approval line":                                          # a signed approval cannot be replayed as consent
        d = _consent_dir(tmp_path, k, line())
    elif what == "other key":
        d = _consent_dir(tmp_path, other)
    else:
        d = tmp_path / "auto"
        d.mkdir()
        (d / "consent.txt").write_text(CONSENT + "\n")
        (d / "consent.sig").write_bytes(sign(k, (CONSENT + "\n").encode(), namespace="git"))
    with pytest.raises(up.Refused):
        up.enable_auto(str(d), signers(tmp_path, k), str(flag))
    assert not flag.exists()


def test_only_a_root_owned_flag_switches_it_on(tmp_path):
    f = tmp_path / "flag"
    assert not up.auto_enabled(str(f))                                    # missing
    f.write_text(CONSENT)
    assert not up.auto_enabled(str(f)) or os.geteuid() == 0              # written by this (non-root) account: off
    (tmp_path / "link").symlink_to(f)
    assert not up.auto_enabled(str(tmp_path / "link"))


def test_the_newest_release_tag_wins_by_version_order_and_annotated_tags_are_peeled():
    a, b, c, d = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
    out = (f"{a}\trefs/tags/v0.14.9\n{b}\trefs/tags/v0.14.10\n{c}\trefs/tags/v0.14.10^{{}}\n"
           f"{d}\trefs/tags/v0.15.0-rc1\n{d}\trefs/tags/latest\n")
    assert up.newest_tag(out) == ("0.14.10", c)                          # 0.14.10 > 0.14.9; peeled commit, not the tag object
    assert up.newest_tag(f"{a}\trefs/tags/v0.2.0\n{b}\trefs/tags/v0.10.0\n") == ("0.10.0", b)
    assert up.newest_tag("") is None


class _Log:
    def __init__(self):
        self.text = ""

    def write(self, s):
        self.text += s

    def flush(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture()
def autoenv(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(up, "auto_enabled", lambda flag=None: True)
    monkeypatch.setattr(up, "installed_version", lambda path=None: "0.14.2")
    monkeypatch.setattr(up, "STATE", str(tmp_path / "state"))
    monkeypatch.setattr(up, "ls_remote_tags", lambda url: f"{'e' * 40}\trefs/tags/v0.14.2\n{COMMIT}\trefs/tags/v0.14.10\n")
    monkeypatch.setattr(up, "fetch", lambda commit, version, log, url=None: calls.append(("fetch", commit, version)) or "/src")
    monkeypatch.setattr(up, "on_main", lambda src, commit, log: calls.append(("on_main", commit)))
    monkeypatch.setattr(up, "do_steps", lambda steps, src, version, log: calls.append(("steps", tuple(steps), version)))
    return calls


def test_auto_installs_the_newest_release_on_main_with_a_backup_first(autoenv):
    log = _Log()
    assert up.auto(lambda v: log) == "installed 0.14.10 (was 0.14.2)"
    assert autoenv == [("fetch", COMMIT, "0.14.10"), ("on_main", COMMIT), ("steps", ("install",), "0.14.10")]   # install = backup + install.sh
    assert "automatic update 0.14.2 -> 0.14.10" in log.text and log.text.endswith("== done\n")


def test_auto_does_nothing_when_up_to_date_or_switched_off(autoenv, monkeypatch):
    monkeypatch.setattr(up, "installed_version", lambda path=None: "0.14.10")
    assert up.auto(lambda v: _Log()) == "up to date (0.14.10)" and autoenv == []
    monkeypatch.setattr(up, "auto_enabled", lambda flag=None: False)
    assert "off" in up.auto(lambda v: _Log()) and autoenv == []


def test_a_release_that_fails_twice_is_left_for_a_person(autoenv, monkeypatch):
    def boom(src, commit, log):
        raise up.Refused("release commit is not on main")
    monkeypatch.setattr(up, "on_main", boom)
    for _ in range(2):
        with pytest.raises(up.Refused):
            up.auto(lambda v: _Log())
    assert "left for a person" in up.auto(lambda v: _Log())
    assert [c[0] for c in autoenv] == ["fetch", "fetch"]                  # the third day does not try again


def test_consent_and_auto_are_not_reachable_through_the_operators_sudo_rule():
    rule = re.search(r"Cmnd_Alias OU_ICS_UPGRADE = (.*)", SUDOERS.read_text()).group(1)
    assert rule.endswith("^(check|run) [0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,6}$")
    assert up.main(["ou-ics-upgrade", "auto"]) == 2 and up.main(["ou-ics-upgrade", "consent"]) == 2   # not root here


def test_the_installer_switches_the_timer_on_only_with_the_verified_consent():
    s = (ROOT / "ics/deploy/install.sh").read_text()
    hook = s[s.index("if [ -f /etc/office-unbound/ics-upgrade-approvers ]"):s.index("systemctl enable ics-migrate.service")]
    assert "/usr/local/sbin/ou-ics-upgrade consent" in hook and "systemctl enable --now ou-ics-auto-upgrade.timer" in hook
    assert hook.index("ou-ics-upgrade consent") < hook.index("enable --now ou-ics-auto-upgrade.timer")
    assert "if [ -f /etc/office-unbound/ics-upgrade-auto ]" in hook        # no flag (no verified consent): the timer stays off
    unit = (ROOT / "ics/deploy/ou-ics-auto-upgrade.service").read_text()
    assert "ConditionPathExists=/etc/office-unbound/ics-upgrade-auto" in unit and "ExecStart=/usr/local/sbin/ou-ics-upgrade auto" in unit


def test_approve_auto_signs_the_approval_and_the_consent_and_apply_files_them_apart(tmp_path):
    key = keypair(tmp_path)
    env = {**_fake_github(tmp_path), "OU_KEY": str(key)}
    r = subprocess.run(["sh", str(APPROVE), "0.14.5", "install", "auto"], env=env, capture_output=True, text=True, timeout=60, check=True)
    assert "AUTOMATIC updates" in r.stderr
    src = APPLY.read_text().replace("/var/lib/office-unbound/approvals", str(tmp_path / "approvals"))
    script = tmp_path / "apply.sh"
    script.write_text(src)
    bin_ = tmp_path / "sbin"
    bin_.mkdir()
    (bin_ / "sudo").write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {tmp_path}/sudo.log\n")
    (bin_ / "sudo").chmod(0o755)
    subprocess.run(["sh", str(script)], input=r.stdout.replace("\n", "\r\n"), env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"},
                   text=True, check=True, capture_output=True, timeout=30)
    sg = signers(tmp_path, key)
    a = tmp_path / "approvals/0.14.5"
    got = up.verify((a / "approval.txt").read_bytes(), (a / "approval.sig").read_bytes(), sg)
    assert up.parse(got, "0.14.5", dt.datetime.now(dt.timezone.utc))["steps"] == ["install"]
    flag = tmp_path / "flag"
    assert up.enable_auto(str(tmp_path / "approvals/auto"), sg, str(flag)).startswith("office-unbound ics-auto-upgrade v1 enable nonce=")
    assert (tmp_path / "sudo.log").read_text().splitlines() == ["-n /usr/local/sbin/ou-ics-upgrade check 0.14.5",
                                                               "-n /usr/local/sbin/ou-ics-upgrade run 0.14.5"]
