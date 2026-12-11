"""Root install.sh (the copy-paste installer). Everything runs with --dry-run and test-only overrides: nothing is installed,
no network is contacted (OU_LS_REMOTE_FILE replaces `git ls-remote`), and the process has no controlling terminal
(start_new_session) exactly like `curl ... | sudo bash` from a non-interactive session."""
import os
import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "install.sh"
SRC = "/usr/local/src/office-unbound"
LS_REMOTE = """\
1111111111111111111111111111111111111111\trefs/tags/v0.9.4
2222222222222222222222222222222222222222\trefs/tags/v0.13.9
3333333333333333333333333333333333333333\trefs/tags/v0.13.58
4444444444444444444444444444444444444444\trefs/tags/v0.13.10
5555555555555555555555555555555555555555\trefs/tags/desktop-v9.9.9
6666666666666666666666666666666666666666\trefs/tags/v0.14.0-rc1
"""
ROUTE = "default via 192.0.2.1 dev ens18 proto static\n"
ADDR = "2: ens18    inet 192.0.2.10/24 brd 192.0.2.255 scope global ens18\n"


def run(tmp_path, *args, ubuntu=True, installed=None, extra_env=None, artifacts=False):
    osr = tmp_path / "os-release"
    osr.write_text('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24.04.5 LTS (Noble Numbat)"\n' if ubuntu else 'ID=ubuntu\nVERSION_ID="22.04"\n')
    lsr = tmp_path / "ls-remote"
    lsr.write_text(LS_REMOTE)
    etc = tmp_path / "etc-ou"
    info = tmp_path / "BUILD_INFO.json"
    if installed is not None:
        etc.mkdir(exist_ok=True)
        info.write_text('{\n  "built_at": "x",\n  "version": "%s"\n}\n' % installed)
        (etc / "install-complete").touch()
    env = {
        **os.environ, "OU_OS_RELEASE": str(osr), "OU_LS_REMOTE_FILE": str(lsr), "OU_TEST_ETC_DIR": str(etc),
        "OU_TEST_BUILD_INFO": str(info), "OU_TEST_ROUTE": ROUTE, "OU_TEST_ADDR": ADDR, "OU_TEST_HOSTNAME": "ics.example.internal",
        "SUDO_USER": "alice", "OU_TEST_ICS_ACTIVE": "0",   # never this test host's own ics
    }
    env.pop("OU_VERSION", None)
    env.update(extra_env or {})
    flags = ["--dry-run"] + ([] if artifacts else ["--no-artifacts"])   # the artifact service has its own tests below
    return subprocess.run(["bash", str(SCRIPT), *flags, *args], env=env, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, start_new_session=True)


def would_run(r):
    return [line[len("would run: "):] for line in r.stdout.splitlines() if line.startswith("would run: ")]


def boot(cmds):
    """The bootstrap command of a fresh-install plan (followed by the install-complete marker and the bundle import)."""
    return next(c for c in cmds if c.startswith(f"{SRC}/ics/deploy/bootstrap.sh"))


def test_shell_syntax():
    assert subprocess.run(["bash", "-n", str(SCRIPT)]).returncode == 0


def test_fresh_install_with_yes_uses_detected_defaults_and_newest_release(tmp_path):
    r = run(tmp_path, "--yes")
    assert r.returncode == 0, r.stderr
    cmds = would_run(r)
    assert f"git clone --quiet https://github.com/agit8or1/office-unbound.git {SRC}" in cmds
    assert f"git -C {SRC} -c advice.detachedHead=false checkout --quiet --detach refs/tags/v0.13.58" in cmds
    assert boot(cmds) == (f"{SRC}/ics/deploy/bootstrap.sh --listen-ip 192.0.2.10 --allow-cidr 192.0.2.0/24 "
                        "--hostname ics.example.internal --admin alice")
    assert "plan=fresh release=v0.13.58" in r.stdout


def test_tag_selection_ignores_desktop_and_prerelease_tags_and_sorts_by_version(tmp_path):
    r = run(tmp_path, "--yes")
    assert "release: v0.13.58" in r.stdout          # not desktop-v9.9.9, not v0.14.0-rc1, not lexical v0.9.4


@pytest.mark.parametrize("given,tag", [("v0.13.9", "v0.13.9"), ("0.13.10", "v0.13.10")])
def test_explicit_version(tmp_path, given, tag):
    r = run(tmp_path, "--yes", "--version", given)
    assert r.returncode == 0, r.stderr
    assert f"refs/tags/{tag}" in r.stdout


def test_version_from_environment(tmp_path):
    r = run(tmp_path, "--yes", extra_env={"OU_VERSION": "v0.9.4"})
    assert "release: v0.9.4" in r.stdout


@pytest.mark.parametrize("bad", ["v9.9.9", "desktop-v9.9.9", "main", "v0.14.0-rc1"])
def test_unknown_or_malformed_version_is_refused(tmp_path, bad):
    r = run(tmp_path, "--yes", "--version", bad)
    assert r.returncode == 1 and "would run" not in r.stdout


def test_explicit_flags_override_defaults_and_unknown_flags_pass_through(tmp_path):
    r = run(tmp_path, "--yes", "--listen-ip", "192.0.2.20", "--allow-cidr", "10.0.0.0/8", "--allow-cidr", "192.0.2.0/24",
            "--hostname", "console.example.com", "--admin", "bob", "--skip-firewall", "--tls-cert", "/x.crt", "--tls-key", "/x.key")
    assert r.returncode == 0, r.stderr
    assert boot(would_run(r)) == (f"{SRC}/ics/deploy/bootstrap.sh --listen-ip 192.0.2.20 --allow-cidr 10.0.0.0/8 --allow-cidr 192.0.2.0/24 "
                                "--hostname console.example.com --admin bob --skip-firewall --tls-cert /x.crt --tls-key /x.key")


def test_no_terminal_and_no_yes_fails_listing_the_flags(tmp_path):
    r = run(tmp_path)
    assert r.returncode == 1 and "would run" not in r.stdout
    assert "--listen-ip IP" in r.stderr and "--allow-cidr CIDR" in r.stderr and "--admin USER" in r.stderr and "--yes" in r.stderr


def test_no_terminal_with_all_flags_needs_no_yes(tmp_path):
    r = run(tmp_path, "--listen-ip", "192.0.2.10", "--allow-cidr", "192.0.2.0/24", "--admin", "carol")
    assert r.returncode == 0, r.stderr
    assert boot(would_run(r)) == f"{SRC}/ics/deploy/bootstrap.sh --listen-ip 192.0.2.10 --allow-cidr 192.0.2.0/24 --admin carol"


def test_src_address_on_default_route_wins_and_subnet_is_computed(tmp_path):
    env = {"OU_TEST_ROUTE": "default via 10.1.2.1 dev eth0 proto dhcp src 10.1.3.7 metric 100\n",
           "OU_TEST_ADDR": "3: eth0    inet 10.1.9.9/16 scope global eth0\n3: eth0    inet 10.1.3.7/22 scope global secondary eth0\n"}
    r = run(tmp_path, "--yes", extra_env=env)
    assert "--listen-ip 10.1.3.7 --allow-cidr 10.1.0.0/22" in boot(would_run(r))


def test_run_as_root_defaults_the_first_admin_to_admin_and_root_is_refused(tmp_path):
    """First fresh-machine run (2026-12-11, Ubuntu 24.04 run as root through systemd-run; minimal Debian has no sudo) stopped with
    "missing: --admin USER" although --yes was given. The console administrator is a console account, not a system user."""
    for env in ({"SUDO_USER": "root"}, {"SUDO_USER": ""}):
        r = run(tmp_path, "--yes", extra_env=env)
        assert r.returncode == 0, r.stderr
        assert boot(would_run(r)).endswith("--admin admin")
    r = run(tmp_path, "--yes", "--admin", "root")
    assert r.returncode == 1 and "root is not allowed" in r.stderr


def test_debian_12_is_supported(tmp_path):
    osr = tmp_path / "debian-os-release"
    osr.write_text('ID=debian\nVERSION_ID="12"\n')
    r = run(tmp_path, "--yes", extra_env={"OU_OS_RELEASE": str(osr)})
    assert r.returncode == 0, r.stderr


def test_single_admin_is_opt_in_and_passed_to_bootstrap(tmp_path):
    assert "--single-admin" not in boot(would_run(run(tmp_path, "--yes")))       # default: the two-person rule
    r = run(tmp_path, "--yes", "--single-admin")
    assert r.returncode == 0, r.stderr
    assert boot(would_run(r)).endswith("--admin alice --single-admin")


def test_bootstrap_single_admin_option_and_sign_in_steps():
    b = (SCRIPT.parent / "ics" / "deploy" / "bootstrap.sh").read_text()
    assert "--single-admin) SINGLE_ADMIN=1" in b and 'envset "$ETC/ics.env" ICS_APPROVAL_MODE single_admin force' in b
    assert "/ui/#/enroll?user=$ADMIN" in b and "^The user then calls" in b      # a sign-in link, not an API description


def test_skip_tls_needs_no_network_defaults(tmp_path):
    r = run(tmp_path, "--yes", "--skip-tls", extra_env={"OU_TEST_ROUTE": "", "OU_TEST_ADDR": ""})
    assert r.returncode == 0, r.stderr
    assert boot(would_run(r)) == f"{SRC}/ics/deploy/bootstrap.sh --admin alice --skip-tls"


@pytest.mark.parametrize("flag", ["--uninstall", "--purge", "--rebuild"])
def test_destructive_bootstrap_modes_are_refused(tmp_path, flag):
    r = run(tmp_path, "--yes", flag)
    assert r.returncode == 1 and "would run" not in r.stdout


def test_unsupported_os_is_refused(tmp_path):
    r = run(tmp_path, "--yes", ubuntu=False)
    assert r.returncode == 1 and "Ubuntu 24.04 or Debian 12 required" in r.stderr


def test_existing_install_is_upgraded_in_place_with_backup_first(tmp_path):
    r = run(tmp_path, "--yes", "--admin", "bob", installed="0.13.9")
    assert r.returncode == 0, r.stderr
    cmds = would_run(r)
    assert not any("bootstrap.sh" in c for c in cmds)
    assert cmds[-2:] == [f"{SRC}/ics/deploy/backup/ics-backup.sh", f"sh {SRC}/ics/deploy/install.sh"]
    assert "plan=upgrade release=v0.13.58" in r.stdout and "ignored on an upgrade" in r.stdout


def test_upgrade_works_without_terminal_or_flags(tmp_path):
    r = run(tmp_path, installed="0.13.9", extra_env={"SUDO_USER": ""})
    assert r.returncode == 0, r.stderr
    assert would_run(r)[-1] == f"sh {SRC}/ics/deploy/install.sh"


def test_same_version_is_a_no_op_and_downgrade_is_refused(tmp_path):
    r = run(tmp_path, installed="0.13.58")
    assert r.returncode == 0 and "already installed" in r.stdout and would_run(r) == []
    r = run(tmp_path, "--version", "v0.13.9", installed="0.13.58")
    assert r.returncode == 1 and "downgrades are not supported" in r.stderr and would_run(r) == []


def test_script_never_uses_insecure_tls_or_unguarded_rm():
    text = SCRIPT.read_text()
    assert "curl -k" not in text and "--insecure" not in text and "sslVerify" not in text
    assert not re.search(r"(^|[;&|(]\s*|\s)rm\s", text, re.M)   # the installer deletes nothing


def test_fresh_install_sets_up_the_artifact_service_and_imports_the_release_bundle(tmp_path):
    """PA-01 (owner 2026-12-11): a fresh install ends with the release's signed images and packages in the console's artifact service."""
    r = run(tmp_path, "--yes", artifacts=True)
    assert r.returncode == 0, r.stderr
    cmds = would_run(r)
    k = f"{SRC}/blueprints/build/keys"
    assert boot(cmds) == (f"{SRC}/ics/deploy/bootstrap.sh --listen-ip 192.0.2.10 --allow-cidr 192.0.2.0/24 --hostname ics.example.internal "
                        f"--admin alice --artifacts-listen-ip 192.0.2.10 --artifacts-allow-cidr 192.0.2.0/24 --artifacts-allow-cidr 10.64.0.0/16 "
                        f"--artifacts-channel-key dev={k}/ou-release-dev.pub.asc --artifacts-image-key dev={k}/ou-image-dev.pub.pem")
    assert cmds[-1] == f"{SRC}/ics/deploy/artifacts/ou-bundle-import 0.13.58"


def test_no_artifacts_skips_both(tmp_path):
    cmds = would_run(run(tmp_path, "--yes"))
    assert not any("--artifacts" in c or "ou-bundle-import" in c for c in cmds)


def test_a_failed_import_never_undoes_the_install():
    s = SCRIPT.read_text()
    assert 'elif ! run "$imp" "${TAG#v}"; then' in s and "retry later with" in s


def test_caller_umask_never_makes_the_code_unreadable_to_the_service(tmp_path):
    # Found 2026-12-11 on a fresh machine: run under umask 077 the clone and /opt were root-only and ics failed with 200/CHDIR.
    root = SCRIPT.parent
    for script in (SCRIPT, root / "ics/deploy/install.sh", root / "ics/deploy/bootstrap.sh"):
        lines = script.read_text().splitlines()
        first = next(i for i, ln in enumerate(lines) if ln.startswith("set -e"))
        assert lines[first + 1].startswith("umask 022"), script
    assert 'chmod -R go-w,a+rX "$DST"' in (root / "ics/deploy/install.sh").read_text()
    r = run(tmp_path, "--yes")
    assert r.returncode == 0, r.stderr
    cmds = would_run(r)
    checkout = cmds.index(f"git -C {SRC} -c advice.detachedHead=false checkout --quiet --detach refs/tags/v0.13.58")
    assert cmds[checkout + 1].replace("\\,", ",") == f"chmod -R go-w,a+rX {SRC}"   # dry run prints %q-quoted


def test_fresh_install_is_marked_complete_only_after_bootstrap(tmp_path):
    cmds = would_run(run(tmp_path, "--yes"))
    boot = next(i for i, c in enumerate(cmds) if c.startswith(f"{SRC}/ics/deploy/bootstrap.sh "))
    assert cmds[boot + 1] == f"touch {tmp_path}/etc-ou/install-complete"


def test_an_install_that_stopped_half_way_is_run_again_not_skipped(tmp_path):
    # Found 2026-12-11: the first install failed (console never ready); re-running the one-liner said "already installed; nothing to do".
    run(tmp_path, "--yes", installed="0.13.58")
    (tmp_path / "etc-ou" / "install-complete").unlink()
    r = run(tmp_path, "--yes")
    assert r.returncode == 0, r.stderr
    assert "did not finish" in r.stderr + r.stdout and "plan=fresh" in r.stdout
    assert any(c.startswith(f"{SRC}/ics/deploy/bootstrap.sh ") for c in would_run(r))


def test_an_older_install_without_the_marker_but_running_is_an_upgrade(tmp_path):
    run(tmp_path, "--yes", installed="0.13.10")
    (tmp_path / "etc-ou" / "install-complete").unlink()
    r = run(tmp_path, "--yes", extra_env={"OU_TEST_ICS_ACTIVE": "1"})
    assert r.returncode == 0, r.stderr
    assert "plan=upgrade" in r.stdout


def test_public_entry_is_opt_in_and_passed_to_bootstrap(tmp_path):
    assert "--public-entry" not in boot(would_run(run(tmp_path, "--yes")))          # default: no
    r = run(tmp_path, "--yes", "--public-entry")
    assert r.returncode == 0, r.stderr
    assert boot(would_run(r)).endswith("--public-entry")
    assert "Does your router forward ports 80 and 443" in SCRIPT.read_text()
