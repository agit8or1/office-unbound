"""Node reports of `pkg.security_status` (profile php) as agent 0.10.34's root helper returns them, for the PHP security tests and the
fake agents of the deployment tests."""
import copy

FLOOR = "8.3.6-0ubuntu0.24.04.15"
OLD = "8.3.6-0ubuntu0.24.04.5"
EXT = ["common", "cli", "fpm", "opcache", "readline", "gd", "intl", "mbstring", "xml", "curl", "zip", "sqlite3", "soap"]


def report(version=FLOOR, candidate=None, *, frm="distro", cfrom="distro", os_id="ubuntu", release="24.04", branch="8.3", ext=None,
           stale=0, lists_age=3600, repo_ok=True, phpapi="20230831", mapi_requires="20230831", pools=None):
    candidate = candidate or version
    pk = [{"name": f"php{branch}-{e}", "status": "install ok installed", "installed": version, "candidate": candidate,
           "installed_from": frm, "candidate_from": cfrom} for e in (ext if ext is not None else EXT)]
    pk.append({"name": "ou-gromox-php-mapi", "status": "install ok installed", "installed": "3.13-ou3+noble1", "candidate": "3.13-ou3+noble1",
               "installed_from": "ou", "candidate_from": "ou"})
    return copy.deepcopy({
        "profile": "php", "os": {"id": os_id, "version_id": release}, "packages": pk, "lists_age_seconds": lists_age, "truncated": False,
        "repo": {"ok": True} if repo_ok else {"ok": False, "code": "repo_key_mismatch", "message": "repository keyring does not match"},
        "branches": [branch],
        "fpm": [{"branch": branch, "unit": f"php{branch}-fpm.service", "active": "active", "processes": 7, "stale_processes": stale,
                 "config_test": "ok", "pools": pools if pools is not None else ["grommunio-dav", "grommunio-sync", "grommunio-web", "www"],
                 "sockets": ["grommunio-dav", "grommunio-sync", "grommunio-web"]}],
        "mapi": {"installed": "3.13-ou3+noble1", "requires": f"phpapi-{mapi_requires}", "provided": {branch: [f"phpapi-{phpapi}"]}, "module": True}})
