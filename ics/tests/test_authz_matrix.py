"""Identity x resource x operation matrix (secure development directive 2026-12-30, section 27).

Every route/method of the console app is classified by how it authenticates, read from its declared dependencies (not from its
path or name), and each class is checked with real requests:

  public          listed with a reason in test_route_access.PUBLIC (anonymous and forged sessions are refused everywhere else there)
  session         any signed-in console user; only the three own-session routes in SESSION_ONLY
  role:<minimum>  ics.auth.require(<minimum>): every console role below the minimum gets 403 and changes no rows
  tenant-key      the tenant API (/api/v1/tenant/*): a tenant key plus a portal user token; a console admin session is refused
  msp-signature   the MSP API (/api/msp/v1/*): a signed request (OU-MSP1); a console admin session is refused

A route in no class, or in a class outside its path prefix, fails: a new route must state how it is protected. Customer scoping of
signed-in operators is tested in test_review5.py, MSP key behaviour in test_msp_api.py, tenant keys in test_tenant_admin.py.
"""
import itertools

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from ics.auth import RANK, ROLES

from .test_route_access import PUBLIC, _counts, _url

# Routes any signed-in console user may call, whatever the role: they act on the caller's own session only.
SESSION_ONLY = {
    ("POST", "/api/v1/auth/logout"): "ends the caller's own session",
    ("POST", "/api/v1/auth/logout-all"): "ends the caller's own sessions",
    ("GET", "/api/v1/auth/me"): "the caller's own account",
}
# Changes that a viewer may make: each changes only the caller's own view, never a resource.
VIEWER_CHANGES = {
    ("POST", "/api/v1/tenants/{tenant_id}/switch"): "enter a tenant view in the caller's own session (what is shown, not who can act)",
    ("POST", "/api/v1/tenants/{tenant_id}/switch/exit"): "leave the tenant view of the caller's own session",
}
TENANT_DEPS = {"ctx_read", "ctx_write", "ctx_stack_write", "ctx_service"}
_ips = (f"100.66.{a}.{b}" for a, b in itertools.product(range(256), range(1, 255)))


def _deps(dependant, out: list[str]) -> list[str]:
    for sub in dependant.dependencies:
        call = sub.call
        name = getattr(call, "__qualname__", repr(call))
        if name == "require.<locals>.dep":
            out.append("role:" + call.__closure__[0].cell_contents)
        else:
            out.append(name.rsplit(".", 1)[-1])
        _deps(sub, out)
    return out


def classify(app) -> dict[tuple[str, str], str]:
    out = {}
    for r in app.routes:
        if not isinstance(r, APIRoute):
            continue
        deps = _deps(r.dependant, [])
        roles = sorted({d for d in deps if d.startswith("role:")}, key=lambda d: RANK[d[5:]])
        for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
            key = (m, r.path)
            if roles:
                out[key] = roles[-1]                                   # the strictest declared minimum applies
            elif key in PUBLIC:
                out[key] = "public"
            elif "current_user" in deps:
                out[key] = "session"
            elif TENANT_DEPS & set(deps):
                out[key] = "tenant-key"
            elif r.path.startswith("/api/msp/v1/"):
                out[key] = "msp-signature"
            else:
                out[key] = "UNCLASSIFIED"
    return out


def test_every_route_states_how_it_is_protected(client):
    cls = classify(client.app)
    problems = [f"{m} {p}: {c}" for (m, p), c in sorted(cls.items()) if c == "UNCLASSIFIED"]
    for (m, p), c in cls.items():
        if c == "session" and (m, p) not in SESSION_ONLY:
            problems.append(f"{m} {p}: signed-in users of every role may call it; add require(<role>) or list it in SESSION_ONLY")
        if c == "role:viewer" and m != "GET" and (m, p) not in VIEWER_CHANGES:
            problems.append(f"{m} {p}: a viewer may change something; raise the role or list it in VIEWER_CHANGES with the reason")
        if c == "tenant-key" and not p.startswith("/api/v1/tenant/"):
            problems.append(f"{m} {p}: tenant-key authentication outside the tenant API")
        if p.startswith("/api/v1/tenant/") and c != "tenant-key":
            problems.append(f"{m} {p}: tenant API route without tenant-key authentication ({c})")
        if p.startswith("/api/msp/v1/") and c != "msp-signature":
            problems.append(f"{m} {p}: MSP API route with console authentication ({c})")
    assert set(SESSION_ONLY) | set(VIEWER_CHANGES) <= set(cls), "a listed route no longer exists: remove it from the list"
    assert problems == [], "\n".join(problems)
    counts = {c: sum(1 for v in cls.values() if v == c) for c in set(cls.values())}
    assert counts.get("role:viewer", 0) > 50 and counts.get("role:admin", 0) > 20 and counts.get("msp-signature", 0) > 20


def _session(login, mk_user, role):
    c, headers = login(mk_user(f"matrix-{role}", role))
    return dict(c.cookies), headers


def _call(app, cookies, headers, method, path):
    c = TestClient(app, base_url="https://testserver", client=(next(_ips), 50000), cookies=cookies)
    return c.request(method, _url(path), json={}, headers=headers)


@pytest.mark.parametrize("role", ROLES[:-1])
def test_every_role_below_a_routes_minimum_is_refused(client, rt, login, mk_user, role):
    """viewer, operator and approver each against every route whose minimum is above them (admin is above no route)."""
    app = client.app
    targets = sorted(k for k, c in classify(app).items() if c.startswith("role:") and RANK[c[5:]] > RANK[role])
    assert targets
    cookies, headers = _session(login, mk_user, role)
    before = _counts(rt)
    wrong = []
    for method, path in targets:
        r = _call(app, cookies, headers, method, path)
        if r.status_code != 403 or "requires role" not in r.text:
            wrong.append(f"{role} {method} {path} -> {r.status_code} {r.text[:120]}")
    assert wrong == [], "\n".join(wrong)
    assert _counts(rt) == before                                     # refused requests changed nothing


def test_a_console_admin_session_is_no_tenant_key_or_msp_signature(client, rt, login, mk_user):
    app = client.app
    targets = sorted(k for k, c in classify(app).items() if c in ("tenant-key", "msp-signature"))
    cookies, headers = _session(login, mk_user, "admin")
    before = _counts(rt)
    wrong = []
    for method, path in targets:
        r = _call(app, cookies, headers, method, path)
        if r.status_code not in (401, 403):
            wrong.append(f"admin session {method} {path} -> {r.status_code} {r.text[:120]}")
    assert wrong == [], "\n".join(wrong)
    assert len(targets) > 60
    assert _counts(rt) == before


def test_the_matrix_catches_an_unprotected_change(client):
    app = client.app

    @app.post("/api/v1/zz-matrix-open")
    def _open():
        return {}

    assert classify(app)[("POST", "/api/v1/zz-matrix-open")] == "UNCLASSIFIED"
    with pytest.raises(AssertionError, match="zz-matrix-open"):
        test_every_route_states_how_it_is_protected(client)
