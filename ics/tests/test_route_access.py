"""Deny by default (secure development directive 2026-12-30, section 17): every route of the console app, every method, refuses an
anonymous caller and a caller with a forged session cookie, unless it is listed below as intentionally public with its reason.
Refused requests must not create plans, jobs, users, sessions or deployments.

Each request comes from its own client address, so the failed-authentication throttles (which answer 429) cannot hide a route that
would otherwise answer. Tenant/customer scoping for signed-in users is tested in test_review5.py (M5), the MSP API keys in
test_msp_api.py, the tenant API in test_tenant_admin.py."""
import itertools
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import text

# (method, path) -> why it is reachable without a console session. Every entry still authenticates or validates in its own way.
PUBLIC = {
    ("GET", "/"): "console shell (static HTML; the app signs in through the API)",
    ("GET", "/healthz"): "liveness probe, no data",
    ("GET", "/readyz"): "readiness probe, no data",
    ("GET", "/api/v1/version"): "minimal version for non-admins (review 5 L5)",
    ("GET", "/approve"): "public approval page shell; every decision needs the one-time approval token",
    ("POST", "/api/v1/auth/login"): "sign-in (password + TOTP, throttled)",
    ("POST", "/api/v1/auth/enroll"): "enrollment with a host-issued one-time token",
    ("POST", "/api/v1/auth/enroll/confirm"): "enrollment confirmation with the same token and a TOTP code",
    ("POST", "/api/v1/guest-bootstrap/report"): "guest bootstrap callback: HMAC-authenticated per VM (test_guest_callback.py)",
    ("POST", "/api/v1/identity/enroll"): "device enrollment with a one-time token",
    ("POST", "/api/v1/public/approvals/view"): "approval link: one-time token",
    ("POST", "/api/v1/public/approvals/instructions"): "approval link: one-time token",
    ("POST", "/api/v1/public/approvals/package"): "approval link: one-time token",
    ("POST", "/api/v1/public/approvals/decide"): "approval link: one-time token + signed decision",
    ("POST", "/api/v1/public/approvals/complete"): "approval link: one-time token",
}
DENIED = {401, 403}
TABLES = ("plans", "jobs", "users", "sessions", "deployments")
_ips = (f"100.64.{a}.{b}" for a, b in itertools.product(range(256), range(1, 255)))


def _routes(app):
    for r in app.routes:
        path = getattr(r, "path", "")
        if not path or path.startswith(("/static", "/assets")):
            continue
        for m in sorted((getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}):
            yield m, path


def _url(path: str) -> str:
    return "/".join(str(uuid.uuid4()) if seg.startswith("{") and "id" in seg else ("x" if seg.startswith("{") else seg) for seg in path.split("/"))


def _counts(rt) -> dict:
    with rt.session() as db:
        return {t: db.execute(text(f"SELECT count(*) FROM {t}")).scalar() for t in TABLES}   # noqa: S608 - fixed table names


def refusals(app) -> tuple[int, list[str]]:
    seen, wrong = 0, []
    for method, path in _routes(app):
        if (method, path) in PUBLIC:
            continue
        for cookies in ({}, {"ics_session": "forged-" + uuid.uuid4().hex, "__Host-ics_session": "forged"}):
            c = TestClient(app, base_url="https://testserver", client=(next(_ips), 50000), cookies=cookies)
            r = c.request(method, _url(path), json={}, headers={"X-CSRF-Token": "x"})
            if r.status_code not in DENIED:
                wrong.append(f"{method} {path} -> {r.status_code} {r.text[:120]}")
        seen += 1
    return seen, wrong


def test_every_non_public_route_refuses_anonymous_and_forged_sessions(client, rt):
    before = _counts(rt)
    seen, wrong = refusals(client.app)
    assert wrong == [], "\n".join(wrong)
    assert seen > 150, seen
    assert _counts(rt) == before                       # refused requests changed nothing


def test_public_routes_exist_and_never_fail_open_on_empty_input(client):
    app = client.app
    present = set(_routes(app))
    assert set(PUBLIC) <= present, sorted(set(PUBLIC) - present)        # a removed public route must leave the list
    for method, path in PUBLIC:
        c = TestClient(app, base_url="https://testserver", client=(next(_ips), 50000))
        r = c.request(method, _url(path), json={})
        assert r.status_code < 500 or path == "/readyz", (method, path, r.status_code)
        if method == "POST":
            assert r.status_code in {400, 401, 403, 404, 422, 429}, (method, path, r.status_code)   # empty input never succeeds


def test_the_public_list_does_not_hide_api_families():
    # Whole API families are never public: a new public route must be named individually with its reason.
    for method, path in PUBLIC:
        assert "{" not in path, path


def test_an_unprotected_route_is_reported(rt):
    from ics.main import create_app
    app = create_app(runtime=rt)
    app.add_api_route("/api/v1/zz-open", lambda: {"open": True}, methods=["GET"])
    _, wrong = refusals(app)
    assert [w for w in wrong if "/api/v1/zz-open" in w] == ["GET /api/v1/zz-open -> 200 {\"open\":true}"] * 2   # anonymous, forged cookie
