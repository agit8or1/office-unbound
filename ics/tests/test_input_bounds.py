"""Per-route input bounds (secure development directive, section 16; inventory 2027-01-01).

Every request is capped by size before any route runs: SecurityHeadersAndLimits (ics/main.py) answers 413 above Settings.max_body_bytes
(256 KiB), by Content-Length and by counting streamed bytes. On top of that, every field of every request-body model is classified:

  max      a string, list or dict with max_length, or a number with le/lt;
  pattern  a string constrained by an anchored regular expression;
  closed   a type with a closed value set (bool, int without le, enum, Literal, UUID, date/time, SecretStr, a nested checked model);
  free     a string, list or dict with no bound of its own.

Free fields are allowed only when listed in FREE with the reason they are safe (usually: validated downstream against a closed set, or
size-checked in the handler). A new free field fails this test: give it a bound, or list it here with its reason.
Inventory 2027-01-01: 53 models, 184 fields; six fields had no bound at all and now have one (the two step-up TOTP codes as at sign-in,
the tenant-admin binding's stack and approval mode, the app maps and the optional-component maps).
"""
import re
import typing

import annotated_types
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import BaseModel

FREE = {
    "ApprovalIn.params": "input for the permission-plan generator, which validates it against the provider's schema",
    "DirectoryChange.params": "validated by the typed directory action the request names (closed Literal of actions)",
    "PlanIn.params": "validated by the typed action schema of `action` (mutations are typed actions) before a plan exists",
    "PreviewIn.blueprint_yaml": "size-checked in the handler (413 'blueprint too large') before it is parsed with yaml.safe_load",
    "VmLayout.components": "catalog model: every name is checked against the catalog by plan(); at most 30 layouts per request",
    "VmOverride.disks": "catalog sizing model: keys are checked against the VM's disks by the sizing code; values are integers",
}


def _models(app) -> dict[type[BaseModel], set[str]]:
    found: dict[type[BaseModel], set[str]] = {}

    def walk(m: type[BaseModel], where: str) -> None:
        if m in found:
            found[m].add(where)
            return
        found[m] = {where}
        for f in m.model_fields.values():
            for a in [f.annotation, *typing.get_args(f.annotation)]:
                for b in [a, *typing.get_args(a)]:
                    if isinstance(b, type) and issubclass(b, BaseModel):
                        walk(b, where)

    for r in app.routes:
        if isinstance(r, APIRoute) and r.body_field is not None:
            tp = r.body_field.field_info.annotation
            for c in [tp, *typing.get_args(tp)]:
                if isinstance(c, type) and issubclass(c, BaseModel):
                    for m in sorted(r.methods):
                        walk(c, f"{m} {r.path}")
    return found


def classify(app) -> dict[str, str]:
    out = {}
    for m in _models(app):
        for name, f in m.model_fields.items():
            meta = f.metadata
            if any(isinstance(x, (annotated_types.MaxLen, annotated_types.Le, annotated_types.Lt)) for x in meta):
                kind = "max"
            elif any(getattr(x, "pattern", None) for x in meta):
                kind = "pattern"
            elif re.search(r"\b(str|list|dict|Any)\b", repr(f.annotation)):
                kind = "free"
            else:
                kind = "closed"
            out[f"{m.__name__}.{name}"] = kind
    return out


@pytest.fixture()
def app(rt):
    from ics.main import create_app
    return create_app(runtime=rt)


def test_every_free_body_field_is_listed_with_its_reason(app):
    kinds = classify(app)
    assert len(kinds) >= 180                                              # the walk found the body models (184 on 2027-01-01)
    free = {k for k, v in kinds.items() if v == "free"}
    assert free <= set(FREE), f"body fields with no bound of their own (add max_length/pattern, or list them in FREE): {sorted(free - set(FREE))}"
    assert set(FREE) <= free, f"listed in FREE but bounded now (remove from FREE): {sorted(set(FREE) - free)}"


def test_the_fields_bounded_on_2027_01_01_stay_bounded(app):
    kinds = classify(app)
    for k in ("RevealIn.totp_code", "TokenIn.totp_code", "LoginIn.totp_code", "BindIn.stack", "BindIn.destructive_approval",
              "BindIn.app_groups", "Apps.apps", "NewUser.apps", "ChangeSet.optional", "PlanInput.optional"):
        assert kinds.get(k) == "max", (k, kinds.get(k))


def test_an_unlisted_free_field_is_reported(app):
    class ZzIn(BaseModel):
        note: str

    def handler(body: ZzIn) -> dict:
        return {}

    app.add_api_route("/api/v1/zz-free", handler, methods=["POST"])
    assert classify(app)["ZzIn.note"] == "free"
    with pytest.raises(AssertionError, match="ZzIn.note"):
        test_every_free_body_field_is_listed_with_its_reason(app)


def test_every_request_is_capped_by_size(app, rt):
    assert rt.settings.max_body_bytes == 256 * 1024
    c = TestClient(app, base_url="https://testserver")
    big = b"x" * (rt.settings.max_body_bytes + 1)
    r = c.post("/api/v1/auth/login", content=big, headers={"content-type": "application/json"})
    assert r.status_code == 413
    def chunks():                                                          # no Content-Length: counted while streaming
        for _ in range(5):
            yield b"x" * (rt.settings.max_body_bytes // 4)
    r = c.post("/api/v1/auth/login", content=chunks(), headers={"content-type": "application/json"})
    assert r.status_code == 413
