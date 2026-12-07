"""Branding of one deployment the ICS created (roadmap P4.2): an accent colour and a logo, shown in that deployment's portal and, through the
portal's /brand/org.css, in its other apps (deploy/brand.py skins @import it).

Set from the console with the typed action directory.branding.set (normal risk, admin only, scoped to the deployment's tenant like the other
directory.* actions). It changes nothing on the deployment's VMs: the value is kept in the ICS (system_settings key brand.<deployment id>, so
a later deployment that reuses the slug never inherits it) and served to that deployment's portal by the tenant admin API it already calls
with its own credential (tenant_admin/api.py GET /branding and /branding/logo, DeploymentCtx).

Logo rules: PNG, JPEG or WebP only, recognised by their file signature (never by a name or a declared type), at most MAX_LOGO bytes. SVG is
refused (a script-capable format; the older stack model sanitises it, this one does not take it at all). The image travels as the plan's
encrypted part (like a password), so the plan, the audit chain and the job result hold only its size, type and SHA-256; it is served with
X-Content-Type-Options: nosniff and a sandboxing CSP. The accent must keep white button text readable (contrast 4.5:1, as in the portal)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator
from sqlalchemy import text

from .. import audit
from . import accounts

ACTION = "directory.branding.set"
MAX_LOGO = 200_000                       # = tenant_admin.service.MAX_LOGO
HEX = re.compile(r"^#[0-9a-fA-F]{6}$")
B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def key(dep_id) -> str:
    return "brand." + str(dep_id).replace("-", "")


def sniff(data: bytes) -> str:
    """The image type from the file signature; ValueError for anything else (SVG included)."""
    if len(data) > MAX_LOGO:
        raise ValueError(f"the logo is too large: use a file under {MAX_LOGO // 1000} KB")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    raise ValueError("use a PNG, JPEG or WebP image (SVG and other formats are not accepted)")


def decode(b64: str) -> bytes:
    if len(b64) > (MAX_LOGO * 4) // 3 + 4 or not B64.fullmatch(b64):
        raise ValueError(f"the logo must be base64 of an image under {MAX_LOGO // 1000} KB")
    try:
        return base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("the logo is not valid base64") from None


class BrandingSet(BaseModel):
    """accent: "#rrggbb", or None for the standard colour; keep_accent keeps whatever colour is set when the job runs (a logo-only change from
    the deployment's portal). logo: base64 of a new image; remove_logo drops the current one; neither keeps it."""
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=accounts.SLUG)
    accent: str | None = Field(default=None, max_length=7)
    logo: SecretStr | None = None
    remove_logo: bool = False
    keep_accent: bool = False

    @field_validator("accent")
    @classmethod
    def _accent(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if not HEX.fullmatch(v):
            raise ValueError("a colour like #1f6feb")
        from ..tenant_admin.service import contrast_with_white
        if contrast_with_white(v) < 4.5:
            raise ValueError("that colour is too light: white text on buttons would be hard to read. Pick a darker shade")
        return v.lower()

    @field_validator("logo")
    @classmethod
    def _logo(cls, v: SecretStr | None) -> SecretStr | None:
        if v is not None:
            sniff(decode(v.get_secret_value()))
        return v

    @model_validator(mode="after")
    def _one(self):
        if self.logo is not None and self.remove_logo:
            raise ValueError("either a new logo or remove_logo, not both")
        if self.keep_accent and self.accent is not None:
            raise ValueError("either a colour or keep_accent, not both")
        return self


# ---------------------------------------------------------------- store
def _row(db, dep_id) -> dict:
    v = db.execute(text("SELECT value FROM system_settings WHERE key = :k"), {"k": key(dep_id)}).scalar()
    return dict(v) if v else {}


def get(db, dep_id) -> dict:
    """What the portal and the console may know (never the image itself)."""
    b = _row(db, dep_id)
    return {"accent": b.get("accent"), "has_logo": bool(b.get("logo")), "logo_type": b.get("logo_type"),
            "logo_sha256": b.get("logo_sha256"), "logo_bytes": b.get("logo_bytes")}


def logo(db, dep_id) -> tuple[bytes, str] | None:
    b = _row(db, dep_id)
    if not b.get("logo"):
        return None
    data = base64.b64decode(b["logo"])
    return data, sniff(data)   # the type is derived again from the bytes, never taken from the stored row alone


# ---------------------------------------------------------------- action
def _deployment(db, slug: str):
    d = db.execute(text("SELECT * FROM deployments WHERE slug = :s AND status NOT IN ('destroyed', 'destroying')"), {"s": slug}).first()
    if d is None:
        raise LookupError(f"deployment {slug} not found")
    return d


def _logo_info(m: BrandingSet) -> dict:
    if m.remove_logo:
        return {"logo": "remove"}
    if m.logo is None:
        return {"logo": "keep"}
    data = decode(m.logo.get_secret_value())
    return {"logo": "replace", "logo_type": sniff(data), "logo_bytes": len(data), "logo_sha256": hashlib.sha256(data).hexdigest()}


def precheck(db, rt, p: BrandingSet) -> dict:
    from ..actions import PlanError
    try:
        d = _deployment(db, p.deployment)
    except LookupError as e:
        raise PlanError(404, str(e)) from None
    now = get(db, d.id)
    return {"branding": {"deployment": d.slug, "accent": "keep" if p.keep_accent else p.accent, "accent_now": now["accent"], "has_logo_now": now["has_logo"], **_logo_info(p)}}


def exec_set(rt, db, m: BrandingSet, plan_row, known: list[str]) -> dict:
    from ..gateway import GatewayError
    try:
        d = _deployment(db, m.deployment)
    except LookupError as e:
        raise GatewayError(str(e)) from None
    cur = _row(db, d.id)
    info = _logo_info(m)
    accent = cur.get("accent") if m.keep_accent else m.accent
    val = {"accent": accent}
    if info["logo"] == "replace":
        val.update({"logo": m.logo.get_secret_value(), **{k: info[k] for k in ("logo_type", "logo_bytes", "logo_sha256")}})
    elif info["logo"] == "keep" and cur.get("logo"):
        val.update({k: cur[k] for k in ("logo", "logo_type", "logo_bytes", "logo_sha256") if k in cur})
    db.execute(text("INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES (:k, CAST(:v AS jsonb), now(), 'branding') "
                    "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by"),
               {"k": key(d.id), "v": json.dumps(val)})
    audit.append(db, "deployment.branding_changed", actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "accent": accent, "plan_id": str(plan_row.id), **info})
    return {"deployment": d.slug, "accent": accent, **info}


SPECS = {ACTION: {"model": BrandingSet, "risk": "normal", "secrets": ("logo",), "admin_only": True}}
PRECHECK = {ACTION: precheck}
EXECUTORS = {ACTION: exec_set}
