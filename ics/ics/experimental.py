"""Experimental features: off unless the host owner opts in (public-alpha directive 2026-11-25, PUBLIC-ALPHA-READINESS PA-20/PA-30/PA-31).

`ICS_EXPERIMENTAL` in /etc/office-unbound/ics.env is a comma list of the names below. A feature not listed is refused with a plain reason;
it is never silently enabled. The ICS reads the list at start (config.Settings.experimental) and `configure()` publishes it to the planner,
the tenancy setting and the identity actions."""
from __future__ import annotations

FEATURES = {
    "stalwart": "Stalwart Community pilot: inventory monitoring and deployment preview only, pending live validation",
    "multi-tenant": "Several customers on shared infrastructure: network isolation between them is not verified on real Proxmox",
    "remote-wipe": ("ActiveSync remote wipe: asks a device for a FULL wipe (idm.user.disable wipe_devices: EVERY device of the person; "
                    "directory.account.wipe_devices: the named devices) and can erase a personal phone; tested only with a scripted client"),
}
# names that WERE experimental and are supported now: still accepted in ICS_EXPERIMENTAL (an installation that set them keeps starting), ignored
RETIRED = {"meetings": "0.13.20", "telephony": "0.13.21"}
_enabled: frozenset[str] = frozenset()


class NotEnabled(ValueError):
    pass


def parse(v: str | None) -> frozenset[str]:
    names = frozenset(x.strip().lower() for x in (v or "").split(",") if x.strip())
    bad = names - set(FEATURES) - set(RETIRED)
    if bad:
        raise RuntimeError(f"ICS_EXPERIMENTAL: unknown feature(s) {', '.join(sorted(bad))}; known: {', '.join(sorted(FEATURES))}")
    return names - set(RETIRED)


def configure(names) -> None:
    global _enabled
    _enabled = frozenset(names or ())


def enabled(name: str) -> bool:
    return name in _enabled


def require(name: str) -> None:
    if name not in _enabled:
        raise NotEnabled(f"{FEATURES[name]}. It is experimental and off on this installation; the host owner can turn it on with "
                         f"ICS_EXPERIMENTAL={name} in /etc/office-unbound/ics.env (then restart the ICS)")


def state() -> list[dict]:
    return [{"name": n, "description": d, "enabled": n in _enabled} for n, d in FEATURES.items()]
