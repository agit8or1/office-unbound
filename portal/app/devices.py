"""Device onboarding: generated configuration files + per-platform instructions.

Rules (hard): no password, token or secret is ever written into a generated file; every file is derived from the
signed-in user's e-mail address and the server settings only. Unsigned profiles are lab-acceptable; production must sign
(see docs/status/portal-results.md, "Profile signing").
"""
from __future__ import annotations

import plistlib
import uuid
from xml.sax.saxutils import escape

from .config import Settings

# Pinned desktop client release (verified against the vendor's published digests, 2026-11-15). Update with the release.
DESKTOP_RELEASE = "v4.0.0"
_BASE = "https://github.com/opencloud-eu/desktop/releases/download/" + DESKTOP_RELEASE + "/"
DESKTOP_DOWNLOADS = [
    {"platform": "Linux (AppImage, x86-64)", "file": "OpenCloud_Desktop-v4.0.0-linux-gcc-x86_64.AppImage",
     "sha256": "22c5fac4453ce2bfb033f4a4f288aea33bbdc1178518026973f76b1c5c4e1d2c", "size_mb": 71.4},
    {"platform": "macOS (Apple silicon)", "file": "OpenCloud_Desktop-v4.0.0-macos-clang-arm64.pkg",
     "sha256": "6db479f17b3cbad27826e9599caff2177363945c7dca192f1e9e08d875c66d27", "size_mb": 61.4},
    {"platform": "macOS (Intel)", "file": "OpenCloud_Desktop-v4.0.0-macos-clang-x86_64.pkg",
     "sha256": "b5172a8b47f21da7947307ccb3db057aa1b5b8ce826c430721d8d550d5e866f5", "size_mb": 66.2},
]
for _d in DESKTOP_DOWNLOADS:
    _d["url"] = _BASE + _d["file"]
DESKTOP_RELEASES_PAGE = "https://github.com/opencloud-eu/desktop/releases"
# Office Unbound Desktop for Windows (ADR-0022): the published developer preview, pinned with its checksums (GitHub pre-release
# desktop-v0.1.0-alpha.3, built and smoke-tested by the desktop-windows workflow). Unsigned: SmartScreen warns. File sync is in this build
# (bundled engine, smoke-tested to start) but has not synced files on Windows yet; the portal says so next to the download.
OU_DESKTOP_RELEASE = "desktop-v0.1.0-alpha.3"
OU_DESKTOP_VERSION = "0.1.0-alpha.3"
_OU_BASE = "https://github.com/agit8or1/office-unbound/releases/download/" + OU_DESKTOP_RELEASE + "/"
OU_DESKTOP_DOWNLOADS = [
    {"kind": "Installer (.exe, per user, no administrator rights)", "file": "OfficeUnbound-0.1.0-alpha.3-88f1e8b-x64-setup.exe",
     "sha256": "89123a1f53255176d3218c6bb7d7ec45620915132312520c525881b11b13026b", "size_mb": 38.0},
    {"kind": "Windows Installer package (.msi, for administrators)", "file": "OfficeUnbound-0.1.0-alpha.3-88f1e8b-x64.msi",
     "sha256": "69b90126321d9787faefd7ba1ebe4f28b81acffdcd08fb80f80ba6e8618a449f", "size_mb": 55.0},
]
for _d in OU_DESKTOP_DOWNLOADS:
    _d["url"] = _OU_BASE + _d["file"]
OU_DESKTOP_NOTES_URL = "https://github.com/agit8or1/office-unbound/releases/tag/" + OU_DESKTOP_RELEASE

# Office Unbound Desktop for Mac (roadmap P11.13): the same app built for macOS 13.3+, GitHub pre-release desktop-v0.1.0-alpha.3-macos
# (desktop-macos workflow run 46899681455, commit b014f32: tests incl. the keychain store and a smoke test on Apple silicon and Intel).
# Unsigned and not notarized: macOS asks once (System Settings > Privacy & Security > Open Anyway). Not yet tried on a real Mac against
# a deployment; the portal says "preview".
OU_DESKTOP_MAC_RELEASE = "desktop-v0.1.0-alpha.3-macos"
_OU_MAC_BASE = "https://github.com/agit8or1/office-unbound/releases/download/" + OU_DESKTOP_MAC_RELEASE + "/"
OU_DESKTOP_MAC_DOWNLOADS = [
    {"kind": "Apple silicon (M1 and later)", "file": "OfficeUnbound-0.1.0-alpha.3-b014f32-macos-arm64.dmg",
     "sha256": "19fbd3630e57c806f5dfed5e45d151e0de62bf90c1b844291e65f333478819fe", "size_mb": 83.5},
    {"kind": "Intel Mac", "file": "OfficeUnbound-0.1.0-alpha.3-b014f32-macos-x86_64.dmg",
     "sha256": "8886e2acc4e9ea4597499bd2f9131a1ac1b84ece372411a1dd9332469b9cbd1a", "size_mb": 91.6},
]
for _d in OU_DESKTOP_MAC_DOWNLOADS:
    _d["url"] = _OU_MAC_BASE + _d["file"]
OU_DESKTOP_MAC_NOTES_URL = "https://github.com/agit8or1/office-unbound/releases/tag/" + OU_DESKTOP_MAC_RELEASE


def computer_apps() -> dict:
    """The dashboard's always-visible download links (owner 2026-12-02: "put link to download windows app in dashboard. also macos").
    Windows and Mac: the Office Unbound app (preview; the Mac build since 2026-12-02, P11.13)."""
    return {"windows": {"version": OU_DESKTOP_VERSION, "exe": OU_DESKTOP_DOWNLOADS[0]["url"], "msi": OU_DESKTOP_DOWNLOADS[1]["url"]},
            "mac": {"version": OU_DESKTOP_VERSION, "arm": OU_DESKTOP_MAC_DOWNLOADS[0]["url"], "intel": OU_DESKTOP_MAC_DOWNLOADS[1]["url"]}}
MOBILE_APPS = {
    "ios": "https://apps.apple.com/app/id6743121005",
    "android_play": "https://play.google.com/store/apps/details?id=eu.opencloud.android",
    "android_fdroid": "https://f-droid.org/packages/eu.opencloud.android/",
    "davx5_fdroid": "https://f-droid.org/packages/at.bitfire.davdroid/",
}


def local_part(email: str) -> str:
    return email.split("@", 1)[0]


def autoconfig_xml(cfg: Settings, email: str | None = None) -> str:
    """Mozilla autoconfig (Thunderbird, also K-9/FairEmail and others). %EMAILADDRESS% is substituted by the client."""
    dom = escape(cfg.mail_domain)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="{dom}">
    <domain>{dom}</domain>
    <displayName>{escape(cfg.org_name)} mail</displayName>
    <displayShortName>{escape(cfg.org_name)}</displayShortName>
    <incomingServer type="imap">
      <hostname>{escape(cfg.imap_host)}</hostname>
      <port>{cfg.imap_port}</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>{escape(cfg.smtp_host)}</hostname>
      <port>{cfg.smtp_port}</port>
      <socketType>{"SSL" if cfg.smtp_port == 465 else "STARTTLS"}</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
    <documentation url="{escape(cfg.base_url)}/devices">
      <descr lang="en">Set up your devices</descr>
    </documentation>
  </emailProvider>
</clientConfig>
"""


def mobileconfig(cfg: Settings, email: str, display_name: str) -> bytes:
    """Apple configuration profile (IMAP/SMTP + CalDAV + CardDAV). NO passwords: iOS/macOS prompts for it on install.
    UNSIGNED. Identifiers/UUIDs are deterministic per (portal host, user) so re-installing replaces instead of duplicating."""
    ns = uuid.uuid5(uuid.NAMESPACE_DNS, cfg.host)

    def u(kind: str) -> str:
        return str(uuid.uuid5(ns, f"{email.lower()}/{kind}")).upper()

    ident = "eu.officeunbound.portal." + cfg.host.replace(":", "-")
    principal = cfg.dav_base + "/"
    payloads = [
        {
            "PayloadType": "com.apple.mail.managed", "PayloadVersion": 1, "PayloadIdentifier": f"{ident}.mail.{u('mail')}",
            "PayloadUUID": u("mail"), "PayloadDisplayName": f"{cfg.org_name} mail", "PayloadOrganization": cfg.org_name,
            "EmailAccountDescription": f"{cfg.org_name} mail", "EmailAccountName": display_name, "EmailAccountType": "EmailTypeIMAP",
            "EmailAddress": email,
            "IncomingMailServerAuthentication": "EmailAuthPassword", "IncomingMailServerHostName": cfg.imap_host,
            "IncomingMailServerPortNumber": cfg.imap_port, "IncomingMailServerUseSSL": True, "IncomingMailServerUsername": email,
            "OutgoingMailServerAuthentication": "EmailAuthPassword", "OutgoingMailServerHostName": cfg.smtp_host,
            "OutgoingMailServerPortNumber": cfg.smtp_port, "OutgoingMailServerUseSSL": True, "OutgoingMailServerUsername": email,
            "OutgoingPasswordSameAsIncomingPassword": True, "PreventMove": False, "SMIMEEnabled": False,
        },
        {
            "PayloadType": "com.apple.caldav.account", "PayloadVersion": 1, "PayloadIdentifier": f"{ident}.caldav.{u('caldav')}",
            "PayloadUUID": u("caldav"), "PayloadDisplayName": f"{cfg.org_name} calendar", "PayloadOrganization": cfg.org_name,
            "CalDAVAccountDescription": f"{cfg.org_name} calendar", "CalDAVHostName": cfg.dav_host, "CalDAVPort": 443,
            "CalDAVUseSSL": True, "CalDAVUsername": email, "CalDAVPrincipalURL": principal,
        },
        {
            "PayloadType": "com.apple.carddav.account", "PayloadVersion": 1, "PayloadIdentifier": f"{ident}.carddav.{u('carddav')}",
            "PayloadUUID": u("carddav"), "PayloadDisplayName": f"{cfg.org_name} contacts", "PayloadOrganization": cfg.org_name,
            "CardDAVAccountDescription": f"{cfg.org_name} contacts", "CardDAVHostName": cfg.dav_host, "CardDAVPort": 443,
            "CardDAVUseSSL": True, "CardDAVUsername": email, "CardDAVPrincipalURL": principal,
        },
    ]
    profile = {
        "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": f"{ident}.{u('profile')}", "PayloadUUID": u("profile"),
        "PayloadDisplayName": f"{cfg.org_name}: mail, calendar, contacts", "PayloadOrganization": cfg.org_name,
        "PayloadDescription": "Sets up mail, calendar and contacts. You will be asked for your password; it is not stored in this profile.",
        "PayloadRemovalDisallowed": False, "PayloadContent": payloads,
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML)


PLATFORMS = ("ios", "android", "windows", "mac", "linux")


def platform_hint(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    if "iphone" in ua or "ipad" in ua:
        return "ios"
    if "android" in ua:
        return "android"
    if "windows" in ua:
        return "windows"
    if "macintosh" in ua or "mac os" in ua:
        return "mac"
    if "linux" in ua or "x11" in ua:
        return "linux"
    return ""
