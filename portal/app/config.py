"""Portal settings: everything comes from the environment (EnvironmentFile=/etc/ou-portal/portal.env). No secrets in code."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str | None = None) -> str:
    v = os.environ.get(name, default)
    if v is None:
        raise RuntimeError(f"missing required setting {name}")
    return v


def _secret(name: str) -> str:
    """Secret from NAME (env) or NAME_FILE (path, preferred: keeps it out of the process environment)."""
    f = os.environ.get(name + "_FILE")
    if f:
        return Path(f).read_text().strip()
    return _env(name)


@dataclass(frozen=True)
class Settings:
    base_url: str                     # https://portal.<domain>
    issuer: str                       # Keycloak realm URL
    client_id: str
    client_secret: str
    files_url: str                    # OpenCloud root URL
    mail_web_url: str                 # grommunio-web URL (…/web/)
    mail_domain: str                  # e-mail domain of the users
    org_name: str
    imap_host: str
    imap_port: int
    smtp_host: str
    smtp_port: int
    dav_host: str
    dav_base: str                     # path prefix of CalDAV/CardDAV, e.g. /dav
    autodiscover_host: str
    # OpenCloud web route of the office app when OpenCloud's app registry cannot be asked (services.editor_route): the deployment names the
    # app "Documents" (ICS brand.EDITOR_APP, opencloud.env COLLABORATION_APP_NAME), web-app-external routes it as external-<name lower case>
    editor_app: str = "external-documents"
    doc_ext: dict = field(default_factory=lambda: {"document": "docx", "spreadsheet": "xlsx", "presentation": "pptx"})
    session_ttl: int = 8 * 3600       # absolute lifetime of a portal session
    http_timeout: float = 8.0
    ca_bundle: str | None = None      # None = system store (lab CA is installed there)
    ics_url: str | None = None        # ICS base URL for the Admin area (tenant API). None = the Admin area is not offered at all.
    ics_key: str = ""                 # per-customer service credential (file), identifies the customer to the ICS; never a user secret
    ics_ca_bundle: str | None = None  # CA for the ICS TLS certificate
    admin_role: str = "org-admin"     # Keycloak realm role that opens the Admin area (the ICS verifies it again from the signed token)
    # team chat (Element Web) of the deployment: shown as the chat bubble on every page when it answers (services.chat_available); "" = never
    chat_url: str = ""
    # the browser phone (telephony, phone.<domain>): shown in the app rail when it answers (services.phone_available); "" = never
    phone_url: str = ""
    # groupware reader (docs/design/design-system.md "Portal", ADR-0023): a read-only endpoint on the groupware node (webmail package 5.2-ou9,
    # /web/ou-summary.php) that answers the dashboard's calendar/mail summary for the bearer of the user's own token. The portal obtains that
    # token by token exchange (audience reader_audience, optional scope reader_scope), so its own login token never opens a mailbox.
    # "" = not configured: the agenda, meetings and mail attention items say so. https only.
    # video meetings (Jitsi Meet): the meeting front https://meet.<domain>/ and the secret the portal signs join tokens with; "" = no meetings
    meet_url: str = ""
    meet_secret: str = ""
    groupware_reader_url: str = ""
    reader_audience: str = "ou-webmail"
    reader_scope: str = "ou-mail-reader"

    @property
    def chat_origin(self) -> str:
        return "/".join(self.chat_url.split("/", 3)[:3]) if self.chat_url else ""

    @property
    def chat_frame_origins(self) -> str:
        """What the chat bubble's frame may show (CSP frame-src): chat itself and the two first-party sign-in steps it passes through when
        it signs in on its own (Element sso_redirect_options): the chat sign-in service (mas.<domain>, the ICS catalog's name, beside
        chat.<domain>) and the portal's own sign-in service (the issuer). Owner 2026-12-01: no second sign-in in the bubble."""
        if not self.chat_url:
            return ""
        scheme, host = self.chat_origin.split("://", 1)
        mas = f"{scheme}://mas.{host.split('.', 1)[1]}" if host.startswith("chat.") and "." in host else ""
        return " ".join(o for o in (self.chat_origin, mas, self.issuer_origin) if o)

    @property
    def host(self) -> str:
        return self.base_url.split("://", 1)[1].split("/", 1)[0]

    @property
    def issuer_origin(self) -> str:
        scheme, rest = self.issuer.split("://", 1)
        return f"{scheme}://{rest.split('/', 1)[0]}"

    @property
    def account_url(self) -> str:
        return self.issuer + "/account"

    def mail_view_url(self, view: str) -> str:
        """Deep link into grommunio-web (patch blueprints/build/grommunio-web/patches/0001-context-deep-link.patch). With Keycloak SSO on the
        mail node the user is not asked for a password again. `view` comes from a fixed set (the templates), never from user input."""
        if view not in ("mail", "calendar", "contacts"):
            raise ValueError("unknown view")
        return self.mail_web_url if view == "mail" else f"{self.mail_web_url}?action=context&view={view}"

    def mail_compose_url(self) -> str:
        """grommunio-web opens a new message for ?action=mailto (server/includes/util.php); an empty `to` gives an empty draft."""
        return f"{self.mail_web_url}?action=mailto&to="


def _meet_url(v: str | None) -> str:
    """https://meet.<domain>/ (always with the trailing slash: rooms are appended); anything else = no meetings."""
    v = (v or "").strip()
    if not v.startswith("https://") or len(v) > 200 or any(c in v for c in " ?#\\"):
        return ""
    return v.rstrip("/") + "/"


def _chat_url(v: str | None, domain: str) -> str:
    if v is not None and v.strip().lower() == "off":
        return ""
    url = (v or f"https://chat.{domain}").strip().rstrip("/")
    return url if url.startswith("https://") and "/" not in url[len("https://"):] else ""


def _phone_url(v: str | None, domain: str) -> str:
    if v is not None and v.strip().lower() == "off":
        return ""
    url = (v or f"https://phone.{domain}").strip().rstrip("/")
    return url if url.startswith("https://") and "/" not in url[len("https://"):] else ""


def _reader_url(v: str | None, mail_web_url: str) -> str:
    """The groupware reader: PORTAL_GROUPWARE_READER_URL, else the webmail's own /web/ou-summary.php (ADR-0023); "off" disables."""
    if v is not None and v.strip().lower() == "off":
        return ""
    if v:
        return _https_url(v)
    return _https_url(mail_web_url.rstrip("/") + "/ou-summary.php") if mail_web_url.startswith("https://") else ""


def _https_url(v: str | None) -> str:
    """An https:// URL without query or fragment, trailing slash removed; anything else = not configured."""
    url = (v or "").strip().rstrip("/")
    return url if url.startswith("https://") and len(url) > len("https://") and not any(c in url for c in "?#@ \\") else ""


def load() -> Settings:
    base = _env("PORTAL_BASE_URL").rstrip("/")
    if "://" not in base:
        raise RuntimeError("PORTAL_BASE_URL must be an absolute URL (https://...)")
    mail_domain = _env("PORTAL_MAIL_DOMAIN")
    mail_host = _env("PORTAL_MAIL_HOST")
    return Settings(
        base_url=base,
        issuer=_env("PORTAL_OIDC_ISSUER").rstrip("/"),
        client_id=_env("PORTAL_OIDC_CLIENT_ID", "ou-portal"),
        client_secret=_secret("PORTAL_OIDC_CLIENT_SECRET"),
        files_url=_env("PORTAL_FILES_URL").rstrip("/"),
        mail_web_url=_env("PORTAL_MAIL_WEB_URL"),
        mail_domain=mail_domain,
        org_name=_env("PORTAL_ORG_NAME", "Office Unbound"),
        imap_host=mail_host,
        imap_port=int(_env("PORTAL_IMAP_PORT", "993")),
        smtp_host=_env("PORTAL_SMTP_HOST", mail_host),
        smtp_port=int(_env("PORTAL_SMTP_PORT", "587")),
        dav_host=_env("PORTAL_DAV_HOST", mail_host),
        dav_base=_env("PORTAL_DAV_BASE", "/dav").rstrip("/"),
        autodiscover_host=_env("PORTAL_AUTODISCOVER_HOST", f"autodiscover.{mail_domain}"),
        editor_app=_env("PORTAL_EDITOR_APP", "external-documents"),
        ca_bundle=os.environ.get("PORTAL_CA_BUNDLE") or None,
        ics_url=(os.environ.get("PORTAL_ICS_URL") or "").rstrip("/") or None,
        ics_key=_secret("PORTAL_ICS_KEY") if (os.environ.get("PORTAL_ICS_URL") or "") else "",
        ics_ca_bundle=os.environ.get("PORTAL_ICS_CA_BUNDLE") or None,
        admin_role=_env("PORTAL_ADMIN_ROLE", "org-admin"),
        # the deployment's chat name by convention (ICS catalog: chat.<domain>); PORTAL_CHAT_URL overrides, "off" disables
        chat_url=_chat_url(os.environ.get("PORTAL_CHAT_URL"), mail_domain),
        # the deployment's phone name by convention (ICS catalog: phone.<domain>); PORTAL_PHONE_URL overrides, "off" disables
        phone_url=_phone_url(os.environ.get("PORTAL_PHONE_URL"), mail_domain),
        meet_url=_meet_url(os.environ.get("PORTAL_MEET_URL")),
        meet_secret=_secret("PORTAL_MEET_SECRET") if _meet_url(os.environ.get("PORTAL_MEET_URL")) else "",
        groupware_reader_url=_reader_url(os.environ.get("PORTAL_GROUPWARE_READER_URL"), _env("PORTAL_MAIL_WEB_URL")),
        reader_audience=_env("PORTAL_READER_AUDIENCE", "ou-webmail"),
        reader_scope=_env("PORTAL_READER_SCOPE", "ou-mail-reader"),
    )
