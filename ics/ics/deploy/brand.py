"""One look for every app of a deployment (owner 2026-11-21: "skinned the same and uniform across all apps", "no easy way to get back to dashboard").

The design system is written ONCE: blueprints/catalog/templates/brand/ou-brand.css (the tokens of the officeunbound.com interface concepts + the
shared "Dashboard" control), ou-mark.svg (the three-square mark on a navy tile) and fonts/ (IBM Plex Sans/Mono, SIL OFL 1.1, self-hosted: never a
font CDN). This module renders each app's skin from it, for that app's own supported theming hook; configure.py ships the results through the
existing closed runbooks (cfg.volume_files, cfg.gromox):

  * Keycloak 26.8 (sign-in + account console): theme folder "ou" (login parent keycloak.v2, account parent keycloak.v3) in the identity volume
    `themes` mounted at /opt/keycloak/themes; realm loginTheme/accountTheme "ou"; the account logo links to the portal (logoUrl).
  * OpenCloud 9.1 / Web 8.2.2: a theme ("ou", WEB_ASSET_THEMES_PATH + WEB_UI_THEME_PATH) whose design tokens are the portal's, plus web.yaml
    styles/scripts (the Dashboard link in the top bar). Collabora inherits the theme: OpenCloud Web posts it as `css_variables` when it opens a
    document (web-app-external App.vue getCollaboraCss).
  * grommunio-web 5.2: /brand/brand.css (its documented --brand-* hook, served by the groupware nginx) + the oudashboard plugin (tab bar button).

Organisation branding (portal admin: accent, logo) is live, not baked: every skin @imports https://<portal>/brand/org.css, which defines
--ou-org-accent(-dark), --ou-org-soft(-dark) and --ou-org-logo when the organisation set them; the derived --ou-a / --ou-a-soft / --ou-logo
fall back to the deployment tokens otherwise."""
import base64
import colorsys
import hashlib
import json
import re

from .catalog import default_dir as catalog_dir

TOKEN_RE = re.compile(r"--ou-([a-z0-9-]+):\s*([^;]+);")
HOME_LABEL = "Dashboard"

# ---- product names users see (owner 2026-11-21: "make sure to rebrand ALL applications"). Upstream names (Keycloak, OpenCloud, Collabora,
# grommunio) stay only in licence/attribution texts, never as the product a user is working in. tests/test_brand.py asserts no upstream
# name leaks into the user-visible fields generated here.
PRODUCT = "Office Unbound"
FILES_NAME = "Office Unbound Files"
# OpenCloud's name of the office app (COLLABORATION_APP_NAME): shown as "Open in Documents", in the tab title and the app switcher. OpenCloud
# allows one word, no whitespace (services/collaboration/pkg/config/app.go), and derives the editor's web route from it:
# web-app-external `external-${appName.toLowerCase()}` -> /external-documents/... (the portal's "New document" link, portal/app/config.py).
EDITOR_APP = "Documents"
EDITOR_DESCRIPTION = "Open office documents with Office Unbound Docs"
UPSTREAM_NAMES = ("keycloak", "opencloud", "collabora", "grommunio", "gromox", "sabre", "libreoffice")


def editor_route(app: str = EDITOR_APP) -> str:
    """OpenCloud Web's route (and URL path segment) of the office app named `app` (web-app-external index.ts)."""
    return f"external-{app.lower()}"


def _src(name: str) -> str:
    return (catalog_dir() / "templates" / "brand" / name).read_text()


def tokens() -> tuple[dict[str, str], dict[str, str]]:
    """(light, dark) --ou-* tokens of ou-brand.css: the first :root block and the one inside the prefers-color-scheme: dark rule."""
    css = _src("ou-brand.css").split("/* components */", 1)[0]
    light_part, _, dark_part = css.partition("@media (prefers-color-scheme: dark)")
    light = dict(TOKEN_RE.findall(light_part))
    dark = {**light, **dict(TOKEN_RE.findall(dark_part))}
    return light, dark


def components() -> str:
    return _src("ou-brand.css").split("/* components */", 1)[1].strip() + "\n"


def mark_svg() -> str:
    return _src("ou-mark.svg")


# ---- fonts: IBM Plex, self-hosted. The skins of the other apps carry them as data: URIs in a stylesheet of their own (ou-fonts.css), because
# their configuration channels (cfg.volume_files, cfg.gromox brand) carry text only; the portal and the console ship the woff2 files.
FONTS = (  # (file in fonts/, family, weight, style); the portal and the console ship all of them, the app skins APP_FONTS
    ("ibm-plex-sans-latin-400-normal.woff2", "Plex Sans", 400, "normal"),
    ("ibm-plex-sans-latin-400-italic.woff2", "Plex Sans", 400, "italic"),
    ("ibm-plex-sans-latin-500-normal.woff2", "Plex Sans", 500, "normal"),
    ("ibm-plex-sans-latin-600-normal.woff2", "Plex Sans", 600, "normal"),
    ("ibm-plex-mono-latin-400-normal.woff2", "Plex Mono", 400, "normal"),
    ("ibm-plex-mono-latin-500-normal.woff2", "Plex Mono", 500, "normal"),
)
APP_FONTS = tuple(f for f in FONTS if f[0] in ("ibm-plex-sans-latin-400-normal.woff2", "ibm-plex-sans-latin-500-normal.woff2",
                                               "ibm-plex-sans-latin-600-normal.woff2", "ibm-plex-mono-latin-400-normal.woff2"))
FONTS_CSS = "ou-fonts.css"


def font_bytes(name: str) -> bytes:
    return (catalog_dir() / "templates" / "brand" / "fonts" / name).read_bytes()


def fonts_css(faces=APP_FONTS, url_prefix: str | None = None) -> str:
    """@font-face rules: data: URIs (default; for the app skins) or `url_prefix` + file name (portal, console)."""
    if url_prefix is None:   # the fonts travel inside this file: so does their licence (OFL 1.1 condition 2, as a human-readable header)
        out = ["/*\n" + (catalog_dir() / "templates" / "brand" / "fonts" / "OFL.txt").read_text() + "*/\n"]
    else:                    # the woff2 files are shipped with fonts/OFL.txt next to them
        out = ["/* IBM Plex Sans / Plex Mono, Copyright 2017 IBM Corp. with Reserved Font Name \"Plex\"; SIL Open Font License 1.1 (OFL.txt) */\n"]
    for name, family, weight, style in faces:
        src = (url_prefix + name) if url_prefix is not None else "data:font/woff2;base64," + base64.b64encode(font_bytes(name)).decode()
        out.append(f'@font-face {{ font-family: "{family}"; src: url("{src}") format("woff2"); font-weight: {weight}; font-style: {style}; '
                   "font-display: swap; }\n")
    return "".join(out)


def _block(selector: str, values: dict[str, str]) -> str:
    return selector + " {\n" + "".join(f"  --ou-{k}: {v};\n" for k, v in values.items()) + "}\n"


def token_css(dark: str, mark_url: str) -> str:
    """The tokens for one app. `dark`: "media" (follow the system, like the portal) or the selector by which the app marks its own dark mode
    (OpenCloud html[data-color-scheme=dark], grommunio body.dark-mode, Keycloak .pf-v5-theme-dark), so the skin follows the app's switch."""
    light, dk = tokens()
    logo = f'var(--ou-org-logo, url("{mark_url}"))'
    lv = {**light, "a": "var(--ou-org-accent, var(--ou-accent))", "a-ink": "var(--ou-accent-ink)",
          "a-soft": "var(--ou-org-soft, var(--ou-accent-soft))", "logo": logo}
    dv = {**dk, "a": "var(--ou-org-accent-dark, var(--ou-accent))", "a-ink": "var(--ou-accent-ink)",
          "a-soft": "var(--ou-org-soft-dark, var(--ou-accent-soft))"}
    out = _block(":root", lv)
    if dark == "media":
        out += "@media (prefers-color-scheme: dark) {\n" + _block(":root", dv) + "}\n"
    else:
        out += _block(dark, dv)
    return out


def skin(adapter: str, *, portal: str | None, dark: str, mark_url: str, fonts_url: str | None = None) -> str:
    """A complete stylesheet: the organisation's live branding and the fonts (@import must come first), the tokens, the shared components, the
    app adapter. `fonts_url`: where the app's ou-fonts.css is, when the skin imports it itself (grommunio: one stylesheet hook only)."""
    head = (f'@import url("{portal}brand/org.css");\n' if portal else "") + (f'@import url("{fonts_url}");\n' if fonts_url else "")
    return (head + "/* Office Unbound skin, generated by ics/ics/deploy/brand.py from blueprints/catalog/templates/brand; do not edit */\n"
            + token_css(dark, mark_url) + components() + _src(adapter))


# ---------------------------------------------------------------- rollout
BRAND_COMPONENTS = ("identity", "files", "groupware", "chat")   # write brand-derived configuration (sign-in theme, Files theme, webmail skin, chat themes)


def digest() -> str:
    """One fingerprint of everything the brand sources put into an app's configuration (the templates and the generated chat themes).
    plan.py records it on the BRAND_COMPONENTS, so a palette or skin change reconfigures exactly those components of a running
    deployment in place (state.component_steps), with no manual config_revision bump to forget (0.13.0 shipped without one)."""
    h, root = hashlib.sha256(), catalog_dir() / "templates" / "brand"
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        h.update(f.relative_to(root).as_posix().encode() + b"\0" + f.read_bytes() + b"\0")
    h.update(json.dumps(element_themes(), sort_keys=True).encode())
    # 0.14.1: also everything brand.py GENERATES (the chat home page, the sign-in theme, the Files and webmail skins), rendered for a fixed
    # placeholder portal. Hashing only the template folder missed text written in Python: 0.13.83's chat home page wording never reached
    # running deployments, which kept telling users chats were end-to-end encrypted. The placeholder keeps the digest the same for every
    # deployment; a deployment's own portal address is already part of its plan.
    portal = "https://portal.brand-digest.invalid/"
    generated = {"element_files": element_files(portal), "element_branding": element_branding(portal), "keycloak": keycloak_theme(portal),
                 "opencloud": opencloud_files(portal), "grommunio": grommunio_brand(portal)}
    h.update(json.dumps(generated, sort_keys=True, default=lambda o: o.hex() if isinstance(o, (bytes, bytearray)) else str(o)).encode())
    return h.hexdigest()[:16]


# ---------------------------------------------------------------- Element (chat)
ELEMENT_THEME = "Office Unbound"


def _luminance(hexcolor: str) -> float:
    r, g, b = (int(hexcolor.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4   # noqa: E731 (WCAG 2.x relative luminance)
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def contrast(a: str, b: str) -> float:
    x, y = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


def fill_shade(color: str, on: str = "#ffffff", ratio: float = 3.0) -> str:
    """The lightest shade of `color` (same hue and saturation) that `on`-coloured text reaches `ratio` against; `color` itself when it
    already does. Element's dark theme puts white text on its accent (home page buttons, toasts, search highlights) and also uses the same
    accent as text on the dark timeline: no single teal reaches 4.5:1 for both, so the fill gets 3:1 (WCAG large text and UI components)
    and stays readable as text (ics/tests/test_brand.py)."""
    if contrast(on, color) >= ratio:
        return color
    h, l, s = colorsys.rgb_to_hls(*(int(color.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)))
    while l > 0:
        l = round(l - 0.002, 3)
        c = "#%02x%02x%02x" % tuple(round(v * 255) for v in colorsys.hls_to_rgb(h, l, s))
        if contrast(on, c) >= ratio:
            return c
    return "#000000"


def element_fonts() -> dict:
    """The custom themes' `fonts` (element-web 1.12.35 theme.ts): `general` / `monospace` set --font-family / --font-family-monospace,
    which the custom themes' --cpd-font-family-sans reads. The suite's stacks with the faces Element bundles itself (Inter, Fira Code) right
    after Plex, instead of the custom themes' default Nunito. No `faces`: Element adds them as a <style title="custom-theme-font-faces">
    before its <style title="custom-theme-compound">, and Chromium then treats the compound sheet as an alternate style sheet set and
    ignores it (officeunbound8 preview 2026-11-27: the primary buttons fell back to Compound's near-black; docs/design/upstream-
    modifications.md, Element). Plex shows where it is installed."""
    light, _ = tokens()
    sans, mono = (light[k].split(", ", 1) for k in ("font", "mono"))
    return {"general": f"{sans[0]}, Inter, {sans[1]}", "monospace": f'{mono[0]}, "Fira Code", {mono[1]}'}


def element_themes() -> list[dict]:
    """Element Web custom themes (config.json setting_defaults.custom_themes; docs/theming.md of element-web 1.12.35): the suite's
    layering in light and dark, the action teal as Element's accent, the suite's font stacks (element_fonts). Literal colours: Element sets them as its
    own properties and has no access to the suite's tokens."""
    fonts = element_fonts()

    def theme(name: str, t: dict, dark: bool) -> dict:
        return {"name": name, "is_dark": dark, "fonts": fonts,
                "colors": {"accent-color": fill_shade(t["action"]), "primary-color": t["action"], "warning-color": t["bad"],
                           "sidebar-color": t["bar-bg"], "roomlist-background-color": t["side"], "roomlist-text-color": t["ink"],
                           "roomlist-text-secondary-color": t["muted"], "roomlist-highlights-color": t["sel"],
                           "roomlist-separator-color": t["line"], "timeline-background-color": t["surface"],
                           "timeline-text-color": t["ink"], "timeline-text-secondary-color": t["muted"], "timeline-highlights-color": t["bg2"]},
                "compound": {"--cpd-color-text-action-accent": t["action"], "--cpd-color-icon-accent-tertiary": t["action"],
                             "--cpd-color-bg-accent-rest": t["action"], "--cpd-color-border-focused": t["focus"],
                             # Compound's primary button is near-black (light) / near-white (dark): the suite's primary is the action
                             # teal ("Create recovery key", "Use another device", dialogs), text in the action ink like the portal's
                             "--cpd-color-bg-action-primary-rest": t["action"], "--cpd-color-bg-action-primary-hovered": t["action-hover"],
                             "--cpd-color-bg-action-primary-pressed": t["action-hover"], "--cpd-color-text-on-solid-primary": t["action-ink"],
                             # Compound's own neutral layers (near-black #101317 canvas in dark: black secondary buttons on the navy
                             # card of "Confirm your digital identity") on the suite's: canvas = the surface, tints = the side tint and line
                             "--cpd-color-bg-canvas-default": t["surface"], "--cpd-color-bg-subtle-secondary": t["bg2"],
                             "--cpd-color-bg-subtle-primary": t["line"], "--cpd-color-border-interactive-secondary": t["line-2"]}}
    light, dark = tokens()
    return [theme(ELEMENT_THEME, light, False), theme(f"{ELEMENT_THEME} Dark", dark, True)]


def _svg_data_uri(svg: str) -> str:
    """base64: Element writes the background as `center/cover fixed url(<value>)` without quotes, so the value may hold no space,
    quote or parenthesis (element-web 1.12.35 AuthPage)."""
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


def element_background_svg() -> str:
    """The sign-in / identity-confirmation backdrop: the suite's app-bar navy (dark in both themes, so the light and the dark card both
    sit on it), nothing else. Replaces Element's stock landscape photo (themes/element/img/backgrounds/lake.jpg)."""
    light, _ = tokens()
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="900" viewBox="0 0 1600 900" preserveAspectRatio="none">'
            f'<rect width="1600" height="900" fill="{light["bar-bg"]}"/></svg>')


def element_branding(portal: str | None) -> dict:
    """config.json `branding` (element-web 1.12.35 docs/config.md): the backdrop of Element's auth pages (sign-in, "Confirm your digital
    identity") in the suite's navy instead of the stock photo, the Office Unbound mark instead of Element's logo, and the footer links
    (default: Element's blog, Mastodon and GitHub) replaced by the way back to the portal. Element always adds "Powered by Matrix"."""
    return {"welcome_background_url": _svg_data_uri(element_background_svg()),
            "auth_header_logo_url": _svg_data_uri(mark_svg()),
            "auth_footer_links": [{"text": f"{PRODUCT} {HOME_LABEL}", "url": portal}] if portal else []}


# Element's own files on the chat front (the `front` volume, served under /ou/ by templates/chat/front.conf): the home page, the mark the
# sign-in consent page shows for the chat client (oidc_metadata.logo_uri must share the client's origin), the font licence.
ELEMENT_FILES_DIR = "ou"
ELEMENT_HOME = f"{ELEMENT_FILES_DIR}/home.html"
ELEMENT_MARK = f"{ELEMENT_FILES_DIR}/ou-mark.svg"
ELEMENT_FONT_LICENCE = f"{ELEMENT_FILES_DIR}/OFL.txt"


def element_home_html(portal: str | None) -> str:
    """Element's home page (config.json embedded_pages.home_url): what a signed-in user sees with no conversation open, instead of
    Element's "Welcome <name>" with three large accent cards. Element fetches the page and sanitises it (EmbeddedPage: no classes, styles,
    images or SVG survive; links to its own #/ routes stay in the app, others open a new tab), so it is plain, short HTML in the app's own
    typography. #/dm, #/new and #/directory are Element's screens for a new direct message, a new room and the room directory
    (MatrixChat.showScreen). The security paragraph explains, in plain words, what the encryption prompts are for; it changes none of them."""
    back = (f'<p><a href="{portal}">Back to your {PRODUCT} {HOME_LABEL}</a></p>\n' if portal else "")
    return ("<!-- generated by the ICS (ics/ics/deploy/brand.py element_home_html) -->\n<div>\n"
            f"<h1>{PRODUCT} Chat</h1>\n"
            "<p>Conversations with the people in your organisation, kept on your organisation's own servers.</p>\n"
            "<h2>Start</h2>\n<ul>\n"
            '<li><a href="#/dm">New direct message</a>: a private conversation with one or a few colleagues</li>\n'
            '<li><a href="#/new">New room</a>: a shared conversation for a team, a client or a project</li>\n'
            '<li><a href="#/directory">Browse rooms</a> your organisation has made public</li>\n'
            "</ul>\n"
            "<h2>Your conversations</h2>\n"
            "<p>Chat works on every browser and computer you sign in on, with all your earlier messages: no keys or codes. Messages "
            "travel encrypted and are kept on your organisation's own servers.</p>\n"
            "<p>For a sensitive conversation, turn on end-to-end encryption in the room's settings (Security &amp; Privacy): then only "
            "the people in the room can read it, not the server and not its administrators. Encrypted rooms ask you to confirm each new "
            "device you sign in on and offer a recovery key: keep it somewhere safe, such as your password manager.</p>\n"
            f"{back}</div>\n")


def element_files(portal: str | None) -> list[dict]:
    """The files of ELEMENT_FILES_DIR in the chat `front` volume (paths relative to the volume root)."""
    return [{"path": ELEMENT_HOME, "mode": 0o644, "content": element_home_html(portal)},
            {"path": ELEMENT_MARK, "mode": 0o644, "content": mark_svg()},
            {"path": ELEMENT_FONT_LICENCE, "mode": 0o644, "content": (catalog_dir() / "templates" / "brand" / "fonts" / "OFL.txt").read_text()}]


# ---------------------------------------------------------------- Keycloak
def versioned(name: str, content: str) -> str:
    """`name` with a fingerprint of `content` (ou.css -> ou-<10 hex>.css). Keycloak serves theme resources under one URL per Keycloak
    build (/resources/<version>/...) with a 30-day max-age, and answers gzip requests from a cache it never refreshes for a changed file:
    officeunbound8 (2026-11-25) sent browsers a 7111-byte ou.css from before 0.13.0 while the volume held the 8618-byte current one (PatternFly's
    dark grey fields and blue focus line still on screen). A new name per content is a new URL, so neither cache can serve an old skin."""
    stem, dot, ext = name.rpartition(".")
    return f"{stem}-{hashlib.sha256(content.encode()).hexdigest()[:10]}{dot}{ext}"


def keycloak_theme(portal: str | None) -> list[dict]:
    """Files of the theme folder "ou" (paths relative to /opt/keycloak/themes; at most 4 levels: cfg.volume_files RELPATH_RE). The skin is
    referenced under a content-versioned name (`versioned`); plain ou.css stays as well, with the same content, for pages rendered from
    theme properties Keycloak read before this change (it caches them until it restarts)."""
    login_css = skin("keycloak-login.css", portal=portal, dark=".pf-v5-theme-dark", mark_url="ou-mark.svg")
    account_css = skin("keycloak-account.css", portal=portal, dark=".pf-v5-theme-dark", mark_url="ou-mark.svg")
    login_v, account_v = versioned("ou.css", login_css), versioned("ou.css", account_css)
    login = ("parent=keycloak.v2\nimport=common/keycloak\n"
             f"# the parent's stylesheet first, the fonts, the skin last so it wins\nstyles=css/styles.css {FONTS_CSS} {login_v}\ndarkMode=true\n"
             # the tab icon (ThemeResourcesParser `favicons`, href = resourcesPath + "/" + path); without it keycloak.v2's img/favicon.ico
             "favicons=ou-mark.svg\n")
    account = (f"parent=keycloak.v3\nstyles={FONTS_CSS} {account_v}\nlogo=/ou-mark.svg\ndarkMode=true\n"
               # index.ftl: <title>${properties.title!'Account Management'}</title>, favicon from `favicons` (resourceUrl + "/" + path)
               f"title=Your account - {PRODUCT}\nfavicons=ou-mark.svg\n" + (f"logoUrl={portal}\n" if portal else ""))
    mark, fonts = mark_svg(), fonts_css()
    return [
        {"path": "ou/login/theme.properties", "mode": 0o644, "content": login},
        {"path": "ou/login/messages/messages_en.properties", "mode": 0o644, "content": keycloak_login_messages()},
        {"path": f"ou/login/resources/{login_v}", "mode": 0o644, "content": login_css},
        {"path": "ou/login/resources/ou.css", "mode": 0o644, "content": login_css},
        {"path": "ou/login/resources/ou-mark.svg", "mode": 0o644, "content": mark},
        {"path": f"ou/login/resources/{FONTS_CSS}", "mode": 0o644, "content": fonts},
        {"path": "ou/account/theme.properties", "mode": 0o644, "content": account},
        {"path": f"ou/account/resources/{account_v}", "mode": 0o644, "content": account_css},
        {"path": "ou/account/resources/ou.css", "mode": 0o644, "content": account_css},
        {"path": "ou/account/resources/ou-mark.svg", "mode": 0o644, "content": mark},
        {"path": f"ou/account/resources/{FONTS_CSS}", "mode": 0o644, "content": fonts},
        {"path": "ou/email/theme.properties", "mode": 0o644, "content": "parent=base\n"},
        {"path": "ou/email/messages/messages_en.properties", "mode": 0o644, "content": keycloak_email_messages()},
    ]


def keycloak_login_messages() -> str:
    """Overrides of keycloak base/login messages_en.properties (Keycloak 26.8.2 and 26.8.3: the keys below are unchanged). The upstream texts put the realm's display name ({0}) in the
    page title and the header; a realm imported without one shows its technical name ("Sign in to ou"). The product name is fixed here, so
    it is right for realms that already exist too (Keycloak imports a realm only once). The header text is replaced by the organisation's
    name from the portal when it has one (CSS --ou-org-name, keycloak-login.css)."""
    return ("# Office Unbound sign-in texts (generated by ics/ics/deploy/brand.py; overrides of the keycloak.v2/base login messages)\n"
            f"loginTitle=Sign in - {PRODUCT}\n"
            f"loginTitleHtml={PRODUCT}\n"
            "loginAccountTitle=Sign in to your account\n"
            # sentence case like every other button and link of the suite (upstream: "Sign In", "Forgot Password?", "« Back to Login")
            "doLogIn=Sign in\n"
            "doForgotPassword=Forgot password?\n"
            "backToLogin=Back to sign-in\n"
            # "Forgot password?" (realms with a mail server, configure.realm_smtp): Keycloak's reset-credentials flow answers the same
            # whether the account exists or not; these texts say so instead of implying a message was sent
            "emailInstruction=Enter your user name or e-mail address. If an account exists, a link to set a new password is sent to its "
            "mailbox.\n"
            "emailSentMessage=If an account with that name or address exists, a message with a link to set a new password is on its way to "
            "its mailbox.\n")


# base/email/messages/messages_en.properties (Keycloak 26.8.2; identical in 26.8.3) keys whose text names the realm ({2} = realm display name) or the upstream
# product; the realm uses emailTheme "ou". Keycloak sends mail only in realms whose scope has a mail server (configure.realm_smtp): the
# "Forgot password?" message (passwordReset*) and administrator-requested account updates (executeActions*).
_KC_MAIL = {
    "emailTestSubject": "[{p}] SMTP test message",
    "emailTestBody": "This is a test message from {p}.",
    "emailTestBodyHtml": "<p>This is a test message from {p}.</p>",
    "emailVerificationSubject": "{p}: verify your e-mail address",
    "emailVerificationBody": "Someone has created an {p} account with this e-mail address. If this was you, open the link below to verify your "
                             "e-mail address.\\n\\n{{0}}\\n\\nThis link will expire within {{3}}.\\n\\nIf you didn''t create this account, just ignore this message.",
    "emailVerificationBodyHtml": "<p>Someone has created an {p} account with this e-mail address. If this was you, open the link below to verify "
                                 "your e-mail address.</p><p><a href=\"{{0}}\">Verify your e-mail address</a></p><p>This link will expire within "
                                 "{{3}}.</p><p>If you didn''t create this account, just ignore this message.</p>",
    "emailUpdateConfirmationSubject": "{p}: verify your new e-mail address",
    "emailUpdateConfirmationBody": "To change the e-mail address of your {p} account to {{1}}, open the link below.\\n\\n{{0}}\\n\\nThis link will "
                                   "expire within {{3}}.\\n\\nIf you don''t want to make this change, just ignore this message.",
    "emailUpdateConfirmationBodyHtml": "<p>To change the e-mail address of your {p} account to {{1}}, open the link below.</p><p><a href=\"{{0}}\">"
                                       "{{0}}</a></p><p>This link will expire within {{3}}.</p><p>If you don''t want to make this change, just "
                                       "ignore this message.</p>",
    "passwordResetSubject": "{p}: reset your password",
    "passwordResetBody": "Someone just asked to change the password of your {p} account. If this was you, open the link below to set a new "
                         "one.\\n\\n{{0}}\\n\\nThis link and code will expire within {{3}}.\\n\\nIf you don''t want to change your password, just "
                         "ignore this message and nothing will be changed.",
    "passwordResetBodyHtml": "<p>Someone just asked to change the password of your {p} account. If this was you, open the link below to set a "
                             "new one.</p><p><a href=\"{{0}}\">Set a new password</a></p><p>This link will expire within {{3}}.</p><p>If you "
                             "don''t want to change your password, just ignore this message and nothing will be changed.</p>",
    "executeActionsSubject": "{p}: update your account",
    "executeActionsBody": "Your administrator asks you to update your {p} account: {{3}}. Open the link below to start.\\n\\n{{0}}\\n\\nThis "
                          "link will expire within {{4}}.\\n\\nIf you did not expect this, just ignore this message and nothing will be changed.",
    "executeActionsBodyHtml": "<p>Your administrator asks you to update your {p} account: {{3}}. Open the link below to start.</p><p><a "
                              "href=\"{{0}}\">Update your account</a></p><p>This link will expire within {{4}}.</p><p>If you did not expect "
                              "this, just ignore this message and nothing will be changed.</p>",
    "accountNotificationSignatureFrom": "{p}",
}


def keycloak_email_messages() -> str:
    return ("# Office Unbound e-mail texts (generated by ics/ics/deploy/brand.py; overrides of keycloak base/email messages)\n"
            + "".join(f"{k}={v.format(p=PRODUCT)}\n" for k, v in _KC_MAIL.items()))


# ---------------------------------------------------------------- OpenCloud (+ Collabora through it)
OC_THEMES_DIR = "/var/lib/opencloud-config/themes"     # WEB_ASSET_THEMES_PATH: the files config volume
OC_THEME_URL = "/themes/ou/theme.json"                  # WEB_UI_THEME_PATH


def _roles(t: dict[str, str], dark: bool) -> dict[str, str]:
    """OpenCloud Web design-token roles (Material-style, the keys of the built-in opencloud theme.json) from the portal tokens. Collabora gets
    primary/chrome/onChrome/surfaceContainer*/outlineVariant/primaryContainerLow from these (web-app-external getCollaboraCss)."""
    a, ink, soft, bg, bg2, surf, text, muted, line = (t[k] for k in ("accent", "accent-ink", "accent-soft", "bg", "bg2", "surface", "text", "muted", "line"))
    shade = "#000000"
    return {
        "primary": a, "onPrimary": ink, "primaryContainer": soft, "onPrimaryContainer": text, "primaryContainerLow": soft,
        "secondary": muted, "onSecondary": surf, "secondaryContainer": t["sel"], "onSecondaryContainer": t["ink"],
        "tertiary": muted, "onTertiary": surf, "tertiaryContainer": bg2, "onTertiaryContainer": text,
        "error": t["bad"], "onError": surf, "errorContainer": t["bad-bg"], "onErrorContainer": t["bad"],
        "background": bg, "onBackground": text, "surface": surf, "onSurface": text, "surfaceVariant": bg2, "onSurfaceVariant": muted,
        "outline": muted, "outlineVariant": line, "shadow": shade, "scrim": shade,
        "inverseSurface": text, "inverseOnSurface": bg, "inversePrimary": a,
        "primaryFixed": soft, "onPrimaryFixed": text, "secondaryFixed": bg2, "onSecondaryFixed": text, "tertiaryFixed": bg2, "onTertiaryFixed": text,
        "surfaceDim": bg2, "surfaceBright": surf, "surfaceContainerLowest": surf, "surfaceContainerLow": surf if not dark else bg,
        "surfaceContainer": bg, "surfaceContainerHigh": bg2, "surfaceContainerHighest": line,
        "chrome": bg, "onChrome": text,
    }


def opencloud_theme_json() -> str:
    light, dark = tokens()
    font = light["font"]
    logo, mark = "themes/ou/ou-mark.svg", "themes/ou/ou-mark.svg"
    t = {"common": {"name": FILES_NAME, "slogan": "Your files on your organisation's own servers", "logo": logo,
                    "urls": {"accessDeniedHelp": "", "imprint": "", "privacy": "", "accessibility": ""}},
         "clients": {"android": {}, "desktop": {}, "ios": {}, "web": {
             "defaults": {"logo": logo, "logoMobile": mark, "favicon": mark},
             "themes": [{"isDark": False, "label": "Light Theme", "designTokens": {"roles": _roles(light, False), "fontFamily": font}},
                        {"isDark": True, "label": "Dark Theme", "designTokens": {"roles": _roles(dark, True), "fontFamily": font}}]}}}
    return json.dumps(t, indent=2) + "\n"


OC_TRANSLATIONS_URL = "/themes/ou/translations.json"
# OpenCloud Web's own English strings that the Files concept names differently (docs/design/concepts/files.webp). OpenCloud Web 8.2.2 merges
# custom translation files into its gettext catalogue (web-runtime: config customTranslations, fetched at start); English is its source
# language, so these entries replace the msgids wherever they appear (the side column, the breadcrumb root, the page titles). Other
# languages keep OpenCloud's own translations.
OC_STRINGS = {
    "Personal": "My files",
    "Shares": "Shared",
    "Enter search term": "Search files and folders",
}


def opencloud_translations() -> str:
    return json.dumps({"en": OC_STRINGS}, indent=2, sort_keys=True) + "\n"


def opencloud_web_yaml() -> str:
    """$OC_CONFIG_DIR/web.yaml (services/web/pkg/config: web.config.styles / web.config.scripts / web.config.custom_translations, the yaml
    tags of OpenCloud 9.1.0's WebConfig, loaded by BindSourcesToStructs("web"))."""
    return ("# generated by the ICS (ics/ics/deploy/brand.py): the Office Unbound skin, the top bar lockup and the concept's names\n"
            "web:\n  config:\n    styles:\n      - href: /themes/ou/ou-fonts.css\n      - href: /themes/ou/ou.css\n    scripts:\n      - src: /themes/ou/home.js\n"
            f"    custom_translations:\n      - url: {OC_TRANSLATIONS_URL}\n")


# NOTIFICATIONS_EMAIL_TEMPLATE_PATH (opencloud.env) = the config volume root: OpenCloud 9.1.0 reads <path>/templates/text/email.text.tmpl,
# <path>/templates/html/{layout,message,digest}.html.tmpl and the inline images in <path>/templates/html/img (services/notifications/pkg/email/
# email.go). The Office Unbound layout has no images; the folder must exist, so it holds a note (not an image: skipped by validateMime).
MAIL_FOOTER = f"{PRODUCT} - your organisation's own mail, files and documents"


def opencloud_mail_templates() -> list[dict]:
    def fill(name: str) -> str:
        return _src(f"opencloud-mail/{name}").replace("@PRODUCT@", PRODUCT).replace("@FOOTER@", MAIL_FOOTER)
    return [
        {"path": "templates/text/email.text.tmpl", "mode": 0o644, "content": fill("email.text.tmpl")},
        {"path": "templates/html/layout.html.tmpl", "mode": 0o644, "content": fill("layout.html.tmpl")},
        {"path": "templates/html/message.html.tmpl", "mode": 0o644, "content": fill("message.html.tmpl")},
        {"path": "templates/html/digest.html.tmpl", "mode": 0o644, "content": fill("digest.html.tmpl")},
        {"path": "templates/html/img/README.txt", "mode": 0o644, "content": "Office Unbound e-mail layout: no inline images.\n"},
    ]


def opencloud_files(portal: str | None) -> list[dict]:
    """Files for the files `config` volume (relative to /var/lib/opencloud-config)."""
    home = _src("opencloud-home.js").replace("@PORTAL_URL@", portal or "")   # no portal: the lockup without the link
    return [*opencloud_mail_templates(),
        {"path": "web.yaml", "mode": 0o644, "content": opencloud_web_yaml()},
        {"path": "themes/ou/theme.json", "mode": 0o644, "content": opencloud_theme_json()},
        {"path": "themes/ou/ou.css", "mode": 0o644,
         "content": skin("opencloud.css", portal=portal, dark="html[data-color-scheme=dark]", mark_url="/themes/ou/ou-mark.svg")},
        {"path": "themes/ou/ou-mark.svg", "mode": 0o644, "content": mark_svg()},
        {"path": f"themes/ou/{FONTS_CSS}", "mode": 0o644, "content": fonts_css()},
        {"path": "themes/ou/home.js", "mode": 0o644, "content": home},
        {"path": "themes/ou/translations.json", "mode": 0o644, "content": opencloud_translations()},
    ]


# ---------------------------------------------------------------- grommunio-web
GW_FONTS_FEATURE = "brand_fonts"   # cfg.gromox feature of agents that write brand.fonts_css (/brand/ou-fonts.css; ou_agent cfgspec.FEATURES)


def grommunio_brand(portal: str | None, fonts: bool = False) -> dict:
    """cfg.gromox `brand`: /brand/brand.css + /brand/ou-mark.svg on the mail host, and the Dashboard target of the oudashboard plugin. `fonts`
    (the groupware node's agent reports GW_FONTS_FEATURE): also /brand/ou-fonts.css, imported by brand.css; an older agent's closed schema
    would refuse the field, so without it the webmail falls back to the system fonts of the --ou-font stack."""
    out = {"css": skin("grommunio.css", portal=portal, dark="body.dark-mode", mark_url="/brand/ou-mark.svg",
                       fonts_url=f"/brand/{FONTS_CSS}" if fonts else None), "mark_svg": mark_svg()}
    if fonts:
        out["fonts_css"] = fonts_css()
    if portal:
        out["portal_url"] = portal
    return out
