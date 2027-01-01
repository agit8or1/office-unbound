"""Upstream advisories of the chat and files images (found 2027-01-01 from the upstream security advisories; register rows SYN-C1,
MAS-C1, EW-H1, OC-M1). Keycloak (KC-C1) is in test_keycloak_version.py.

For each image the deployed catalog pin is either at the fixed version, or the register keeps its row as not fixed, so an old pin can
never pass as fixed. While the old images are deployed, the compensating controls that make the advisories unreachable (or that apply the
upstream workaround) are pinned here, so a later change cannot silently re-open them.
"""
import json
import re
from pathlib import Path

import yaml

from ics.deploy import configure

REPO = Path(__file__).resolve().parents[2]
CAT = REPO / "blueprints/catalog"
REGISTER = (REPO / "docs/status/SECURITY-REMEDIATION.md").read_text()
FRONT = (CAT / "templates/chat/front.conf").read_text()


def _v(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.match(r"[0-9]+(?:\.[0-9]+)*", s).group(0).split("."))


def _pin(component: str, artifact: str) -> str:
    comp = yaml.safe_load((CAT / f"components/{component}.yaml").read_text())
    return next(a for a in comp["artifacts"] if a["name"] == artifact)["version"]


def _fixed_or_registered(version: str, fixed: tuple[int, ...], row: str, severity: str) -> None:
    if _v(version) >= fixed:
        return
    line = next((ln for ln in REGISTER.splitlines() if ln.startswith(f"| {row} |")), None)
    assert line is not None, f"deployed version {version} is below {fixed}: keep register row {row} until the image is re-pinned"
    cells = [c.strip() for c in line.strip("|").split("|")]
    assert cells[1] == severity and not cells[3].startswith("Fixed"), cells[:4]


def _mas_server_block() -> str:
    return FRONT[FRONT.index("server_name @MAS_HOST@;"):]


# ---- Synapse: four Critical federation flaws and a Medium legacy-SSO XSS, fixed in 1.167.1 -----------------------------------------
def test_synapse_pin_and_recipe():
    _fixed_or_registered(_pin("chat", "synapse"), (1, 167, 1), "SYN-C1", "Critical")
    lock = (REPO / "blueprints/build/collab/synapse/requirements.lock").read_text()
    assert re.search(r"^matrix-synapse\[[a-z,]+\]==1\.167\.1 ", lock, re.M)
    assert "matrix-synapse[postgres,oidc]==1.167.1" in (REPO / "blueprints/build/collab/synapse/requirements.in").read_text()


def test_synapse_federation_stays_off_and_legacy_sso_goes_to_mas():
    hs = yaml.safe_load((CAT / "templates/chat/homeserver.yaml").read_text().replace("@", "x"))
    assert hs["federation_domain_whitelist"] == [] and hs["allow_public_rooms_over_federation"] is False
    resources = {r for li in hs["listeners"] for res in li.get("resources", []) for r in res.get("names", [])}
    assert "federation" not in resources, resources                       # opening port 8448 reaches no listener
    # the legacy SSO login (redirectUrl XSS) is answered by MAS, never by Synapse
    assert "location ~ ^/_matrix/client/(r0|v3|unstable)/(login|logout|refresh) {" in FRONT


# ---- MAS: Critical XSS through dynamic client registration, High GraphQL CSRF; fixed in 1.31.1 -------------------------------------
def test_mas_pin_recipe_and_rebased_consent_layer():
    _fixed_or_registered(_pin("chat", "mas"), (1, 31, 1), "MAS-C1", "Critical")
    assert re.search(r"^V=1\.31\.1; TAG=v\$V;", (REPO / "blueprints/build/oci/mas/01-prepare.sh").read_text(), re.M)
    assert 'org.opencontainers.image.version="1.31.1-ou2"' in (REPO / "blueprints/build/oci/mas/layer-ou2/Containerfile").read_text()


def test_mas_workarounds_are_in_the_chat_front_and_config():
    block = _mas_server_block()
    csp = re.search(r'add_header Content-Security-Policy "([^"]+)" always;', block).group(1)
    assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp and "object-src 'none'" in csp
    graphql = block[block.index("location = /graphql {"):]
    assert graphql.index("if ($request_method !~ ^(POST|OPTIONS)$) { return 405; }") < graphql.index("proxy_pass")
    text = (CAT / "templates/chat/mas.yaml").read_text().replace("\n@SIGNING_KEY@", "\n        x")   # a block scalar in the template
    mas = yaml.safe_load(re.sub(r"@[A-Z_]+@", "x", text))
    acct = mas["account"]
    assert acct["account_deactivation_allowed"] is False and acct["displayname_change_allowed"] is False   # the CSRF's account actions


# ---- Element Web: widget permission flaws (2 High, 3 Medium), fixed in 1.12.38 -------------------------------------------------------
def test_element_pin_and_widgets_off():
    _fixed_or_registered(_pin("chat", "element-web"), (1, 12, 38), "EW-H1", "High")
    assert re.search(r"^ELEMENT_V=1\.12\.38; ELEMENT_SHA=ecd24924da6c39a4d2bd73ec8855f710306435bb578705976fb8e8c8071e133c ",
                     (REPO / "blueprints/build/collab/build.sh").read_text(), re.M)
    hosts = {"CHAT_HOST": "chat.acme.example", "MATRIX_HOST": "matrix.acme.example", "MAS_HOST": "mas.acme.example", "SERVER_NAME": "matrix.acme.example"}
    c = json.loads(configure.element_config(hosts, "https://portal.acme.example/", "meet.acme.example"))
    assert c["setting_defaults"]["UIFeature.widgets"] is False
    assert c["integrations_ui_url"] == "" and c["integrations_rest_url"] == "" and c["integrations_widgets_urls"] == []


# ---- OpenCloud: Graph API disclosure (Medium) and the proxy bypass (Critical, needs remote_user_header); fixed in 9.1.2 ---------------
def test_opencloud_pin_recipe_and_no_remote_user_header():
    _fixed_or_registered(_pin("files", "opencloud"), (9, 1, 2), "OC-M1", "Medium")
    fetch = (REPO / "blueprints/build/oci/idfiles/01-fetch-verify.sh").read_text()
    assert re.search(r"^KC=[0-9.]+; OC=9\.1\.2 ", fetch, re.M)
    assert "OC_SHA256=463734af659bf802ac8ccd68767560189d86cf6d32bebe729ea60b1e14983768" in fetch
    for p in [*(REPO / "ics/ics/deploy").glob("*.py"), *(CAT / "templates").rglob("*")]:
        if p.is_file():
            assert "remote_user_header" not in p.read_text(errors="replace"), p
    for p in (CAT / "components").glob("*.yaml"):                          # parsed: the comments explaining this finding do not count
        assert "remote_user_header" not in json.dumps(yaml.safe_load(p.read_text())), p
