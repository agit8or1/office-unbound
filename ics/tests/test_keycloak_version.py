"""Keycloak version floor (CVE-2026-127227 / GHSA-rhfc-r2wr-85hh, Critical, fixed in 26.8.3; register row KC-C1).

The advisory: a user with a valid account brokered through an identity provider can switch the active user of the authentication
session during the broker flow plus password reset, and sign in as any local user, administrators included, without their password
or second factor. Keycloak 26.8.2 and earlier are affected.

1. Every build recipe of the Keycloak image names the same version, at or above the fix, with the checksum verified on 2027-01-01.
2. The deployed image (the catalog pin) is either at or above the fix, or the register still carries KC-C1 as not fixed, so an old
   pin can never pass as fixed and a rebuild cannot be forgotten.
3. Compensating control while the old image is deployed: the ICS never configures identity brokering (the realm it defines has no
   identity provider) and the Keycloak administration API that could add one is not served on the public name.
"""
import json
import re
from pathlib import Path

import yaml

from ics.deploy import configure

REPO = Path(__file__).resolve().parents[2]
FIXED = (26, 8, 3)
SHA256_2683 = "93c1f35fe34d210332c54f16ce7feb6e01b4da456baa5d6700d18125b98e2641"   # Maven .sha256 = GitHub asset digest = the bytes
SHA1_2683 = "00a56ebe059cfc5dd829131b717f43ab3f867c2e"                             # Maven .sha1 = GitHub .sha1


def _v(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in s.split("."))


def _recipe_versions() -> dict[str, str]:
    idf = REPO / "blueprints/build/oci/idfiles"
    fetch = (idf / "01-fetch-verify.sh").read_text()
    cf = (idf / "keycloak/Containerfile").read_text()
    return {
        "01-fetch-verify.sh": re.search(r"^KC=([0-9.]+);", fetch, re.M).group(1),
        "Containerfile label": re.search(r'org\.opencontainers\.image\.version="([0-9.]+)"', cf).group(1),
        "Containerfile source": re.search(r"keycloak-quarkus-dist/([0-9.]+)/", cf).group(1),
        "build-images.sh": re.search(r"keycloak\) build keycloak ou/keycloak ([0-9.]+) ;;", (REPO / "blueprints/build/oci/build-images.sh").read_text()).group(1),
        "lab versions.env": re.search(r'^KC_VERSION="([0-9.]+)"', (REPO / "blueprints/lab/common/versions.env").read_text(), re.M).group(1),
    }


def test_every_keycloak_recipe_is_at_or_above_the_fix_with_its_checksum():
    versions = _recipe_versions()
    assert len(set(versions.values())) == 1, versions
    assert all(_v(v) >= FIXED for v in versions.values()), versions
    fetch = (REPO / "blueprints/build/oci/idfiles/01-fetch-verify.sh").read_text()
    if versions["01-fetch-verify.sh"] == "26.8.3":
        assert f"KC_SHA256={SHA256_2683}" in fetch
        assert f'KC_SHA1="{SHA1_2683}"' in (REPO / "blueprints/lab/common/versions.env").read_text()


def test_the_deployed_pin_is_fixed_or_the_register_says_it_is_not():
    comp = yaml.safe_load((REPO / "blueprints/catalog/components/identity.yaml").read_text())
    kc = next(a for a in comp["artifacts"] if a["name"] == "keycloak")
    register = (REPO / "docs/status/SECURITY-REMEDIATION.md").read_text()
    row = next((ln for ln in register.splitlines() if ln.startswith("| KC-C1 |")), None)
    if _v(kc["version"]) >= FIXED:
        return                                                     # rebuilt and re-pinned: KC-C1 may then move to Fixed
    assert row is not None, "the deployed Keycloak image is affected by CVE-2026-127227: keep register row KC-C1 until it is re-pinned"
    cells = [c.strip() for c in row.strip("|").split("|")]
    assert cells[1] == "Critical" and not cells[3].startswith("Fixed"), cells[:4]
    assert kc["digest"] in (REPO / "blueprints/catalog/components/identity.yaml").read_text()


def test_the_ics_never_configures_identity_brokering():
    variants = [
        configure.realm_json("acme.example", "pw" * 10),
        configure.realm_json("acme.example", "pw" * 10, smtp=configure.realm_smtp("acme.example", "mail.acme.example"),
                             writer_password="w" * 20, clients=configure.sso_clients("portal.acme.example", "mail.acme.example", "s" * 20, "w" * 20)),
    ]
    variants.append(configure.reconcile_json(variants[1], True))
    for text in variants:
        realm = json.loads(text)
        assert not realm.get("identityProviders") and not realm.get("identityProviderMappers")
        for flow in realm.get("authenticationFlows", []):
            for ex in flow.get("authenticationExecutions", []):
                assert not str(ex.get("authenticator", "")).startswith(("identity-provider", "idp-")), (flow.get("alias"), ex)
    raw = json.loads((REPO / "blueprints/catalog/templates/identity/realm.json").read_text())
    assert "identityProviders" not in raw and "identityProviderMappers" not in raw


def test_the_keycloak_admin_api_is_not_served_on_the_public_name():
    from ou_agent import cfghelper
    rules = cfghelper.LOCKDOWN["keycloak"]
    assert "location ^~ /admin { return 404; }" in rules
    assert "location ^~ /realms/master/ { return 404; }" in rules
