"""Every image recipe that installs Ubuntu packages takes the security updates first (finding IMG-H1, 2026-12-29).

The images shipped for chat, meetings, office and telephony were built from the lab base with `apt-get install` only, so the base's
release-day packages (openssl, curl, nginx, python3.12, ...) stayed in the image with known advisories; Keycloak and OpenCloud already
had the fix (OSV triage 2026-11-16). Each build stage that runs apt must refuse a base without the noble-security pocket and run
`apt-get -y upgrade` between `update` and `install`."""
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CHECK = "grep -rqs 'noble-security' /etc/apt/sources.list /etc/apt/sources.list.d/"
# Layers on an already built image (FROM ${BASE_IMAGE}): they install no packages; their base images are rebuilt instead.
LAYER_ONLY = {"blueprints/build/collab/element-web-ou3/Containerfile", "blueprints/build/oci/jitsi/web-ou2/Containerfile",
              "blueprints/build/oci/mas/layer-ou2/Containerfile"}


def recipes() -> list[str]:
    out = subprocess.run(["git", "ls-files", "*Containerfile", "*Dockerfile"], cwd=ROOT, capture_output=True, text=True, check=True)
    return sorted(p for p in out.stdout.split() if not p.startswith("reference/"))


def stages(text: str) -> list[str]:
    """The recipe split at each FROM, with continuation lines joined, so one RUN is one string."""
    joined = re.sub(r"\\\n", " ", text)
    parts = re.split(r"(?m)^FROM ", joined)
    return parts[1:]


def test_every_recipe_is_classified():
    found = recipes()
    assert len(found) >= 15, found                                  # the scan really sees the image recipes
    assert LAYER_ONLY <= set(found)


def problems(path: str, text: str) -> list[str]:
    if path in LAYER_ONLY:
        return [] if "apt-get" not in text else [f"{path} installs packages: it is no longer a plain layer, give it the security-update steps"]
    bad = []
    for n, stage in enumerate(stages(text), 1):
        runs = [ln for ln in stage.splitlines() if ln.startswith("RUN ")]
        apt = [i for i, r in enumerate(runs) if "apt-get" in r and " update" in r]
        if not apt:
            continue
        checks = [i for i, r in enumerate(runs) if CHECK in r]
        if not checks or checks[0] > apt[0]:
            bad.append(f"{path} stage {n}: no noble-security check before apt")
        for i in apt:
            cmd = runs[i]
            upd, upg, inst = cmd.index(" update"), cmd.find("-y upgrade"), cmd.find(" install ")
            if upg < upd:
                bad.append(f"{path} stage {n}: apt runs without 'apt-get -y upgrade' after update")
            elif inst != -1 and upg > inst:
                bad.append(f"{path} stage {n}: upgrade must run before install")
    return bad


@pytest.mark.parametrize("path", recipes())
def test_apt_stages_take_security_updates_first(path):
    assert problems(path, (ROOT / path).read_text()) == []


@pytest.mark.parametrize("recipe, why", [
    ("FROM ${BASE}\nRUN apt-get update && apt-get install -y nginx-light\n", "no noble-security check"),
    (f"FROM ${{BASE}}\nRUN {CHECK}\nRUN apt-get update && apt-get install -y nginx-light\n", "without 'apt-get -y upgrade'"),
    (f"FROM ${{BASE}}\nRUN {CHECK}\nRUN apt-get update && apt-get install -y x && apt-get -y upgrade\n", "upgrade must run before install"),
    (f"FROM ${{BASE}}\nRUN {CHECK}\nRUN apt-get update && apt-get -y upgrade && apt-get install -y x\nFROM ${{BASE}}\n"
     "RUN apt-get update && apt-get install -y y\n", "stage 2: no noble-security check"),
])
def test_recipes_without_the_updates_are_refused(recipe, why):
    assert any(why in b for b in problems("x/Containerfile", recipe))


def test_a_layer_that_starts_installing_packages_is_refused():
    assert problems(sorted(LAYER_ONLY)[0], "FROM ${BASE_IMAGE}\nRUN apt-get update && apt-get install -y x\n")
